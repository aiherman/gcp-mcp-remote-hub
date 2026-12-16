#!/usr/bin/env python3
"""
Local Agent (Execution Plane) v2.4.0 — Gemini OS Layer Edition
- Outbound WSS via aiohttp (supports sing-box HTTP proxy or direct roaming)
- End-to-end /healthz proxy recovery probe with anti-flap hysteresis + FallbackDNSResolver
- Disk-backed append-only TaskManager (chunked UTF-8 reads, drain-before-exit, pgid kill,
  byte-cursor offset/Head+Tail folding, start_line/end_line/grep, event-driven wait,
  5-state liveness diagnostics, and interactive partial-line prompt detection)
- 7-layer NodeDoctor (--doctor CLI, post-connect & SIGHUP telemetry, cluster_doctor RPC)
- 1-hop node_pulse ambient snapshot (tasks, tmux sessions, git repos with 5s TTL, ports)
- Batch fs_read (fair byte budget, binary/10MB guard, zero-dep AST/regex outline)
- 2PC multi-file fs_patch (BOM/EOL/mode preserving, fuzzy_match, checkpoint, verify_cmd auto-rollback)
- Hardened Tmux / iTerm2 / Apple Terminal controllers (Bracketed Paste + 1-hop wait_sec/until_regex + ANSI strip)
- SIGHUP live config hot-reload with immediate hello_update sync to Hub
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import codecs
import collections
import contextlib
import contextvars
import datetime
import difflib
import email.utils
import fnmatch
import hashlib
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import struct
import sys
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp.abc import AbstractResolver
import yaml

try:
    import iterm2  # type: ignore
except ImportError:
    iterm2 = None

AGENT_VERSION = "2.4.2"


def _setup_logging() -> logging.Logger:
    log = logging.getLogger("mac-agent")
    if log.handlers:
        return log
    level = getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO)
    log.setLevel(level)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    log.addHandler(sh)

    log_dir = Path(os.getenv("AGENT_LOG_DIR", "~/mcp-agent/logs")).expanduser()
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        fh = RotatingFileHandler(
            log_dir / "agent.log", maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
        fh.setFormatter(fmt)
        log.addHandler(fh)
    except Exception:
        pass
    return log


logger = _setup_logging()

# ---------------------------------------------------------------------------
# Minimal Pure-Python UDP DNS A-Record Fallback Resolver (for direct mode)
# ---------------------------------------------------------------------------
def _build_dns_query(host: str) -> tuple[int, bytes]:
    txid = secrets.randbits(16)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.strip(".").split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return txid, header + question


def _parse_dns_a_records(data: bytes, expected_txid: int) -> list[str]:
    if len(data) < 12:
        return []
    txid, _, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if txid != expected_txid or ancount == 0:
        return []

    def _skip_name(buf: bytes, offset: int) -> int:
        while offset < len(buf):
            length = buf[offset]
            if length == 0:
                return offset + 1
            if (length & 0xC0) == 0xC0:
                return offset + 2
            offset += 1 + length
        return offset

    off = 12
    for _ in range(qdcount):
        off = _skip_name(data, off) + 4
    ips: list[str] = []
    for _ in range(ancount):
        if off >= len(data):
            break
        off = _skip_name(data, off)
        if off + 10 > len(data):
            break
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", data[off : off + 10])
        off += 10
        if rtype == 1 and rclass == 1 and rdlength == 4 and off + 4 <= len(data):
            ips.append(socket.inet_ntoa(data[off : off + 4]))
        off += rdlength
    return ips


def _udp_dns_lookup(host: str, dns_servers: list[str], timeout: float = 2.5) -> list[str]:
    for server in dns_servers:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            txid, pkt = _build_dns_query(host)
            sock.sendto(pkt, (server, 53))
            resp, _ = sock.recvfrom(1024)
            ips = _parse_dns_a_records(resp, txid)
            if ips:
                return ips
        except Exception:
            continue
        finally:
            sock.close()
    return []


class FallbackDNSResolver(AbstractResolver):
    """Tries system DNS first; if unavailable (e.g. sing-box down), queries fallback UDP DNS."""

    def __init__(self, dns_servers: list[str]) -> None:
        self._default = aiohttp.DefaultResolver()
        self._dns_servers = dns_servers or ["223.5.5.5", "119.29.29.29"]

    async def resolve(
        self, host: str, port: int = 0, family: int = socket.AF_INET
    ) -> list[dict[str, Any]]:
        try:
            res = await asyncio.wait_for(self._default.resolve(host, port, family), timeout=3.0)
            if res:
                return res
        except Exception:
            pass

        ips = await asyncio.to_thread(_udp_dns_lookup, host, self._dns_servers)
        if not ips:
            raise OSError(f"Fallback DNS failed to resolve '{host}' via {self._dns_servers}")
        logger.info("Fallback DNS resolved %s -> %s", host, ips)
        return [
            {
                "hostname": host,
                "host": ip,
                "port": port,
                "family": socket.AF_INET,
                "proto": socket.IPPROTO_TCP,
                "flags": socket.AI_NUMERICHOST,
            }
            for ip in ips
        ]

    async def close(self) -> None:
        await self._default.close()


async def _tcp_probe(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


def _is_fake_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("198.18.0.0/15")
    except ValueError:
        return False


def _detect_supervisor() -> str:
    if Path("/.dockerenv").exists():
        return "docker"
    try:
        cgroup = Path("/proc/1/cgroup")
        if cgroup.is_file():
            txt = cgroup.read_text(encoding="utf-8", errors="ignore").lower()
            if any(tok in txt for tok in ("docker", "containerd", "kubepods")):
                return "docker"
    except Exception:
        pass
    if sys.platform == "darwin" and (os.getenv("XPC_SERVICE_NAME") or os.getppid() == 1):
        return "launchd"
    if os.getenv("INVOCATION_ID"):
        return "systemd"
    return "manual"


def _parse_ps_time(raw: str) -> float:
    s = raw.strip()
    if not s:
        return 0.0
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        try:
            days = int(d_part)
        except ValueError:
            return 0.0
    parts = s.split(":")
    try:
        if len(parts) == 3:
            return days * 86400 + int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
        if len(parts) == 2:
            return days * 86400 + int(parts[0]) * 60 + float(parts[1])
        return days * 86400 + float(parts[0])
    except ValueError:
        return 0.0


async def _inspect_pgid(pgid: int) -> dict[str, Any]:
    empty = {
        "alive": False,
        "child_count": 0,
        "total_cpu_sec": 0.0,
        "has_runnable": False,
        "active_cmds": [],
    }
    if pgid <= 0:
        return empty
    try:
        proc = await asyncio.create_subprocess_exec(
            "ps",
            "-eo",
            "pid=,pgid=,stat=,pcpu=,time=,args=",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=2.5)
    except Exception:
        return empty

    if proc.returncode != 0:
        return empty

    child_count = 0
    total_cpu = 0.0
    has_runnable = False
    active_cmds: list[str] = []
    for line in out_b.decode("utf-8", errors="replace").splitlines():
        parts = line.strip().split(None, 5)
        if len(parts) < 5:
            continue
        _, pgid_s, stat_s, pcpu_s, time_s = parts[:5]
        args_s = parts[5] if len(parts) > 5 else ""
        try:
            row_pgid = int(pgid_s)
        except ValueError:
            continue
        if row_pgid != pgid:
            continue
        if "Z" in stat_s:
            continue
        child_count += 1
        total_cpu += _parse_ps_time(time_s)
        try:
            pcpu = float(pcpu_s)
        except ValueError:
            pcpu = 0.0
        if "R" in stat_s or pcpu >= 1.0:
            has_runnable = True
        if len(active_cmds) < 5 and args_s:
            active_cmds.append(redact_secrets(args_s)[:120])

    return {
        "alive": child_count > 0,
        "child_count": child_count,
        "total_cpu_sec": round(total_cpu, 3),
        "has_runnable": has_runnable,
        "active_cmds": active_cmds,
    }


async def _kill_process_group(proc: asyncio.subprocess.Process, pgid: int | None = None) -> None:
    if proc.returncode is not None:
        return
    target_pgid = pgid or proc.pid
    try:
        os.killpg(target_pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except ProcessLookupError:
            return
    try:
        await asyncio.wait_for(proc.wait(), timeout=2.0)
        return
    except asyncio.TimeoutError:
        pass
    try:
        os.killpg(target_pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except ProcessLookupError:
            return
    try:
        await asyncio.wait_for(proc.wait(), timeout=2.0)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Safety Policies & Secret Redaction
# ---------------------------------------------------------------------------
DEFAULT_BLOCKED_PATTERNS = [
    r"(^|\s)rm\s+(-[a-zA-Z]*f[a-zA-Z]*\s+)?(-[a-zA-Z]*r[a-zA-Z]*\s+)?/(\s|$)",
    r"\bmkfs(\.\w+)?\b",
    r"\bdd\s+if=",
    r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;",
    r"\b(shutdown|reboot|halt|poweroff)\b",
]

DEFAULT_DENIED_FILE_PATTERNS = [
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
]

_SSH_I_FLAG_RE = re.compile(r"(?<!\S)-i\s+\S+|(?<!\S)-i\S+")
_KEY_EXFIL_CMD_RE = re.compile(r"\b(cat|head|tail|less|more|cp|scp|base64|xxd|od|curl|python3?)\b", re.IGNORECASE)
_PRIVATE_KEY_REF_RE = re.compile(r"(?:^|[\s/'\"])id_(?:rsa|ed25519|ecdsa|dsa)(?:$|[\s'\"])")

_SECRET_KV_RE = re.compile(
    r'(?i)((?:agent_token|access_token|refresh_token|client_secret|admin_password|password|secret|api_key)\s*[:=]\s*["\']?)([^\s"\',}]+)'
)
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
_GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GENERIC_SK_RE = re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b")
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")

NON_INTERACTIVE_ENV = {
    "GIT_TERMINAL_PROMPT": "0",
    "DEBIAN_FRONTEND": "noninteractive",
    "HOMEBREW_NO_AUTO_UPDATE": "1",
    "PAGER": "cat",
    "LESS": "-FRX",
}

_RPC_TIMINGS_CTX: contextvars.ContextVar[dict[str, int] | None] = contextvars.ContextVar(
    "_rpc_timings_ctx", default=None
)


def redact_secrets(text: str) -> str:
    text = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _SECRET_KV_RE.sub(r"\1[REDACTED]", text)
    text = _BEARER_RE.sub(r"\1[REDACTED]", text)
    text = _GITHUB_TOKEN_RE.sub("[REDACTED_GITHUB_TOKEN]", text)
    text = _GOOGLE_KEY_RE.sub("[REDACTED_GOOGLE_KEY]", text)
    text = _AWS_KEY_RE.sub("[REDACTED_AWS_KEY]", text)
    text = _GENERIC_SK_RE.sub("[REDACTED_API_KEY]", text)
    text = _SLACK_TOKEN_RE.sub("[REDACTED_SLACK_TOKEN]", text)
    text = _JWT_RE.sub("[REDACTED_JWT]", text)
    return text


def _truncate(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    head = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return f"{head}\n\n...[truncated {len(encoded) - max_bytes} bytes]"


_LOG_TS_PREFIX_RE = re.compile(
    r"^(?:"
    r"\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d+\s+\d+\s+"  # Android logcat -v threadtime
    r"|\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+"  # Android logcat -v time / syslog
    r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+"  # ISO8601
    r"|[IWEF]\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+\s+\d+\s+"  # glog
    r")"
)


def _normalize_dedup_key(line: str) -> str:
    """Strip leading timestamp/PID/TID prefixes so repetitive logcat/syslog bursts can fold."""
    stripped = _LOG_TS_PREFIX_RE.sub("", line)
    return stripped if stripped else line


def _clean_cli_output(text: str, *, max_line_chars: int = 800) -> str:
    """Strip ANSI codes, collapse carriage-return progress bars, soft-truncate ultra-long lines, and fold repetitive bursts."""
    if not text:
        return ""
    cleaned = _strip_ansi(text).replace("\r\n", "\n")
    collapsed_lines: list[str] = []
    for raw_line in cleaned.split("\n"):
        if "\r" in raw_line:
            # Keep last non-empty overwrite segment (collapses docker/curl/crane progress bars)
            segs = [s for s in raw_line.split("\r") if s.strip()]
            raw_line = segs[-1] if segs else ""
        raw_line = raw_line.rstrip()
        if max_line_chars > 0 and len(raw_line) > max_line_chars:
            raw_line = f"{raw_line[:max_line_chars]} ... [line truncated, total {len(raw_line)} chars]"
        collapsed_lines.append(raw_line)

    # Fold runs of >= 4 consecutive identical OR timestamp-normalized identical non-empty lines
    out_lines: list[str] = []
    i = 0
    n = len(collapsed_lines)
    while i < n:
        line = collapsed_lines[i]
        j = i + 1
        all_exact = True
        if line:
            key = _normalize_dedup_key(line)
            while j < n and collapsed_lines[j] and _normalize_dedup_key(collapsed_lines[j]) == key:
                if collapsed_lines[j] != line:
                    all_exact = False
                j += 1
        run_len = j - i
        if run_len >= 4:
            if all_exact:
                out_lines.append(line)
                out_lines.append(f"... (repeated {run_len - 1} more times)")
            else:
                out_lines.append(line)
                out_lines.append(f"... ({run_len - 2} similar lines omitted)")
                out_lines.append(collapsed_lines[j - 1])
        else:
            out_lines.extend(collapsed_lines[i:j])
        i = j
    return "\n".join(out_lines)


def _truncate_head_tail(text: str, max_bytes: int, head_ratio: float = 0.25) -> tuple[str, int]:
    """Return (shaped_text, omitted_bytes) keeping head_ratio of budget at top and remainder at tail."""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, 0
    head_budget = max(256, int(max_bytes * head_ratio))
    tail_budget = max(256, max_bytes - head_budget)
    if head_budget + tail_budget > max_bytes:
        head_budget = max_bytes // 4
        tail_budget = max_bytes - head_budget
    head_s = encoded[:head_budget].decode("utf-8", errors="ignore")
    tail_s = encoded[-tail_budget:].decode("utf-8", errors="ignore")
    # Snap cleanly to newline boundaries when reasonable
    nl_h = head_s.rfind("\n")
    if nl_h > len(head_s) // 2:
        head_s = head_s[:nl_h]
    nl_t = tail_s.find("\n")
    if 0 <= nl_t < len(tail_s) // 2:
        tail_s = tail_s[nl_t + 1 :]
    omitted = max(0, len(encoded) - len(head_s.encode("utf-8")) - len(tail_s.encode("utf-8")))
    return f"{head_s}\n\n...[omitted {omitted} bytes]...\n\n{tail_s}", omitted


def _sanitize_session_name(name: str | None) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "_", (name or "mcp").strip())
    return cleaned[:48] or "mcp"


def _validate_send_args(command: str, control_char: str | None) -> None:
    if control_char and command:
        raise ValueError("Do not pass both 'command' and 'control_char' in the same call.")
    if not control_char and command == "":
        raise ValueError("Either 'command' or 'control_char' must be provided.")


# ---------------------------------------------------------------------------
# Background Task Manager (disk-backed streaming, cursor/grep/wait, 5-state liveness)
# ---------------------------------------------------------------------------
_INTERACTIVE_PROMPT_RE = re.compile(
    r"(?i)(?:\[y/n\]|\[n/y\]|\(yes/no[^)]*\)|password\s*:|passphrase[^:\n]*:|"
    r"continue\?\s*$|proceed\?\s*$|are you sure[^?\n]*\?\s*$|"
    r"press\s+(?:any\s+key|enter|return)|overwrite[^?\n]*\?\s*$|"
    r"enter\s+[^:\n]{1,40}:\s*$)"
)


def _is_interactive_prompt(partial_line: str) -> bool:
    s = partial_line.strip()
    if not s:
        return False
    return _INTERACTIVE_PROMPT_RE.search(s) is not None


@dataclass
class BackgroundTask:
    task_id: str
    command: str
    target: str
    log_path: Path
    meta_path: Path
    proc: asyncio.subprocess.Process | None = None
    pid: int | None = None
    pgid: int | None = None
    started_at_mono: float = field(default_factory=time.monotonic)
    started_at_wall: float = field(default_factory=time.time)
    finished_at_mono: float | None = None
    finished_at_wall: float | None = None
    exit_code: int | None = None
    phase: str = "running"  # internal: running | draining | exited
    total_bytes: int = 0
    total_lines: int = 0
    last_output_mono: float = field(default_factory=time.monotonic)
    last_output_wall: float = field(default_factory=time.time)
    partial_line: str = ""
    pipes_still_open: bool = False
    note: str = ""
    _last_cpu_sec: float | None = None
    _cond: asyncio.Condition = field(default_factory=asyncio.Condition)
    _log_fh: Any = None
    _lifecycle_task: asyncio.Task[Any] | None = None
    _readers: list[asyncio.Task[Any]] = field(default_factory=list)

    @property
    def running(self) -> bool:
        return self.phase != "exited"

    @property
    def elapsed_sec(self) -> float:
        if self.proc is None and self.finished_at_wall is not None:
            return round(max(0.0, self.finished_at_wall - self.started_at_wall), 2)
        end = self.finished_at_mono if self.finished_at_mono is not None else time.monotonic()
        return round(max(0.0, end - self.started_at_mono), 2)

    @property
    def idle_sec(self) -> float:
        if self.proc is None:
            end_w = self.finished_at_wall if self.finished_at_wall is not None else time.time()
            return round(max(0.0, end_w - self.last_output_wall), 2)
        end = self.finished_at_mono if self.finished_at_mono is not None else time.monotonic()
        return round(max(0.0, end - self.last_output_mono), 2)


class TaskManager:
    def __init__(
        self,
        log_dir: Path | str | None = None,
        max_tasks: int = 50,
        retention_hours: float = 168.0,
        stall_threshold_sec: float = 60.0,
    ) -> None:
        default_dir = os.getenv("AGENT_TASK_DIR", "~/mcp-agent/tasks")
        self.log_dir = Path(log_dir or default_dir).expanduser()
        self.max_tasks = max(5, int(max_tasks))
        self.retention_hours = max(1.0, float(retention_hours))
        self.stall_threshold_sec = max(5.0, float(stall_threshold_sec))
        self.tasks: dict[str, BackgroundTask] = {}
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            self._load_existing()
        except Exception as exc:
            logger.warning("TaskManager log_dir init warning (%s): %s", self.log_dir, exc)

    def configure(
        self,
        log_dir: Path | str | None = None,
        max_tasks: int | None = None,
        retention_hours: float | None = None,
        stall_threshold_sec: float | None = None,
    ) -> None:
        if log_dir is not None:
            new_dir = Path(log_dir).expanduser()
            if new_dir != self.log_dir:
                self.log_dir = new_dir
                try:
                    self.log_dir.mkdir(parents=True, exist_ok=True)
                    self._load_existing()
                except Exception as exc:
                    logger.warning("TaskManager reconfigure log_dir failed: %s", exc)
        if max_tasks is not None:
            self.max_tasks = max(5, int(max_tasks))
        if retention_hours is not None:
            self.retention_hours = max(1.0, float(retention_hours))
        if stall_threshold_sec is not None:
            self.stall_threshold_sec = max(5.0, float(stall_threshold_sec))

    def _load_existing(self) -> None:
        if not self.log_dir.is_dir():
            return
        loaded: list[BackgroundTask] = []
        for entry in self.log_dir.iterdir():
            if not entry.is_dir():
                continue
            meta_path = entry / "meta.json"
            log_path = entry / "output.log"
            if not meta_path.is_file():
                continue
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                tid = str(meta.get("task_id") or entry.name)
                if tid in self.tasks:
                    continue
                phase = str(meta.get("phase") or "exited")
                note = str(meta.get("note") or "")
                if phase != "exited":
                    phase = "exited"
                    note = note or "historical task (agent restarted)"
                started_w = float(meta.get("started_at_wall") or time.time())
                finished_w = float(meta.get("finished_at_wall") or started_w)
                last_out_w = float(meta.get("last_output_wall") or finished_w)
                total_bytes = int(meta.get("total_bytes") or (log_path.stat().st_size if log_path.is_file() else 0))
                total_lines = int(meta.get("total_lines") or 0)
                t = BackgroundTask(
                    task_id=tid,
                    command=str(meta.get("command") or ""),
                    target=str(meta.get("target") or "local"),
                    log_path=log_path,
                    meta_path=meta_path,
                    proc=None,
                    pid=meta.get("pid"),
                    pgid=meta.get("pgid"),
                    started_at_mono=time.monotonic(),
                    started_at_wall=started_w,
                    finished_at_mono=time.monotonic(),
                    finished_at_wall=finished_w,
                    exit_code=meta.get("exit_code"),
                    phase=phase,
                    total_bytes=total_bytes,
                    total_lines=total_lines,
                    last_output_mono=time.monotonic(),
                    last_output_wall=last_out_w,
                    pipes_still_open=bool(meta.get("pipes_still_open", False)),
                    note=note,
                )
                loaded.append(t)
            except Exception:
                continue
        loaded.sort(key=lambda x: x.started_at_wall, reverse=True)
        for t in loaded[: self.max_tasks]:
            self.tasks[t.task_id] = t

    def _write_meta(self, task: BackgroundTask) -> None:
        payload = {
            "task_id": task.task_id,
            "command": redact_secrets(task.command),
            "target": task.target,
            "pid": task.pid,
            "pgid": task.pgid,
            "started_at_wall": task.started_at_wall,
            "finished_at_wall": task.finished_at_wall,
            "exit_code": task.exit_code,
            "phase": task.phase,
            "total_bytes": task.total_bytes,
            "total_lines": task.total_lines,
            "last_output_wall": task.last_output_wall,
            "pipes_still_open": task.pipes_still_open,
            "note": task.note,
        }
        tmp = task.meta_path.with_suffix(".json.tmp")
        try:
            task.meta_path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, task.meta_path)
        except Exception as exc:
            logger.debug("Failed to persist task meta %s: %s", task.task_id, exc)
            try:
                tmp.unlink(missing_ok=True)
            except Exception:
                pass

    def _remove_task(self, task_id: str) -> None:
        t = self.tasks.pop(task_id, None)
        if t is not None:
            try:
                shutil.rmtree(t.log_path.parent, ignore_errors=True)
            except Exception:
                pass

    def _prune(self) -> None:
        now_wall = time.time()
        max_age = self.retention_hours * 3600.0
        expired = [
            tid
            for tid, t in self.tasks.items()
            if not t.running and t.finished_at_wall is not None and (now_wall - t.finished_at_wall) > max_age
        ]
        for tid in expired:
            self._remove_task(tid)
        while len(self.tasks) > self.max_tasks:
            finished = [t for t in self.tasks.values() if not t.running]
            if not finished:
                break
            oldest = min(finished, key=lambda x: x.started_at_wall)
            self._remove_task(oldest.task_id)

    async def start(
        self, proc: asyncio.subprocess.Process, command: str, target: str, initial_wait: float = 0.4
    ) -> BackgroundTask:
        self._prune()
        task_id = f"t_{secrets.token_hex(4)}"
        task_dir = self.log_dir / task_id
        task_dir.mkdir(parents=True, exist_ok=True)
        log_path = task_dir / "output.log"
        meta_path = task_dir / "meta.json"
        log_fh = log_path.open("ab")

        pgid: int | None = None
        if proc.pid:
            try:
                pgid = os.getpgid(proc.pid)
            except Exception:
                pgid = proc.pid

        now_m = time.monotonic()
        now_w = time.time()
        task = BackgroundTask(
            task_id=task_id,
            command=command,
            target=target,
            log_path=log_path,
            meta_path=meta_path,
            proc=proc,
            pid=proc.pid,
            pgid=pgid,
            started_at_mono=now_m,
            started_at_wall=now_w,
            last_output_mono=now_m,
            last_output_wall=now_w,
            _log_fh=log_fh,
        )
        self.tasks[task_id] = task
        self._write_meta(task)

        async def _pump(stream: asyncio.StreamReader | None, is_stderr: bool = False) -> None:
            if stream is None:
                return
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            at_line_start = True
            while True:
                chunk = await stream.read(8192)
                if not chunk:
                    tail_txt = decoder.decode(b"", final=True)
                    if tail_txt:
                        await _record_text(tail_txt, is_stderr=is_stderr, at_line_start_ref=[at_line_start])
                    break
                text = decoder.decode(chunk, final=False)
                if not text:
                    continue
                ref = [at_line_start]
                await _record_text(text, is_stderr=is_stderr, at_line_start_ref=ref)
                at_line_start = ref[0]

        async def _record_text(text: str, is_stderr: bool, at_line_start_ref: list[bool]) -> None:
            if is_stderr:
                out_parts: list[str] = []
                at_start = at_line_start_ref[0]
                i = 0
                n = len(text)
                while i < n:
                    if at_start:
                        out_parts.append("[stderr] ")
                        at_start = False
                    nl = text.find("\n", i)
                    if nl == -1:
                        out_parts.append(text[i:])
                        break
                    out_parts.append(text[i : nl + 1])
                    at_start = True
                    i = nl + 1
                at_line_start_ref[0] = at_start
                rendered = "".join(out_parts)
            else:
                rendered = text

            raw = rendered.encode("utf-8", errors="replace")
            if task._log_fh is not None and not task._log_fh.closed:
                task._log_fh.write(raw)
                task._log_fh.flush()
            task.total_bytes += len(raw)
            task.total_lines += raw.count(b"\n")
            task.last_output_mono = time.monotonic()
            task.last_output_wall = time.time()

            # Maintain partial_line (unterminated trailing line for interactive prompt detection)
            if "\n" in rendered:
                tail_seg = rendered.rsplit("\n", 1)[-1]
                if "\r" in tail_seg:
                    tail_seg = tail_seg.rsplit("\r", 1)[-1]
                task.partial_line = tail_seg[-512:]
            else:
                combined = task.partial_line + rendered
                if "\r" in combined:
                    combined = combined.rsplit("\r", 1)[-1]
                task.partial_line = combined[-512:]

            async with task._cond:
                task._cond.notify_all()

        async def _lifecycle() -> None:
            stdout_pump = asyncio.create_task(_pump(proc.stdout, is_stderr=False))
            stderr_pump = asyncio.create_task(_pump(proc.stderr, is_stderr=True))
            task._readers = [stdout_pump, stderr_pump]
            try:
                await proc.wait()
                task.exit_code = proc.returncode
                task.phase = "draining"
                self._write_meta(task)
                async with task._cond:
                    task._cond.notify_all()
                try:
                    await asyncio.wait_for(
                        asyncio.gather(stdout_pump, stderr_pump, return_exceptions=True),
                        timeout=3.0,
                    )
                except asyncio.TimeoutError:
                    task.pipes_still_open = True
                    stdout_pump.cancel()
                    stderr_pump.cancel()
            finally:
                if task._log_fh is not None and not task._log_fh.closed:
                    try:
                        task._log_fh.flush()
                        task._log_fh.close()
                    except Exception:
                        pass
                task.finished_at_mono = time.monotonic()
                task.finished_at_wall = time.time()
                task.phase = "exited"
                self._write_meta(task)
                async with task._cond:
                    task._cond.notify_all()

        task._lifecycle_task = asyncio.create_task(_lifecycle())
        if initial_wait > 0:
            await asyncio.sleep(initial_wait)
        return task

    def active_count(self) -> int:
        return sum(1 for t in self.tasks.values() if t.running)

    def quick_summary(self) -> dict[str, int]:
        running = 0
        waiting = 0
        stalled = 0
        for t in self.tasks.values():
            if not t.running:
                continue
            running += 1
            idle = t.idle_sec
            if _is_interactive_prompt(t.partial_line) and idle >= 2.0:
                waiting += 1
            elif idle >= self.stall_threshold_sec:
                stalled += 1
        return {"running": running, "waiting_input": waiting, "stalled_suspect": stalled}

    async def compute_state(self, task: BackgroundTask, inspect_proc: bool = True) -> dict[str, Any]:
        idle = task.idle_sec
        proc_info: dict[str, Any] | None = None
        if task.phase in ("draining", "exited"):
            detailed_phase = task.phase
        elif _is_interactive_prompt(task.partial_line) and idle >= 2.0:
            detailed_phase = "waiting_input_suspect"
        elif idle < 10.0:
            detailed_phase = "running_active"
        else:
            if inspect_proc and task.pgid:
                proc_info = await _inspect_pgid(task.pgid)
                cpu_delta = (
                    (proc_info["total_cpu_sec"] - task._last_cpu_sec)
                    if task._last_cpu_sec is not None
                    else 0.0
                )
                task._last_cpu_sec = proc_info["total_cpu_sec"]
                if proc_info["has_runnable"] or cpu_delta > 0.05:
                    detailed_phase = "running_quiet_busy"
                elif idle >= self.stall_threshold_sec:
                    detailed_phase = "stalled_suspect"
                else:
                    detailed_phase = "running_quiet"
            else:
                detailed_phase = "stalled_suspect" if idle >= self.stall_threshold_sec else "running_quiet"

        res: dict[str, Any] = {
            "task_id": task.task_id,
            "status": "running" if task.running else "exited",
            "phase": detailed_phase,
            "exit_code": task.exit_code,
            "elapsed_sec": task.elapsed_sec,
            "idle_sec": idle,
            "total_lines": task.total_lines,
            "total_bytes": task.total_bytes,
            "next_offset": task.total_bytes,
            "target": task.target,
            "pipes_still_open": task.pipes_still_open,
        }
        if task.partial_line.strip() and task.running:
            res["partial_line"] = redact_secrets(task.partial_line.strip())[:200]
        if task.note:
            res["note"] = task.note
        if proc_info is not None:
            res["proc_info"] = {
                "child_count": proc_info["child_count"],
                "cpu_sec": proc_info["total_cpu_sec"],
                "active_cmds": proc_info["active_cmds"],
            }
        return res

    def _format_header(self, state: dict[str, Any], extra: str = "") -> str:
        parts = [
            f"task_id={state['task_id']}",
            f"phase={state['phase']}",
            f"exit_code={state['exit_code']}",
            f"elapsed={state['elapsed_sec']}s",
            f"idle={state['idle_sec']}s",
            f"lines={state['total_lines']}",
            f"bytes={state['total_bytes']}",
            f"next_offset={state['next_offset']}",
        ]
        if extra:
            parts.append(extra)
        header = "[" + " | ".join(parts) + "]"
        notes: list[str] = []
        if state.get("partial_line"):
            notes.append(f"[partial_line] {state['partial_line']}")
        if state["phase"] == "waiting_input_suspect":
            notes.append("[hint] Process appears to be waiting for stdin; use task_manage(action='stdin', ...).")
        elif state["phase"] == "stalled_suspect":
            cmds = (state.get("proc_info") or {}).get("active_cmds") or []
            if cmds:
                notes.append(f"[active_cmds] {' ; '.join(cmds)}")
        elif state.get("pipes_still_open"):
            notes.append("[note] Process exited but background child kept stdout/stderr pipe open.")
        if state.get("note"):
            notes.append(f"[note] {state['note']}")
        return header + ("\n" + "\n".join(notes) if notes else "")

    def list_tasks(self) -> list[dict[str, Any]]:
        self._prune()
        out: list[dict[str, Any]] = []
        for t in sorted(self.tasks.values(), key=lambda x: x.started_at_wall, reverse=True):
            idle = t.idle_sec
            if t.phase != "running":
                phase = t.phase
            elif _is_interactive_prompt(t.partial_line) and idle >= 2.0:
                phase = "waiting_input_suspect"
            elif idle < 10.0:
                phase = "running_active"
            elif idle >= self.stall_threshold_sec:
                phase = "stalled_suspect"
            else:
                phase = "running_quiet"
            item: dict[str, Any] = {
                "task_id": t.task_id,
                "status": "running" if t.running else "exited",
                "phase": phase,
                "exit_code": t.exit_code,
                "elapsed_sec": t.elapsed_sec,
                "idle_sec": idle,
                "total_lines": t.total_lines,
                "total_bytes": t.total_bytes,
                "next_offset": t.total_bytes,
                "target": t.target,
                "command": redact_secrets(t.command)[:120],
            }
            if t.partial_line.strip() and t.running:
                item["partial_line"] = redact_secrets(t.partial_line.strip())[:120]
            out.append(item)
        return out

    def get(self, task_id: str) -> BackgroundTask:
        t = self.tasks.get(task_id)
        if t is None:
            raise KeyError(f"Unknown task_id '{task_id}'. Call task_manage(action='list') to inspect tasks.")
        return t

    def _read_bytes_slice(self, log_path: Path, start: int, length: int) -> str:
        if not log_path.is_file() or length <= 0:
            return ""
        with log_path.open("rb") as fh:
            fh.seek(max(0, start))
            data = fh.read(length)
        return data.decode("utf-8", errors="replace")

    async def read_output(
        self,
        task_id: str,
        *,
        offset: int | None = None,
        tail_lines: int = 80,
        start_line: int | None = None,
        end_line: int | None = None,
        grep: str | None = None,
        max_bytes: int = 8192,
        header_extra: str = "",
    ) -> str:
        t = self.get(task_id)
        state = await self.compute_state(t, inspect_proc=True)
        header = self._format_header(state, extra=header_extra)
        budget = max(1024, min(int(max_bytes), 120000))
        want = max(1, min(int(tail_lines), 300))

        if not t.log_path.is_file() or t.total_bytes == 0:
            return f"{header}\n(no output yet)"

        # Mode 1: grep across full persisted log
        if grep:
            try:
                rx = re.compile(grep, re.IGNORECASE)
            except re.error:
                rx = re.compile(re.escape(grep), re.IGNORECASE)
            matches: list[str] = []
            total_matches = 0
            with t.log_path.open("r", encoding="utf-8", errors="replace") as fh:
                for lineno, line in enumerate(fh, 1):
                    text_line = line.rstrip("\r\n")
                    if rx.search(text_line):
                        total_matches += 1
                        if len(matches) < want:
                            matches.append(f"L{lineno}: {text_line}")
            if not matches:
                body = f"(no matches for grep={grep!r} across {t.total_lines} lines)"
            else:
                body = "\n".join(matches)
                if total_matches > len(matches):
                    body += f"\n\n...[showing {len(matches)} of {total_matches} matches]"
            return _truncate(redact_secrets(f"{header}\n{body}"), budget + len(header) + 64)

        # Mode 2: explicit line-range inspection (streaming, never loads full file)
        if start_line is not None or end_line is not None:
            s = max(1, int(start_line)) if start_line is not None else 1
            e = max(s, int(end_line)) if end_line is not None else (s + want - 1)
            picked: list[str] = []
            with t.log_path.open("r", encoding="utf-8", errors="replace") as fh:
                for lineno, line in enumerate(fh, 1):
                    if lineno < s:
                        continue
                    if lineno > e:
                        break
                    picked.append(f"L{lineno}: {line.rstrip(chr(13) + chr(10))}")
            body = "\n".join(picked) if picked else f"(no lines in range {s}..{e})"
            return _truncate(redact_secrets(f"{header}\n{body}"), budget + len(header) + 64)

        # Mode 3: byte-cursor incremental read with Head+Tail burst folding
        if offset is not None:
            cur_size = t.total_bytes
            start_off = max(0, min(int(offset), cur_size))
            delta = cur_size - start_off
            if delta == 0:
                return f"{header}\n(no new output since offset={start_off})"
            if delta <= budget:
                body = self._read_bytes_slice(t.log_path, start_off, delta)
            else:
                head_sz = max(512, int(budget * 0.25))
                tail_sz = max(512, budget - head_sz)
                head_txt = self._read_bytes_slice(t.log_path, start_off, head_sz)
                tail_start = cur_size - tail_sz
                tail_txt = self._read_bytes_slice(t.log_path, tail_start, tail_sz)
                omitted = tail_start - (start_off + head_sz)
                marker = (
                    f"\n... [omitted {omitted} bytes (offsets {start_off + head_sz}..{tail_start}); "
                    f"use offset={start_off + head_sz} or grep=... to inspect] ...\n"
                )
                body = head_txt + marker + tail_txt
            return redact_secrets(f"{header}\n{body}")

        # Mode 4: default tail_lines (seeks near end of file so multi-GB logs stay O(1) RAM)
        file_size = t.log_path.stat().st_size
        window = max(budget * 2, 131072)
        seek_pos = max(0, file_size - window)
        raw_chunk = self._read_bytes_slice(t.log_path, seek_pos, file_size - seek_pos)
        if seek_pos > 0 and "\n" in raw_chunk:
            raw_chunk = raw_chunk.split("\n", 1)[1]
        lines = raw_chunk.splitlines()
        shown = lines[-want:]
        body = "\n".join(shown) if shown else "(no output yet)"
        if t.total_lines > len(shown):
            body += (
                f"\n\n[showing last {len(shown)} of {t.total_lines} lines; "
                f"use offset={t.total_bytes} for incremental reads, or start_line/grep for earlier context]"
            )
        return _truncate(redact_secrets(f"{header}\n{body}"), budget + len(header) + 64)

    async def wait_task(
        self,
        task_id: str,
        *,
        offset: int | None = None,
        wait_sec: int = 25,
        until_regex: str | None = None,
        tail_lines: int = 80,
        max_bytes: int = 8192,
    ) -> str:
        t = self.get(task_id)
        max_wait = max(1, min(int(wait_sec), 55))
        compiled: re.Pattern[str] | None = None
        if until_regex:
            try:
                compiled = re.compile(until_regex)
            except re.error as exc:
                raise ValueError(f"Invalid until_regex: {exc}") from exc

        base_offset = max(0, min(int(offset), t.total_bytes)) if offset is not None else t.total_bytes

        def _regex_matched() -> bool:
            if compiled is None:
                return False
            if t.partial_line and compiled.search(t.partial_line):
                return True
            if t.total_bytes > base_offset:
                scan_len = min(t.total_bytes - base_offset, 262144)
                scan_start = max(base_offset, t.total_bytes - scan_len)
                txt = self._read_bytes_slice(t.log_path, scan_start, scan_len)
                return compiled.search(txt) is not None
            return False

        # Immediate return if already exited or buffered output satisfies condition
        if not t.running:
            return await self.read_output(
                task_id, offset=base_offset, tail_lines=tail_lines, max_bytes=max_bytes, header_extra="wait=exited"
            )
        if compiled is not None and _regex_matched():
            return await self.read_output(
                task_id,
                offset=base_offset,
                tail_lines=tail_lines,
                max_bytes=max_bytes,
                header_extra="wait=matched_regex",
            )
        if compiled is None and offset is not None and t.total_bytes > base_offset:
            return await self.read_output(
                task_id,
                offset=base_offset,
                tail_lines=tail_lines,
                max_bytes=max_bytes,
                header_extra="wait=output_ready",
            )

        deadline = time.monotonic() + max_wait
        reason = "timeout"
        while True:
            if not t.running:
                reason = "exited"
                break
            if compiled is not None and _regex_matched():
                reason = "matched_regex"
                break
            if _is_interactive_prompt(t.partial_line) and t.idle_sec >= 2.0:
                reason = "waiting_input"
                break
            if compiled is None:
                delta = t.total_bytes - base_offset
                if delta >= 4096:
                    reason = "output_ready"
                    break
                if delta > 0 and t.idle_sec >= 1.5:
                    reason = "output_ready"
                    break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                reason = "timeout"
                break
            step = min(remaining, 1.0)
            async with t._cond:
                try:
                    await asyncio.wait_for(t._cond.wait(), timeout=step)
                except asyncio.TimeoutError:
                    pass

        return await self.read_output(
            task_id,
            offset=base_offset,
            tail_lines=tail_lines,
            max_bytes=max_bytes,
            header_extra=f"wait={reason}",
        )

    async def send_stdin(
        self, task_id: str, input_text: str, press_enter: bool = True, tail_lines: int = 80
    ) -> str:
        t = self.get(task_id)
        if not t.running or t.proc is None or t.proc.stdin is None:
            raise RuntimeError(f"Task '{task_id}' is not running (exit_code={t.exit_code}).")
        payload = input_text + ("\n" if press_enter else "")
        t.proc.stdin.write(payload.encode("utf-8"))
        await t.proc.stdin.drain()
        await asyncio.sleep(0.35)
        return await self.read_output(task_id, tail_lines=tail_lines)

    async def kill(self, task_id: str) -> str:
        t = self.get(task_id)
        if not t.running or t.proc is None:
            return f"Task '{task_id}' already exited (exit_code={t.exit_code})."
        await _kill_process_group(t.proc, t.pgid)
        if t._lifecycle_task is not None:
            try:
                await asyncio.wait_for(t._lifecycle_task, timeout=3.5)
            except Exception:
                pass
        return f"Killed task '{task_id}' process group (exit_code={t.exit_code})."


# ---------------------------------------------------------------------------
# v2.4 Text / Code Helpers: ANSI Strip, Outline Extractor, Fuzzy Indentation Patch
# ---------------------------------------------------------------------------
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_OTHER_RE = re.compile(r"\x1b[@-Z\\-_]")


def _strip_ansi(text: str) -> str:
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = _ANSI_OTHER_RE.sub("", text)
    return text.replace("\x07", "")


def _clean_screen(out: str, lines: int, strip_ansi: bool = True, trim: bool = True) -> str:
    if strip_ansi:
        out = _strip_ansi(out)
    want = max(1, min(int(lines), 300))
    rendered = [line.rstrip() for line in out.splitlines()]
    if trim:
        while rendered and rendered[-1] == "":
            rendered.pop()
    return "\n".join(rendered[-want:]) if rendered else ""


_OUTLINE_PATTERNS: dict[str, list[tuple[str, re.Pattern[str]]]] = {
    "js": [
        ("class", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")),
        ("interface", re.compile(r"^\s*(?:export\s+)?(?:interface|type)\s+([A-Za-z_$][\w$]*)")),
        ("fn", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)")),
        ("const_fn", re.compile(r"^\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>")),
    ],
    "go": [
        ("type", re.compile(r"^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b")),
        ("func", re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\([^)]*\)")),
    ],
    "rust": [
        ("type", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|impl)\s+([A-Za-z_]\w*[^{]*)")),
        ("fn", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*\s*(?:<[^>]*>)?\s*\([^)]*\))")),
    ],
    "shell": [
        ("fn", re.compile(r"^\s*(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\s*\)\s*\{?")),
    ],
    "md": [
        ("heading", re.compile(r"^(#{1,4})\s+(.+?)\s*$")),
    ],
    "py_fallback": [
        ("class", re.compile(r"^(\s*)class\s+([A-Za-z_]\w*[^:]*)")),
        ("def", re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*\s*\([^)]*\))")),
    ],
}


def _extract_outline(path: Path, text: str) -> str:
    ext = path.suffix.lower()
    lines = text.splitlines()
    entries: list[str] = []

    if ext == ".py":
        try:
            tree = ast.parse(text)

            def _fmt_args(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
                args = fn_node.args
                parts: list[str] = [a.arg for a in args.posonlyargs]
                if args.posonlyargs:
                    parts.append("/")
                parts.extend(a.arg for a in args.args)
                if args.vararg:
                    parts.append(f"*{args.vararg.arg}")
                elif args.kwonlyargs:
                    parts.append("*")
                parts.extend(a.arg for a in args.kwonlyargs)
                if args.kwarg:
                    parts.append(f"**{args.kwarg.arg}")
                return ", ".join(parts)

            def _walk(body: list[ast.stmt], indent: int = 0) -> None:
                pad = "  " * indent
                for node in body:
                    if isinstance(node, ast.ClassDef):
                        end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
                        entries.append(f"L{node.lineno}-L{end_ln} {pad}class {node.name}")
                        _walk(node.body, indent + 1)
                    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
                        prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
                        sig = _fmt_args(node)
                        entries.append(f"L{node.lineno}-L{end_ln} {pad}{prefix} {node.name}({sig})")

            _walk(tree.body)
            return "\n".join(entries) if entries else "(no top-level classes or functions)"
        except SyntaxError:
            pats = _OUTLINE_PATTERNS["py_fallback"]
            for idx, line in enumerate(lines, 1):
                for kind, rx in pats:
                    if rx.match(line):
                        entries.append(f"L{idx} {line.rstrip()}")
                        break
            return "\n".join(entries) if entries else "(syntax error; no outline symbols matched)"

    if ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
        pats = _OUTLINE_PATTERNS["js"]
    elif ext == ".go":
        pats = _OUTLINE_PATTERNS["go"]
    elif ext == ".rs":
        pats = _OUTLINE_PATTERNS["rust"]
    elif ext in (".sh", ".bash", ".zsh"):
        pats = _OUTLINE_PATTERNS["shell"]
    elif ext in (".md", ".markdown"):
        pats = _OUTLINE_PATTERNS["md"]
    else:
        pats = _OUTLINE_PATTERNS["js"] + _OUTLINE_PATTERNS["go"]

    for idx, line in enumerate(lines, 1):
        for _, rx in pats:
            if rx.match(line):
                entries.append(f"L{idx} {line.rstrip()}")
                break
    return "\n".join(entries) if entries else f"(no outline symbols detected across {len(lines)} lines)"


def _fuzzy_replace(original: str, old_text: str, new_text: str, replace_all: bool = False) -> tuple[str | None, int]:
    """Indentation- and trailing-whitespace-tolerant line-block replacement.
    Requires unique match unless replace_all=True. Preserves original leading indent delta."""
    orig_lines = original.splitlines(keepends=True)
    old_lines = old_text.splitlines()
    if not old_lines or not orig_lines:
        return None, 0
    old_norm = [ln.strip() for ln in old_lines]
    n = len(old_norm)
    matches: list[int] = []
    for i in range(0, len(orig_lines) - n + 1):
        if all(orig_lines[i + j].strip() == old_norm[j] for j in range(n)):
            matches.append(i)
    if not matches:
        return None, 0
    if len(matches) > 1 and not replace_all:
        return None, len(matches)

    def _leading_ws(s: str) -> str:
        return s[: len(s) - len(s.lstrip(" \t"))]

    def _build_replacement(start_idx: int) -> list[str]:
        # Compute indent delta from first non-empty matched line
        base_orig_ws = ""
        base_old_ws = ""
        for j in range(n):
            if old_lines[j].strip():
                base_orig_ws = _leading_ws(orig_lines[start_idx + j])
                base_old_ws = _leading_ws(old_lines[j])
                break
        # Preserve trailing newline style of the last matched line
        last_line = orig_lines[start_idx + n - 1]
        had_nl = last_line.endswith("\n")
        new_lines = new_text.splitlines()
        reindented: list[str] = []
        for idx, nl in enumerate(new_lines):
            if not nl.strip():
                adj = ""
            else:
                nl_ws = _leading_ws(nl)
                if base_old_ws and nl_ws.startswith(base_old_ws):
                    adj = base_orig_ws + nl[len(base_old_ws) :]
                elif not base_old_ws and base_orig_ws:
                    adj = base_orig_ws + nl
                else:
                    adj = nl
            suffix = "\n" if (idx < len(new_lines) - 1 or had_nl or new_text.endswith("\n")) else ""
            reindented.append(adj + suffix)
        if not new_lines and new_text == "":
            return []
        return reindented

    # Apply replacements from back to front so indices stay valid
    result_lines = list(orig_lines)
    applied = 0
    last_end = len(orig_lines) + 1
    for idx in reversed(matches):
        if idx + n > last_end:
            continue
        result_lines[idx : idx + n] = _build_replacement(idx)
        last_end = idx
        applied += 1
    return "".join(result_lines), applied


# ---------------------------------------------------------------------------
# Hardened Terminal Backends: Tmux, iTerm2, Apple Terminal
# ---------------------------------------------------------------------------
class TmuxController:
    name = "tmux"

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock_for(self, sname: str) -> asyncio.Lock:
        if sname not in self._locks:
            self._locks[sname] = asyncio.Lock()
        return self._locks[sname]

    @property
    def available(self) -> bool:
        return shutil.which("tmux") is not None

    async def _run(self, *args: str, stdin_bytes: bytes | None = None) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            "tmux",
            *args,
            stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await proc.communicate(stdin_bytes)
        return proc.returncode or 0, out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")

    async def _ensure_session(self, sname: str) -> None:
        rc, _, _ = await self._run("has-session", "-t", f"={sname}")
        if rc != 0:
            rc2, _, err2 = await self._run("new-session", "-d", "-s", sname, "-x", "200", "-y", "50")
            if rc2 != 0:
                raise RuntimeError(f"Failed to create tmux session '{sname}': {err2.strip()}")

    async def send(
        self,
        command: str = "",
        session_name: str | None = None,
        press_enter: bool = True,
        control_char: str | None = None,
        paste_mode: str = "auto",
    ) -> str:
        if not self.available:
            raise RuntimeError("tmux is not installed (install via: brew install tmux)")
        _validate_send_args(command, control_char)
        sname = _sanitize_session_name(session_name)
        exact_target = f"={sname}:"
        pmode = (paste_mode or "auto").strip().lower()
        if pmode not in ("auto", "bracketed", "raw"):
            raise ValueError(f"Invalid paste_mode '{paste_mode}'; expected 'auto', 'bracketed', or 'raw'")

        async with self._lock_for(sname):
            await self._ensure_session(sname)
            if control_char:
                ch = control_char.strip().lower()
                if len(ch) != 1 or not ("a" <= ch <= "z"):
                    raise ValueError("control_char must be a single letter a-z (e.g. 'c' for Ctrl+C)")
                rc, _, err = await self._run("send-keys", "-t", exact_target, f"C-{ch}")
                if rc != 0:
                    raise RuntimeError(err.strip())
                return f"[tmux] Sent Ctrl+{ch.upper()} to session '{sname}' (attach: tmux attach -t {sname})."

            use_bracketed = (
                pmode == "bracketed"
                or (pmode == "auto" and ("\n" in command or len(command) > 200))
            )
            if use_bracketed:
                buf_name = f"mcp_paste_{secrets.token_hex(6)}"
                rc, _, err = await self._run("load-buffer", "-b", buf_name, "-", stdin_bytes=command.encode("utf-8"))
                if rc != 0:
                    raise RuntimeError(f"tmux load-buffer failed: {err.strip()}")
                rc2, _, err2 = await self._run("paste-buffer", "-p", "-d", "-b", buf_name, "-t", exact_target)
                if rc2 != 0:
                    await self._run("delete-buffer", "-b", buf_name)
                    raise RuntimeError(f"tmux paste-buffer failed: {err2.strip()}")
            else:
                rc, _, err = await self._run("send-keys", "-t", exact_target, "-l", "--", command)
                if rc != 0:
                    raise RuntimeError(err.strip())

            if press_enter:
                if use_bracketed:
                    await asyncio.sleep(0.04)
                rc, _, err = await self._run("send-keys", "-t", exact_target, "Enter")
                if rc != 0:
                    raise RuntimeError(err.strip())
            mode_note = "bracketed" if use_bracketed else "raw"
            return f"[tmux] Sent command ({mode_note}) to session '{sname}' (attach: tmux attach -t {sname})."

    async def read(
        self,
        session_name: str | None = None,
        lines: int = 60,
        strip_ansi: bool = True,
        trim: bool = True,
    ) -> str:
        if not self.available:
            raise RuntimeError("tmux is not installed (install via: brew install tmux)")
        sname = _sanitize_session_name(session_name)
        exact_target = f"={sname}:"
        await self._ensure_session(sname)
        want = max(1, min(lines, 300))
        rc, out, err = await self._run("capture-pane", "-p", "-J", "-t", exact_target, "-S", f"-{want}")
        if rc != 0:
            raise RuntimeError(err.strip())
        cleaned = _clean_screen(out, want, strip_ansi=strip_ansi, trim=trim)
        return cleaned if cleaned else "(empty tmux pane)"


class ITermController:
    name = "iterm2"

    def __init__(self) -> None:
        self._conn: Any = None
        self._conn_lock = asyncio.Lock()
        self._session_locks: dict[str, asyncio.Lock] = {}

    def _lock_for(self, sname: str) -> asyncio.Lock:
        if sname not in self._session_locks:
            self._session_locks[sname] = asyncio.Lock()
        return self._session_locks[sname]

    @property
    def available(self) -> bool:
        return iterm2 is not None and sys.platform == "darwin" and Path("/Applications/iTerm.app").exists()

    async def _get_app(self) -> Any:
        if iterm2 is None or sys.platform != "darwin":
            raise RuntimeError("iTerm2 Python API unavailable (requires macOS + `pip install iterm2`)")
        async with self._conn_lock:
            if self._conn is None:
                self._conn = await iterm2.Connection.async_create()
            try:
                return await iterm2.async_get_app(self._conn)
            except Exception:
                self._conn = await iterm2.Connection.async_create()
                return await iterm2.async_get_app(self._conn)

    async def _find_or_create_session(self, app: Any, session_name: str | None) -> Any:
        target_name = _sanitize_session_name(session_name)
        for win in app.terminal_windows:
            for tab in win.tabs:
                for sess in tab.sessions:
                    tag = await sess.async_get_variable("user.mcp_session_name")
                    if tag == target_name:
                        return sess
        win = app.current_terminal_window
        if win is None:
            win = await iterm2.Window.async_create(self._conn)
            sess = win.current_tab.current_session
        else:
            tab = await win.async_create_tab()
            sess = tab.current_session
        await sess.async_set_name(target_name)
        await sess.async_set_variable("user.mcp_session_name", target_name)
        return sess

    async def send(
        self,
        command: str = "",
        session_name: str | None = None,
        press_enter: bool = True,
        control_char: str | None = None,
        paste_mode: str = "auto",
    ) -> str:
        _validate_send_args(command, control_char)
        sname = _sanitize_session_name(session_name)
        pmode = (paste_mode or "auto").strip().lower()
        if pmode not in ("auto", "bracketed", "raw"):
            raise ValueError(f"Invalid paste_mode '{paste_mode}'; expected 'auto', 'bracketed', or 'raw'")
        async with self._lock_for(sname):
            app = await self._get_app()
            sess = await self._find_or_create_session(app, sname)
            if control_char:
                ch = control_char.strip().lower()
                if len(ch) != 1 or not ("a" <= ch <= "z"):
                    raise ValueError("control_char must be a single letter a-z (e.g. 'c' for Ctrl+C)")
                await sess.async_send_text(chr(ord(ch) - ord("a") + 1))
                return f"[iterm2] Sent Ctrl+{ch.upper()} to session '{sname}'."

            use_bracketed = (
                pmode == "bracketed"
                or (pmode == "auto" and ("\n" in command or len(command) > 200))
            )
            if use_bracketed:
                payload = f"\x1b[200~{command}\x1b[201~"
                for i in range(0, len(payload), 512):
                    await sess.async_send_text(payload[i : i + 512])
                    await asyncio.sleep(0.02)
            else:
                await sess.async_send_text(command)
            if press_enter:
                await asyncio.sleep(0.04)
                await sess.async_send_text("\r")
            return f"[iterm2] Sent command ({'bracketed' if use_bracketed else 'raw'}) to session '{sname}'."

    async def read(
        self,
        session_name: str | None = None,
        lines: int = 60,
        strip_ansi: bool = True,
        trim: bool = True,
    ) -> str:
        sname = _sanitize_session_name(session_name)
        async with self._lock_for(sname):
            app = await self._get_app()
            sess = await self._find_or_create_session(app, sname)
            line_info = await sess.async_get_line_info()
            total_lines = line_info.scrollback_buffer_height + line_info.mutable_area_height
            first_line = line_info.overflow
            want = max(1, min(lines, 300))
            start = max(first_line, first_line + total_lines - want)
            count = (first_line + total_lines) - start
            contents = await sess.async_get_contents(start, count)
            raw = "\n".join(line.string for line in contents)
            cleaned = _clean_screen(raw, want, strip_ansi=strip_ansi, trim=trim)
            return cleaned if cleaned else "(empty terminal screen)"


class AppleTerminalController:
    name = "terminal"

    @property
    def available(self) -> bool:
        return sys.platform == "darwin" and shutil.which("osascript") is not None

    async def _osascript(self, script: str, *args: str) -> str:
        proc = await asyncio.create_subprocess_exec(
            "osascript",
            "-e",
            script,
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await proc.communicate()
        if proc.returncode != 0:
            raise RuntimeError(f"osascript error: {err.decode('utf-8', errors='replace').strip()}")
        return out.decode("utf-8", errors="replace")

    async def send(
        self,
        command: str = "",
        session_name: str | None = None,
        press_enter: bool = True,
        control_char: str | None = None,
        paste_mode: str = "auto",
    ) -> str:
        _validate_send_args(command, control_char)
        if control_char:
            raise RuntimeError("macOS Terminal.app does not reliably support control_char; install tmux instead.")
        script = """
on run argv
    set cmdText to item 1 of argv
    tell application "Terminal"
        if (count of windows) is 0 then
            do script cmdText
        else
            do script cmdText in front window
        end if
    end tell
end run
"""
        await self._osascript(script, command)
        return "[terminal] Sent command to macOS Terminal.app front window."

    async def read(
        self,
        session_name: str | None = None,
        lines: int = 60,
        strip_ansi: bool = True,
        trim: bool = True,
    ) -> str:
        script = """
tell application "Terminal"
    if (count of windows) is 0 then
        return ""
    end if
    return contents of selected tab of front window
end tell
"""
        out = await self._osascript(script)
        cleaned = _clean_screen(out, lines, strip_ansi=strip_ansi, trim=trim)
        return cleaned if cleaned else "(empty Terminal.app window)"


# ---------------------------------------------------------------------------
# Main Agent
# ---------------------------------------------------------------------------
class MacAgent:
    def __init__(self, config: dict[str, Any], cfg_path: Path | None = None) -> None:
        self.cfg_path = cfg_path
        self.node_id: str = str(config["node_id"])
        self.hub_ws_url: str = str(config["hub_ws_url"])
        self.agent_token: str = str(config["agent_token"])
        self.proxy_url: str | None = config.get("proxy_url") or None
        self.terminal_backend_pref: str = str(config.get("terminal_backend", "auto")).lower()

        self._iterm = ITermController()
        self._tmux = TmuxController()
        self._terminal = AppleTerminalController()
        self.term = self._select_terminal_backend()
        self.tasks = TaskManager(
            log_dir=config.get("task_log_dir") or os.getenv("AGENT_TASK_DIR") or "~/mcp-agent/tasks",
            max_tasks=int(config.get("task_retention_count", 50)),
            retention_hours=float(config.get("task_retention_hours", 168)),
            stall_threshold_sec=float(config.get("task_stall_threshold_sec", 60)),
        )
        self._in_flight_rpcs = 0
        self._file_locks: dict[str, asyncio.Lock] = {}
        self._active_ws: aiohttp.ClientWebSocketResponse | None = None
        self._active_mode_tag: str = "via:direct" if self.proxy_url is None else "via:proxy"
        self._active_caps: list[str] = []
        self._ws_rtt_samples: collections.deque[float] = collections.deque(maxlen=20)
        self._reconnect_count: int = 0
        self._has_connected_once: bool = False
        self._last_disconnect_reason: str = ""
        self._ssh_check_cache: dict[str, Any] = {}
        self._ssh_check_cache_ts: float = 0.0
        self._ssh_check_cache_keys: tuple[str, ...] = ()
        self._last_health_summary: dict[str, Any] = {}
        self._git_pulse_cache: tuple[float, list[dict[str, Any]]] = (0.0, [])
        self._config_sha256: str = ""
        self._apply_reloadable_config(config)

    def _compute_config_sha256(self) -> str:
        if self.cfg_path is not None and self.cfg_path.is_file():
            try:
                return hashlib.sha256(self.cfg_path.read_bytes()).hexdigest()[:12]
            except Exception:
                pass
        raw = json.dumps(
            {
                "node_id": self.node_id,
                "hub_ws_url": self.hub_ws_url,
                "proxy_url": self.proxy_url,
                "allowed_roots": [str(p) for p in self.allowed_roots],
                "ssh_targets": sorted(self.ssh_targets.keys()),
                "presets": sorted(self.presets.keys()),
            },
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:12]

    def _apply_reloadable_config(self, config: dict[str, Any]) -> None:
        self.max_output_bytes: int = int(config.get("max_output_bytes", 8192))
        self.max_line_chars: int = int(config.get("max_line_chars", 800))
        raw_cwd = config.get("default_cwd") or "~"
        self.default_cwd: str = str(Path(raw_cwd).expanduser())
        self.allowed_roots: list[Path] = [
            Path(p).expanduser().resolve() for p in (config.get("allowed_roots") or ["~/workspace", "/tmp"])
        ]
        self.denied_file_patterns: list[str] = list(
            config.get("denied_file_patterns") or DEFAULT_DENIED_FILE_PATTERNS
        )
        self.ssh_targets: dict[str, dict[str, Any]] = config.get("ssh_targets") or {}
        raw_presets = config.get("presets") or {}
        self.presets: dict[str, str] = (
            {str(k).strip(): str(v).strip() for k, v in raw_presets.items() if str(k).strip() and str(v).strip()}
            if isinstance(raw_presets, dict)
            else {}
        )
        patterns = config.get("blocked_command_patterns") or DEFAULT_BLOCKED_PATTERNS
        self.blocked_regexes = [re.compile(p, re.IGNORECASE) for p in patterns]

        self.proxy_fallback_direct: bool = bool(config.get("proxy_fallback_direct", True))
        self.proxy_fail_threshold: int = max(1, int(config.get("proxy_fail_threshold", 3)))
        self.proxy_probe_interval: float = max(10.0, float(config.get("proxy_probe_interval", 30.0)))
        self.proxy_recover_successes: int = max(1, int(config.get("proxy_recover_successes", 2)))
        self.proxy_max_rtt_ms: float = max(0.0, float(config.get("proxy_max_rtt_ms", 0)))
        self.ssh_check_cache_sec: float = max(10.0, float(config.get("ssh_check_cache_sec", 300)))
        self.fallback_dns_servers: list[str] = list(
            config.get("fallback_dns_servers") or ["223.5.5.5", "119.29.29.29"]
        )
        self.tasks.configure(
            log_dir=config.get("task_log_dir") or os.getenv("AGENT_TASK_DIR") or "~/mcp-agent/tasks",
            max_tasks=int(config.get("task_retention_count", 50)),
            retention_hours=float(config.get("task_retention_hours", 168)),
            stall_threshold_sec=float(config.get("task_stall_threshold_sec", 60)),
        )
        self._config_sha256 = self._compute_config_sha256()

    def _parse_proxy_host_port(self) -> tuple[str, int] | None:
        if not self.proxy_url:
            return None
        parsed = urllib.parse.urlparse(self.proxy_url)
        if not parsed.hostname:
            return None
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return parsed.hostname, port

    def _hub_http_healthz_url(self) -> str:
        parsed = urllib.parse.urlparse(self.hub_ws_url)
        scheme = "https" if parsed.scheme == "wss" else "http"
        return f"{scheme}://{parsed.netloc}/healthz"

    def _ws_rtt_avg_ms(self) -> float | None:
        if not self._ws_rtt_samples:
            return None
        return round(sum(self._ws_rtt_samples) / len(self._ws_rtt_samples), 1)

    def _ws_rtt_max_ms(self) -> float | None:
        if not self._ws_rtt_samples:
            return None
        return round(max(self._ws_rtt_samples), 1)

    def reload_config(self) -> None:
        if self.cfg_path is None or not self.cfg_path.is_file():
            return
        try:
            with self.cfg_path.open("r", encoding="utf-8") as fh:
                new_cfg = yaml.safe_load(fh) or {}
            self._apply_reloadable_config(new_cfg)
            self._ssh_check_cache_ts = 0.0
            logger.info(
                "Hot-reloaded config from %s (ssh_targets=%s, allowed_roots=%d, sha=%s)",
                self.cfg_path,
                sorted(self.ssh_targets.keys()),
                len(self.allowed_roots),
                self._config_sha256,
            )
            ws = self._active_ws
            if ws is not None and not ws.closed:
                try:
                    loop = asyncio.get_running_loop()
                    loop.create_task(self._push_reload_sync(ws))
                except RuntimeError:
                    pass
        except Exception as exc:
            logger.error("Failed to hot-reload config: %s", exc)

    async def _push_reload_sync(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        try:
            if ws.closed:
                return
            await ws.send_json(
                {
                    "type": "hello_update",
                    "capabilities": self._active_caps,
                    "ssh_targets": sorted(self.ssh_targets.keys()),
                    "presets": sorted(self.presets.keys()),
                    "config_sha256": self._config_sha256,
                    "active_tasks": self.tasks.active_count(),
                }
            )
            await self._push_health_update(ws, force_ssh=True)
        except Exception as exc:
            logger.debug("Failed to push reload sync to Hub: %s", exc)

    def _select_terminal_backend(self) -> Any:
        pref = self.terminal_backend_pref
        if pref == "none":
            return None
        if pref == "tmux":
            return self._tmux
        if pref == "iterm2":
            return self._iterm
        if pref == "terminal":
            return self._terminal
        if self._iterm.available:
            return self._iterm
        if self._tmux.available:
            return self._tmux
        if self._terminal.available:
            return self._terminal
        return self._tmux

    def _check_command_safe(self, command: str) -> str | None:
        for rx in self.blocked_regexes:
            if rx.search(command):
                return f"Command blocked by agent safety policy (matched pattern: {rx.pattern})"
        stripped = _SSH_I_FLAG_RE.sub(" ", command)
        if _KEY_EXFIL_CMD_RE.search(stripped) and _PRIVATE_KEY_REF_RE.search(stripped):
            return "Command blocked by agent safety policy (private key read/exfiltration denied; use -i for SSH/SCP auth)"
        return None

    def _spill_output_dir(self) -> Path:
        return (self.tasks.log_dir / "outputs").resolve()

    def _prune_spill_files(self, out_dir: Path, max_files: int = 50, max_age_sec: float = 86400.0) -> None:
        try:
            now = time.time()
            files = sorted(
                (p for p in out_dir.iterdir() if p.is_file() and p.suffix == ".log"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            for idx, p in enumerate(files):
                try:
                    age = now - p.stat().st_mtime
                    if idx >= max_files or age > max_age_sec:
                        p.unlink(missing_ok=True)
                except Exception:
                    pass
        except Exception:
            pass

    def _shape_and_spill_output(
        self,
        text: str,
        max_bytes: int,
        *,
        label: str = "cli",
        raw: bool = False,
        spill_source: str | None = None,
    ) -> str:
        """Clean ANSI/progress/duplicates, redact secrets, and spill full text to 0600 file if over budget."""
        processed = text if raw else _clean_cli_output(text, max_line_chars=self.max_line_chars)
        redacted = redact_secrets(processed.strip())
        encoded = redacted.encode("utf-8", errors="replace")
        if len(encoded) <= max_bytes:
            return redacted

        spill_text = redact_secrets((spill_source if spill_source is not None else processed).strip())
        spill_bytes = len(spill_text.encode("utf-8", errors="replace"))
        spill_hint = ""
        try:
            out_dir = self._spill_output_dir()
            out_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(out_dir, 0o700)
            except Exception:
                pass
            safe_lbl = re.sub(r"[^a-zA-Z0-9_-]", "", label)[:16] or "cli"
            fname = f"{int(time.time())}_{secrets.token_hex(4)}_{safe_lbl}.log"
            spill_path = out_dir / fname
            spill_path.write_text(spill_text, encoding="utf-8")
            try:
                os.chmod(spill_path, 0o600)
            except Exception:
                pass
            self._prune_spill_files(out_dir)
            spill_hint = (
                f"\n[full output ({spill_bytes} bytes) saved to {spill_path}; "
                "use fs_read(start_line/end_line) or fs_search to inspect]"
            )
        except Exception as exc:
            logger.debug("Failed to spill oversized output: %s", exc)

        shaped, _ = _truncate_head_tail(redacted, max_bytes, head_ratio=0.25)
        return shaped + spill_hint

    def _resolve_allowed_path(self, raw_path: str, *, allow_spill_read: bool = False) -> Path:
        target = Path(raw_path).expanduser().resolve()
        for pat in self.denied_file_patterns:
            if fnmatch.fnmatch(target.name, pat):
                raise PermissionError(f"Access to sensitive file '{target.name}' is blocked by agent policy.")
        roots = list(self.allowed_roots)
        if allow_spill_read:
            roots.append(self._spill_output_dir())
        for root in roots:
            try:
                target.relative_to(root)
                return target
            except ValueError:
                continue
        roots_str = ", ".join(str(r) for r in self.allowed_roots)
        raise PermissionError(f"Path '{target}' is outside allowed_roots: [{roots_str}]")

    def _lock_for_file(self, path: Path) -> asyncio.Lock:
        key = str(path)
        if key not in self._file_locks:
            self._file_locks[key] = asyncio.Lock()
        return self._file_locks[key]

    async def _spawn_cli(
        self, command: str, ssh_target: str, shell: str | None, cwd: str | None
    ) -> asyncio.subprocess.Process:
        env = {**os.environ, **NON_INTERACTIVE_ENV}
        if ssh_target:
            cfg = self.ssh_targets.get(ssh_target)
            if not cfg:
                raise ValueError(
                    f"Unknown ssh_target '{ssh_target}'. Configured: {sorted(self.ssh_targets.keys())}"
                )
            argv = [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "StrictHostKeyChecking=accept-new",
            ]
            if cfg.get("port"):
                argv.extend(["-p", str(cfg["port"])])
            if cfg.get("key_path"):
                argv.extend(["-i", str(Path(cfg["key_path"]).expanduser())])
            user_host = f"{cfg['user']}@{cfg['host']}" if cfg.get("user") else str(cfg["host"])
            argv.extend([user_host, command])
            return await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                start_new_session=True,
            )

        work_dir = str(Path(cwd).expanduser()) if cwd else self.default_cwd
        if shell == "bash":
            shell_bin = shutil.which("bash") or "/bin/bash"
            return await asyncio.create_subprocess_exec(
                shell_bin,
                "-c",
                command,
                cwd=work_dir,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
        if shell == "zsh":
            shell_bin = shutil.which("zsh") or "/bin/zsh"
            return await asyncio.create_subprocess_exec(
                shell_bin,
                "-c",
                command,
                cwd=work_dir,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
        return await asyncio.create_subprocess_shell(
            command,
            cwd=work_dir,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            start_new_session=True,
        )

    async def handle_exec_cli(self, params: dict[str, Any]) -> dict[str, Any]:
        preset_name = str(params.get("preset") or "").strip()
        command = str(params.get("command", "")).strip()
        if preset_name:
            if preset_name not in self.presets:
                avail = sorted(self.presets.keys())
                return {
                    "ok": False,
                    "error": f"Unknown preset '{preset_name}'. Configured presets: {avail}",
                }
            command = self.presets[preset_name]
        if not command:
            return {"ok": False, "error": "Empty command (provide 'command' or 'preset')"}
        blocked = self._check_command_safe(command)
        if blocked:
            logger.warning("BLOCKED exec_cli: %s", command)
            return {"ok": False, "error": blocked}

        timeout = max(1, min(int(params.get("timeout", 30)), 120))
        ssh_target = (params.get("ssh_target") or "").strip()
        shell = (params.get("shell") or "").strip().lower() or None
        cwd = params.get("cwd")
        background = bool(params.get("background", False))
        promote_on_timeout = bool(params.get("promote_on_timeout", False))
        grep_pat = (params.get("grep") or "").strip() or None
        tail_lines_val = params.get("tail_lines")
        tail_lines = max(1, min(int(tail_lines_val), 2000)) if tail_lines_val is not None else None
        raw_mode = bool(params.get("raw", False))
        req_max_bytes = params.get("max_bytes")
        out_budget = (
            max(512, min(int(req_max_bytes), 65536))
            if req_max_bytes is not None
            else self.max_output_bytes
        )
        compiled_grep: re.Pattern[str] | None = None
        if grep_pat:
            try:
                compiled_grep = re.compile(grep_pat, re.IGNORECASE)
            except re.error as exc:
                return {"ok": False, "error": f"Invalid grep regex: {exc}"}

        t0 = time.monotonic()
        ssh_hop_ms: int | None = None
        if ssh_target:
            cached_ssh = self._ssh_check_cache.get(ssh_target)
            if isinstance(cached_ssh, dict) and cached_ssh.get("ssh_rtt_ms") is not None:
                try:
                    ssh_hop_ms = int(round(float(cached_ssh["ssh_rtt_ms"])))
                except (TypeError, ValueError):
                    pass

        proc = await self._spawn_cli(command, ssh_target, shell, cwd)

        if background:
            task = await self.tasks.start(proc, command, ssh_target or "local")
            agent_exec_ms = int((time.monotonic() - t0) * 1000)
            logger.info("exec_cli[bg] task_id=%s target=%s cmd=%r", task.task_id, task.target, command)
            t_san0 = time.monotonic()
            preview = await self.tasks.read_output(
                task.task_id, tail_lines=tail_lines or 40, grep=grep_pat, max_bytes=out_budget
            )
            t_ctx = _RPC_TIMINGS_CTX.get()
            if t_ctx is not None:
                t_ctx["agent_exec_ms"] = agent_exec_ms
                t_ctx["sanitize_ms"] = int((time.monotonic() - t_san0) * 1000)
                if ssh_hop_ms is not None:
                    t_ctx["ssh_hop_ms"] = ssh_hop_ms
            return {"ok": True, "output": preview}

        if promote_on_timeout:
            task = await self.tasks.start(proc, command, ssh_target or "local", initial_wait=0.0)
            deadline = time.monotonic() + timeout
            while task.running:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                async with task._cond:
                    try:
                        await asyncio.wait_for(task._cond.wait(), timeout=min(rem, 1.0))
                    except asyncio.TimeoutError:
                        pass
            agent_exec_ms = int((time.monotonic() - t0) * 1000)
            t_san0 = time.monotonic()
            if not task.running:
                out = await self.tasks.read_output(
                    task.task_id,
                    offset=0 if tail_lines is None else None,
                    tail_lines=tail_lines or 80,
                    grep=grep_pat,
                    max_bytes=out_budget,
                )
                t_ctx = _RPC_TIMINGS_CTX.get()
                if t_ctx is not None:
                    t_ctx["agent_exec_ms"] = agent_exec_ms
                    t_ctx["sanitize_ms"] = int((time.monotonic() - t_san0) * 1000)
                    if ssh_hop_ms is not None:
                        t_ctx["ssh_hop_ms"] = ssh_hop_ms
                logger.info(
                    "exec_cli[promote] target=%s rc=%s elapsed=%ss cmd=%r",
                    ssh_target or "local",
                    task.exit_code,
                    task.elapsed_sec,
                    command,
                )
                return {"ok": task.exit_code == 0, "output": out, "error": out}
            preview = await self.tasks.read_output(
                task.task_id, offset=0, grep=grep_pat, max_bytes=out_budget
            )
            t_ctx = _RPC_TIMINGS_CTX.get()
            if t_ctx is not None:
                t_ctx["agent_exec_ms"] = agent_exec_ms
                t_ctx["sanitize_ms"] = int((time.monotonic() - t_san0) * 1000)
                if ssh_hop_ms is not None:
                    t_ctx["ssh_hop_ms"] = ssh_hop_ms
            banner = (
                f"[promoted_to_background after {timeout}s — process kept running; "
                f"use task_manage(action='wait', task_id='{task.task_id}', offset={task.total_bytes}) to continue]\n"
            )
            logger.info("exec_cli[promoted] task_id=%s target=%s cmd=%r", task.task_id, task.target, command)
            return {"ok": True, "output": banner + preview}

        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            await _kill_process_group(proc, proc.pid)
            t_ctx = _RPC_TIMINGS_CTX.get()
            if t_ctx is not None:
                t_ctx["agent_exec_ms"] = int((time.monotonic() - t0) * 1000)
                if ssh_hop_ms is not None:
                    t_ctx["ssh_hop_ms"] = ssh_hop_ms
            return {
                "ok": False,
                "error": (
                    f"Command timed out after {timeout}s and process group was terminated "
                    "(tip: use background=true or promote_on_timeout=true for long tasks)"
                ),
            }

        t_exec_end = time.monotonic()
        agent_exec_ms = int((t_exec_end - t0) * 1000)
        elapsed = round(t_exec_end - t0, 2)
        stdout = stdout_b.decode("utf-8", errors="replace")
        stderr = stderr_b.decode("utf-8", errors="replace")
        body = stdout
        if stderr:
            body = f"{body}\n--- stderr ---\n{stderr}" if body else f"--- stderr ---\n{stderr}"
        raw_body = body
        if not raw_mode:
            body = _clean_cli_output(body, max_line_chars=self.max_line_chars)

        filter_notes: list[str] = []
        if compiled_grep is not None:
            all_lines = body.splitlines()
            matched = [ln for ln in all_lines if compiled_grep.search(ln)]
            filter_notes.append(f"grep={len(matched)}/{len(all_lines)}")
            body = "\n".join(matched)
        if tail_lines is not None:
            all_lines = body.splitlines()
            if len(all_lines) > tail_lines:
                filter_notes.append(f"tail={tail_lines}/{len(all_lines)}")
                body = "\n".join(all_lines[-tail_lines:])

        meta_parts = [f"exit_code={proc.returncode}", f"elapsed={elapsed}s"]
        if preset_name:
            meta_parts.append(f"preset={preset_name}")
        meta_parts.extend(filter_notes)
        combined = f"[{' | '.join(meta_parts)}]\n{body}" if body else f"[{' | '.join(meta_parts)}]"
        spill_combined = f"[{' | '.join(meta_parts)}]\n{raw_body}" if raw_body else combined
        logger.info("exec_cli target=%s rc=%s elapsed=%ss cmd=%r", ssh_target or "local", proc.returncode, elapsed, command)
        cleaned = self._shape_and_spill_output(
            combined, out_budget, label=preset_name or "cli", raw=True, spill_source=spill_combined
        )
        agent_sanitize_ms = int((time.monotonic() - t_exec_end) * 1000)
        t_ctx = _RPC_TIMINGS_CTX.get()
        if t_ctx is not None:
            t_ctx["agent_exec_ms"] = agent_exec_ms
            t_ctx["sanitize_ms"] = agent_sanitize_ms
            if ssh_hop_ms is not None:
                t_ctx["ssh_hop_ms"] = ssh_hop_ms
        return {"ok": proc.returncode == 0, "output": cleaned, "error": cleaned}

    async def handle_task_manage(self, params: dict[str, Any]) -> dict[str, Any]:
        action = str(params.get("action", "")).strip().lower()
        task_id = str(params.get("task_id", "")).strip()
        if action == "list":
            return {"ok": True, "output": self.tasks.list_tasks()}
        if not task_id:
            return {"ok": False, "error": f"task_id is required for action='{action}'"}
        if action == "status":
            t = self.tasks.get(task_id)
            state = await self.tasks.compute_state(t, inspect_proc=True)
            return {"ok": True, "output": state}
        req_max_bytes = params.get("max_bytes")
        out_budget = (
            max(1024, min(int(req_max_bytes), 65536))
            if req_max_bytes is not None
            else self.max_output_bytes
        )
        if action == "read":
            offset_val = params.get("offset")
            start_line_val = params.get("start_line")
            end_line_val = params.get("end_line")
            out = await self.tasks.read_output(
                task_id,
                offset=int(offset_val) if offset_val is not None else None,
                tail_lines=int(params.get("tail_lines", 80)),
                start_line=int(start_line_val) if start_line_val is not None else None,
                end_line=int(end_line_val) if end_line_val is not None else None,
                grep=str(params["grep"]) if params.get("grep") else None,
                max_bytes=out_budget,
            )
            return {"ok": True, "output": out}
        if action == "wait":
            offset_val = params.get("offset")
            out = await self.tasks.wait_task(
                task_id,
                offset=int(offset_val) if offset_val is not None else None,
                wait_sec=int(params.get("wait_sec", 25)),
                until_regex=str(params["until_regex"]) if params.get("until_regex") else None,
                tail_lines=int(params.get("tail_lines", 80)),
                max_bytes=out_budget,
            )
            return {"ok": True, "output": out}
        if action == "stdin":
            input_text = str(params.get("input_text", ""))
            press_enter = bool(params.get("press_enter", True))
            out = await self.tasks.send_stdin(
                task_id, input_text, press_enter=press_enter, tail_lines=int(params.get("tail_lines", 80))
            )
            logger.info("task_manage stdin task_id=%s bytes=%d", task_id, len(input_text))
            return {"ok": True, "output": _truncate(redact_secrets(out), out_budget)}
        if action == "kill":
            msg = await self.tasks.kill(task_id)
            logger.info("task_manage kill task_id=%s", task_id)
            return {"ok": True, "output": msg}
        return {"ok": False, "error": f"Unknown task_manage action: {action}"}

    async def handle_iterm_send(self, params: dict[str, Any]) -> dict[str, Any]:
        if self.term is None:
            return {"ok": False, "error": "Interactive terminal control is disabled on this node"}
        command = str(params.get("command", ""))
        control_char = params.get("control_char")
        if command:
            blocked = self._check_command_safe(command)
            if blocked:
                logger.warning("BLOCKED terminal send: %s", command)
                return {"ok": False, "error": blocked}

        session_name = params.get("session_name")
        press_enter = bool(params.get("press_enter", True))
        paste_mode = str(params.get("paste_mode", "auto") or "auto").strip().lower()
        wait_sec = max(0, min(int(params.get("wait_sec", 0) or 0), 45))
        until_regex = params.get("until_regex")
        tail_lines = max(1, min(int(params.get("tail_lines", 60) or 60), 300))
        strip_ansi = bool(params.get("strip_ansi", True))

        compiled_rx: re.Pattern[str] | None = None
        if until_regex:
            try:
                compiled_rx = re.compile(str(until_regex))
            except re.error as exc:
                return {"ok": False, "error": f"Invalid until_regex: {exc}"}

        baseline_hash = ""
        if wait_sec > 0:
            try:
                base_screen = await self.term.read(
                    session_name=session_name, lines=tail_lines, strip_ansi=strip_ansi, trim=True
                )
                baseline_hash = hashlib.sha256(base_screen.encode("utf-8", errors="replace")).hexdigest()
            except Exception:
                baseline_hash = ""

        msg = await self.term.send(
            command=command,
            session_name=session_name,
            press_enter=press_enter,
            control_char=control_char,
            paste_mode=paste_mode,
        )
        logger.info(
            "term_send backend=%s session=%s mode=%s wait=%ds ctrl=%s cmd=%r",
            self.term.name,
            session_name or "mcp",
            paste_mode,
            wait_sec,
            control_char,
            command,
        )
        if wait_sec <= 0:
            return {"ok": True, "output": msg}

        t0 = time.monotonic()
        deadline = t0 + wait_sec
        last_hash = baseline_hash
        last_change_ts = t0
        changed_from_baseline = False
        latest_screen = ""
        reason = "timeout"

        while True:
            await asyncio.sleep(0.3)
            latest_screen = await self.term.read(
                session_name=session_name, lines=tail_lines, strip_ansi=strip_ansi, trim=True
            )
            cur_hash = hashlib.sha256(latest_screen.encode("utf-8", errors="replace")).hexdigest()
            now = time.monotonic()
            if cur_hash != last_hash:
                last_hash = cur_hash
                last_change_ts = now
                if cur_hash != baseline_hash:
                    changed_from_baseline = True
            if compiled_rx is not None and compiled_rx.search(latest_screen):
                reason = "regex_matched"
                break
            if compiled_rx is None and changed_from_baseline and (now - last_change_ts) >= 1.2:
                reason = "settled"
                break
            if now >= deadline:
                reason = "timeout"
                break

        elapsed = round(time.monotonic() - t0, 2)
        combined = f"{msg}\n[wait={reason} | elapsed={elapsed}s]\n{latest_screen}"
        return {"ok": True, "output": _truncate(redact_secrets(combined), self.max_output_bytes)}

    async def handle_iterm_read(self, params: dict[str, Any]) -> dict[str, Any]:
        if self.term is None:
            return {"ok": False, "error": "Interactive terminal control is disabled on this node"}
        lines = int(params.get("lines", 60))
        strip_ansi = bool(params.get("strip_ansi", True))
        trim = bool(params.get("trim", True))
        out = await self.term.read(
            session_name=params.get("session_name"),
            lines=lines,
            strip_ansi=strip_ansi,
            trim=trim,
        )
        return {"ok": True, "output": _truncate(redact_secrets(out), self.max_output_bytes)}

    def _read_single_file(
        self,
        raw_path: str,
        *,
        start_line: int | None,
        end_line: int | None,
        mode: str,
        budget: int,
        batch_mode: bool,
    ) -> dict[str, Any]:
        try:
            path = self._resolve_allowed_path(raw_path, allow_spill_read=True)
        except Exception as exc:
            return {"ok": False, "path": raw_path, "error": str(exc)}
        if not path.is_file():
            return {"ok": False, "path": str(path), "error": f"File not found: {path}"}

        file_size = path.stat().st_size
        if batch_mode and file_size > 10 * 1024 * 1024 and start_line is None and end_line is None:
            return {
                "ok": False,
                "path": str(path),
                "skipped": "file_too_large",
                "error": f"Skipped file >10MB ({file_size} bytes); pass start_line/end_line to inspect ranges.",
            }

        with path.open("rb") as fh:
            head_probe = fh.read(8192)
        if b"\x00" in head_probe:
            return {
                "ok": False,
                "path": str(path),
                "skipped": "binary_file",
                "error": f"Skipped binary file (NUL byte detected): {path}",
            }

        if mode == "outline":
            read_cap = min(file_size, 1024 * 1024)
            with path.open("rb") as fh:
                raw_b = fh.read(read_cap)
            text = raw_b.decode("utf-8", errors="replace")
            outline = _extract_outline(path, text)
            note = f" (parsed first {read_cap} bytes)" if file_size > read_cap else ""
            header = f"[{path} outline{note}]\n"
            out = _truncate(redact_secrets(header + outline), budget)
            return {"ok": True, "path": str(path), "output": out}

        s = max(1, int(start_line)) if start_line is not None else 1
        if start_line is None and end_line is None:
            e: int | None = 60 if batch_mode else 120
        else:
            e = int(end_line) if end_line is not None else None
        if e is not None and e < s:
            return {"ok": False, "path": str(path), "error": f"end_line ({e}) must be >= start_line ({s})"}

        numbered: list[str] = []
        acc_bytes = 0
        last_seen_line = 0
        shown_end = s - 1
        reached_eof = True
        header_reserve = 128
        hint_reserve = 96
        body_budget = max(128, budget - header_reserve - hint_reserve)
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, raw_line in enumerate(fh, 1):
                last_seen_line = idx
                if idx < s:
                    continue
                if e is not None and idx > e:
                    reached_eof = False
                    break
                item = f"{idx}: {raw_line.rstrip(chr(13) + chr(10))}"
                item_bytes = len(item.encode("utf-8", errors="replace")) + 1
                if numbered and (acc_bytes + item_bytes > body_budget):
                    reached_eof = False
                    break
                numbered.append(item)
                acc_bytes += item_bytes
                shown_end = idx
            if not reached_eof and file_size <= 2 * 1024 * 1024:
                last_seen_line += sum(1 for _ in fh)
                total_label = str(last_seen_line)
            else:
                total_label = str(last_seen_line) if reached_eof else f">={last_seen_line}"

        if not numbered and s > last_seen_line and last_seen_line > 0:
            return {
                "ok": False,
                "path": str(path),
                "error": f"start_line {s} exceeds total lines ({last_seen_line}) in {path}",
            }
        if not numbered:
            shown_end = s
        header = f"[{path} lines {s}-{shown_end} of {total_label}]\n"
        out = redact_secrets(header + "\n".join(numbered))
        if len(out.encode("utf-8", errors="replace")) > max(64, budget - hint_reserve):
            out = _truncate(out, max(64, budget - hint_reserve))
        if not reached_eof:
            out += f"\n...[truncated; next_start_line={shown_end + 1} | tip: pass start_line/end_line or mode='outline']"
        return {"ok": True, "path": str(path), "output": out}

    async def handle_fs_read(self, params: dict[str, Any]) -> dict[str, Any]:
        raw_path = params.get("path")
        raw_paths = params.get("paths")
        has_single = bool(raw_path)
        has_batch = isinstance(raw_paths, list) and len(raw_paths) > 0
        if has_single == has_batch:
            return {"ok": False, "error": "Provide exactly one of 'path' (single file) or 'paths' (non-empty array)."}

        mode = str(params.get("mode", "content") or "content").strip().lower()
        if mode not in ("content", "outline"):
            return {"ok": False, "error": f"Invalid mode '{mode}'; expected 'content' or 'outline'."}
        raw_max_bytes = params.get("max_bytes")
        max_bytes = max(1, min(int(raw_max_bytes if raw_max_bytes is not None else 8192), 131072))

        if has_single:
            res = self._read_single_file(
                str(raw_path),
                start_line=params.get("start_line"),
                end_line=params.get("end_line"),
                mode=mode,
                budget=max_bytes,
                batch_mode=False,
            )
            if not res["ok"]:
                return {"ok": False, "error": res.get("error", "Read failed")}
            return {"ok": True, "output": res["output"]}

        if len(raw_paths) > 15:
            return {"ok": False, "error": f"Batch 'paths' limit is 15 files (got {len(raw_paths)})."}

        remaining_budget = max_bytes
        sections: list[str] = []
        ok_count = 0
        for idx, spec in enumerate(raw_paths):
            remaining_files = len(raw_paths) - idx
            soft_cap = max(256, remaining_budget // max(1, remaining_files))
            if isinstance(spec, str):
                item_path, s_ln, e_ln = spec, None, None
            elif isinstance(spec, dict) and spec.get("path"):
                item_path = str(spec["path"])
                s_ln = spec.get("start_line")
                e_ln = spec.get("end_line")
            else:
                sections.append(f"=== [item {idx}] ERROR: missing path ===")
                continue

            res = self._read_single_file(
                item_path,
                start_line=s_ln,
                end_line=e_ln,
                mode=mode,
                budget=soft_cap,
                batch_mode=True,
            )
            if res["ok"]:
                ok_count += 1
                block = f"=== {res['path']} ===\n{res['output']}"
            else:
                tag = f"SKIPPED ({res['skipped']})" if res.get("skipped") else "ERROR"
                block = f"=== {res['path']} [{tag}] ===\n{res.get('error', '')}"
            used = len(block.encode("utf-8", errors="replace"))
            remaining_budget = max(0, remaining_budget - used)
            sections.append(block)

        combined = "\n\n".join(sections)
        return {"ok": ok_count > 0 or len(raw_paths) == 0, "output": combined, "error": combined}

    async def handle_fs_write(self, params: dict[str, Any]) -> dict[str, Any]:
        path = self._resolve_allowed_path(str(params["path"]))
        content = str(params["content"])
        append = bool(params.get("append", False))
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if append else "w"
        with path.open(mode, encoding="utf-8") as fh:
            fh.write(content)
        logger.info("fs_write path=%s mode=%s bytes=%d", path, mode, len(content.encode("utf-8")))
        return {"ok": True, "output": f"Wrote {len(content.encode('utf-8'))} bytes to {path}"}

    async def handle_fs_search(self, params: dict[str, Any]) -> dict[str, Any]:
        query = str(params.get("query", ""))
        if not query:
            return {"ok": False, "error": "Missing required parameter: query"}
        target = self._resolve_allowed_path(str(params.get("path", ".")), allow_spill_read=True)
        if not target.exists():
            return {"ok": False, "error": f"Path not found: {target}"}
        max_results = max(1, min(int(params.get("max_results", 50)), 200))
        fixed_strings = bool(params.get("fixed_strings", False))
        glob_pat = params.get("glob")
        rg_bin = shutil.which("rg")
        if rg_bin:
            argv = [
                rg_bin,
                "--line-number",
                "--no-heading",
                "--color=never",
                "--max-columns=300",
                "--max-columns-preview",
                "-g",
                "!.git/",
            ]
            for pat in self.denied_file_patterns:
                argv.extend(["-g", f"!{pat}"])
            if fixed_strings:
                argv.append("-F")
            if glob_pat:
                argv.extend(["-g", str(glob_pat)])
            argv.extend(["--", query, str(target)])
        else:
            argv = ["grep", "-rn", "--exclude-dir=.git"]
            for pat in self.denied_file_patterns:
                argv.append(f"--exclude={pat}")
            if fixed_strings:
                argv.append("-F")
            if glob_pat:
                argv.extend(["--include", str(glob_pat)])
            argv.extend(["--", query, str(target)])
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={**os.environ, **NON_INTERACTIVE_ENV},
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=20.0)
        except asyncio.TimeoutError:
            proc.kill()
            return {"ok": False, "error": "fs_search timed out after 20s"}
        if proc.returncode not in (0, 1):
            err_msg = stderr_b.decode("utf-8", errors="replace").strip()
            return {"ok": False, "error": f"Search failed (rc={proc.returncode}): {err_msg}"}
        lines = stdout_b.decode("utf-8", errors="replace").splitlines()
        total = len(lines)
        shown = lines[:max_results]
        if total == 0:
            return {"ok": True, "output": f"No matches for {query!r} in {target}"}
        out = "\n".join(shown)
        if total > max_results:
            out += f"\n\n...[showing {max_results} of {total} matches]"
        return {"ok": True, "output": _truncate(redact_secrets(out), self.max_output_bytes)}

    def _atomic_write_bytes(self, path: Path, raw_bytes: bytes, mode: int | None = None) -> None:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".mcp_patch_tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw_bytes)
            if mode is not None:
                try:
                    os.chmod(tmp_path, mode)
                except Exception:
                    pass
            os.replace(tmp_path, path)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    async def _create_checkpoint(self, file_states: dict[Path, dict[str, Any]]) -> str:
        # Prefer non-intrusive git stash create when all edited files belong to a git repo
        first_path = next(iter(file_states.keys()))
        git_bin = shutil.which("git")
        if git_bin:
            try:
                p_top = await asyncio.create_subprocess_exec(
                    git_bin,
                    "-C",
                    str(first_path.parent),
                    "rev-parse",
                    "--show-toplevel",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                top_b, _ = await asyncio.wait_for(p_top.communicate(), timeout=3.0)
                if p_top.returncode == 0:
                    repo_root = Path(top_b.decode("utf-8", errors="replace").strip()).resolve()
                    if all(
                        (p == repo_root or repo_root in p.parents)
                        for p in file_states.keys()
                    ):
                        p_st = await asyncio.create_subprocess_exec(
                            git_bin,
                            "-C",
                            str(repo_root),
                            "stash",
                            "create",
                            "mcp-checkpoint",
                            stdout=asyncio.subprocess.PIPE,
                            stderr=asyncio.subprocess.PIPE,
                        )
                        sha_b, _ = await asyncio.wait_for(p_st.communicate(), timeout=5.0)
                        sha = sha_b.decode("utf-8", errors="replace").strip()
                        if p_st.returncode == 0 and sha:
                            return f"git:{sha}"
                        # Working tree clean vs HEAD -> return HEAD sha
                        p_head = await asyncio.create_subprocess_exec(
                            git_bin,
                            "-C",
                            str(repo_root),
                            "rev-parse",
                            "HEAD",
                            stdout=asyncio.subprocess.PIPE,
                            stderr=asyncio.subprocess.PIPE,
                        )
                        head_b, _ = await asyncio.wait_for(p_head.communicate(), timeout=3.0)
                        head_sha = head_b.decode("utf-8", errors="replace").strip()
                        if p_head.returncode == 0 and head_sha:
                            return f"git-head:{head_sha}"
            except Exception:
                pass

        # Fallback: 0600 file backup under <task_log_dir>/checkpoints/<uuid>/
        cp_id = secrets.token_hex(6)
        cp_dir = self.tasks.log_dir / "checkpoints" / cp_id
        cp_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(cp_dir, 0o700)
        except Exception:
            pass
        manifest: list[dict[str, str]] = []
        for idx, (p, st) in enumerate(file_states.items()):
            bak = cp_dir / f"{idx}_{p.name}"
            bak.write_bytes(st["orig_bytes"])
            try:
                os.chmod(bak, 0o600)
            except Exception:
                pass
            manifest.append({"original": str(p), "backup": bak.name})
        manifest_path = cp_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        try:
            os.chmod(manifest_path, 0o600)
        except Exception:
            pass
        return f"dir:{cp_dir}"

    async def handle_fs_patch(self, params: dict[str, Any]) -> dict[str, Any]:
        raw_path = params.get("path")
        raw_edits = params.get("edits")
        has_single = bool(raw_path)
        has_multi = isinstance(raw_edits, list) and len(raw_edits) > 0
        if has_single == has_multi:
            return {"ok": False, "error": "Provide exactly one of 'path' (single file) or 'edits' (non-empty array)."}

        if has_single:
            edit_list: list[dict[str, Any]] = [
                {
                    "path": str(raw_path),
                    "old_text": str(params.get("old_text", "")),
                    "new_text": str(params.get("new_text", "")),
                    "start_line": params.get("start_line"),
                    "end_line": params.get("end_line"),
                    "replace_all": bool(params.get("replace_all", False)),
                    "expected_sha256": params.get("expected_sha256"),
                }
            ]
        else:
            if len(raw_edits) > 20:
                return {"ok": False, "error": f"Multi-file 'edits' limit is 20 items (got {len(raw_edits)})."}
            edit_list = []
            for idx, item in enumerate(raw_edits):
                if not isinstance(item, dict) or not item.get("path"):
                    return {"ok": False, "error": f"edits[{idx}] missing required 'path' (failed_edit_index={idx})."}
                edit_list.append(
                    {
                        "path": str(item["path"]),
                        "old_text": str(item.get("old_text", "")),
                        "new_text": str(item.get("new_text", "")),
                        "start_line": item.get("start_line"),
                        "end_line": item.get("end_line"),
                        "replace_all": bool(item.get("replace_all", False)),
                        "expected_sha256": item.get("expected_sha256"),
                    }
                )

        fuzzy_match = bool(params.get("fuzzy_match", False))
        dry_run = bool(params.get("dry_run", False))
        checkpoint = bool(params.get("checkpoint", False))
        verify_cmd = str(params.get("verify_cmd") or "").strip()
        verify_cwd_raw = params.get("verify_cwd")
        verify_timeout = max(1, min(int(params.get("verify_timeout", 30) or 30), 60))

        # Pre-validate verify_cmd & verify_cwd before touching any file
        if verify_cmd:
            blocked = self._check_command_safe(verify_cmd)
            if blocked:
                return {"ok": False, "error": f"verify_cmd rejected: {blocked}"}
        verify_cwd: Path | None = None
        if verify_cwd_raw:
            verify_cwd = self._resolve_allowed_path(str(verify_cwd_raw))
            if not verify_cwd.is_dir():
                return {"ok": False, "error": f"verify_cwd is not a directory: {verify_cwd}"}

        # Resolve all target paths first (fail fast before acquiring locks)
        resolved_edits: list[tuple[int, Path, dict[str, Any]]] = []
        unique_paths: set[Path] = set()
        for idx, ed in enumerate(edit_list):
            if not ed["old_text"]:
                return {"ok": False, "error": f"old_text must be non-empty (failed_edit_index={idx})"}
            s_raw = ed.get("start_line")
            e_raw = ed.get("end_line")
            s_ln = int(s_raw) if s_raw is not None else None
            e_ln = int(e_raw) if e_raw is not None else None
            if s_ln is not None and s_ln < 1:
                return {"ok": False, "error": f"start_line must be >= 1 (failed_edit_index={idx})"}
            if e_ln is not None and e_ln < 1:
                return {"ok": False, "error": f"end_line must be >= 1 (failed_edit_index={idx})"}
            if s_ln is not None and e_ln is not None and e_ln < s_ln:
                return {"ok": False, "error": f"end_line ({e_ln}) must be >= start_line ({s_ln}) (failed_edit_index={idx})"}
            ed["start_line"] = s_ln
            ed["end_line"] = e_ln
            try:
                p = self._resolve_allowed_path(ed["path"])
            except Exception as exc:
                return {"ok": False, "error": f"{exc} (failed_edit_index={idx})"}
            if not p.is_file():
                return {"ok": False, "error": f"File not found: {p} (failed_edit_index={idx})"}
            resolved_edits.append((idx, p, ed))
            unique_paths.add(p)

        sorted_paths = sorted(unique_paths, key=lambda x: str(x))

        # Acquire all per-file locks in sorted order to prevent deadlocks
        async with contextlib.AsyncExitStack() as stack:
            for p in sorted_paths:
                await stack.enter_async_context(self._lock_for_file(p))

            # Phase 1: In-memory simulation & optimistic lock check
            file_states: dict[Path, dict[str, Any]] = {}
            for p in sorted_paths:
                orig_bytes = p.read_bytes()
                mode = stat.S_IMODE(p.stat().st_mode)
                has_bom = orig_bytes.startswith(codecs.BOM_UTF8)
                body_bytes = orig_bytes[len(codecs.BOM_UTF8) :] if has_bom else orig_bytes
                raw_text = body_bytes.decode("utf-8")
                crlf_count = raw_text.count("\r\n")
                lf_count = raw_text.count("\n") - crlf_count
                eol = "\r\n" if crlf_count > lf_count else "\n"
                norm_text = raw_text.replace("\r\n", "\n")
                file_states[p] = {
                    "orig_bytes": orig_bytes,
                    "orig_norm": norm_text,
                    "current_norm": norm_text,
                    "mode": mode,
                    "has_bom": has_bom,
                    "eol": eol,
                    "sha256": hashlib.sha256(orig_bytes).hexdigest(),
                    "replacements": 0,
                }

            for idx, p, ed in resolved_edits:
                st = file_states[p]
                exp_sha = ed.get("expected_sha256")
                if exp_sha and str(exp_sha).strip().lower() != st["sha256"].lower():
                    return {
                        "ok": False,
                        "error": (
                            f"SHA-256 mismatch for {p} (failed_edit_index={idx}; "
                            f"expected={exp_sha}, actual={st['sha256']}). Zero files modified."
                        ),
                    }
                old_norm = ed["old_text"].replace("\r\n", "\n")
                new_norm = ed["new_text"].replace("\r\n", "\n")
                replace_all = bool(ed["replace_all"])
                s_ln = ed.get("start_line")
                e_ln = ed.get("end_line")
                cur = st["current_norm"]

                if s_ln is not None or e_ln is not None:
                    lines = cur.splitlines(keepends=True)
                    s_idx = (s_ln - 1) if s_ln is not None else 0
                    e_idx = e_ln if e_ln is not None else len(lines)
                    if s_idx >= len(lines):
                        return {
                            "ok": False,
                            "error": f"start_line {s_ln} exceeds total lines ({len(lines)}) in {p} (failed_edit_index={idx}). Zero files modified.",
                        }
                    prefix = "".join(lines[:s_idx])
                    target = "".join(lines[s_idx:e_idx])
                    suffix = "".join(lines[e_idx:])
                    scope_label = f" lines {s_idx + 1}-{min(e_idx, len(lines))}"
                else:
                    prefix = ""
                    target = cur
                    suffix = ""
                    scope_label = ""

                count = target.count(old_norm)
                if count > 0:
                    if count > 1 and not replace_all:
                        return {
                            "ok": False,
                            "error": (
                                f"old_text matched {count} times in {p}{scope_label} (failed_edit_index={idx}); "
                                "include more surrounding context, narrow start_line/end_line, or set replace_all=true. Zero files modified."
                            ),
                        }
                    patched_target = (
                        target.replace(old_norm, new_norm) if replace_all else target.replace(old_norm, new_norm, 1)
                    )
                    st["current_norm"] = prefix + patched_target + suffix
                    st["replacements"] += count if replace_all else 1
                elif fuzzy_match:
                    fuzzy_out, fuzzy_cnt = _fuzzy_replace(target, old_norm, new_norm, replace_all=replace_all)
                    if fuzzy_out is None:
                        if fuzzy_cnt > 1:
                            return {
                                "ok": False,
                                "error": (
                                    f"fuzzy_match found {fuzzy_cnt} ambiguous matches in {p}{scope_label} (failed_edit_index={idx}). "
                                    "Zero files modified."
                                ),
                            }
                        return {
                            "ok": False,
                            "error": f"old_text not found in {p}{scope_label} even with fuzzy_match (failed_edit_index={idx}). Zero files modified.",
                        }
                    st["current_norm"] = prefix + fuzzy_out + suffix
                    st["replacements"] += fuzzy_cnt
                else:
                    return {
                        "ok": False,
                        "error": f"old_text not found in {p}{scope_label} (failed_edit_index={idx}). Zero files modified.",
                    }

            # Build diffs
            diff_sections: list[str] = []
            total_replacements = 0
            for p in sorted_paths:
                st = file_states[p]
                total_replacements += st["replacements"]
                d_lines = list(
                    difflib.unified_diff(
                        st["orig_norm"].splitlines(),
                        st["current_norm"].splitlines(),
                        fromfile=f"a/{p.name}",
                        tofile=f"b/{p.name}",
                        lineterm="",
                        n=2,
                    )
                )
                diff_sections.append(
                    f"--- {p} ({st['replacements']} replacement(s)) ---\n" + "\n".join(d_lines[:100])
                )

            if dry_run:
                out = f"[dry_run=true | files={len(sorted_paths)} | replacements={total_replacements}]\n" + "\n\n".join(
                    diff_sections
                )
                return {"ok": True, "output": _truncate(redact_secrets(out), self.max_output_bytes)}

            # Phase 2: Optional checkpoint + atomic write preserving BOM/EOL/mode
            checkpoint_ref: str | None = None
            if checkpoint:
                checkpoint_ref = await self._create_checkpoint(file_states)

            written_paths: list[Path] = []
            try:
                for p in sorted_paths:
                    st = file_states[p]
                    final_text = st["current_norm"].replace("\n", st["eol"])
                    final_bytes = (codecs.BOM_UTF8 if st["has_bom"] else b"") + final_text.encode("utf-8")
                    self._atomic_write_bytes(p, final_bytes, mode=st["mode"])
                    written_paths.append(p)
            except Exception as write_exc:
                for wp in written_paths:
                    st = file_states[wp]
                    try:
                        self._atomic_write_bytes(wp, st["orig_bytes"], mode=st["mode"])
                    except Exception:
                        pass
                return {"ok": False, "error": f"Write failed and rolled back: {write_exc}"}

            # Optional verify_cmd safety airbag with automatic rollback
            verify_summary = ""
            if verify_cmd:
                run_cwd = str(verify_cwd or resolved_edits[0][1].parent)
                proc = await asyncio.create_subprocess_shell(
                    verify_cmd,
                    cwd=run_cwd,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env={**os.environ, **NON_INTERACTIVE_ENV},
                    start_new_session=True,
                )
                timed_out = False
                try:
                    v_out_b, v_err_b = await asyncio.wait_for(proc.communicate(), timeout=verify_timeout)
                except asyncio.TimeoutError:
                    timed_out = True
                    await _kill_process_group(proc, proc.pid)
                    v_out_b, v_err_b = b"", f"verify_cmd timed out after {verify_timeout}s".encode("utf-8")

                v_rc = -1 if timed_out else (proc.returncode if proc.returncode is not None else -1)
                v_text = _strip_ansi(
                    (v_out_b.decode("utf-8", errors="replace") + "\n" + v_err_b.decode("utf-8", errors="replace")).strip()
                )
                if v_rc != 0:
                    for wp in written_paths:
                        st = file_states[wp]
                        try:
                            self._atomic_write_bytes(wp, st["orig_bytes"], mode=st["mode"])
                        except Exception as rb_exc:
                            logger.error("Rollback failed for %s: %s", wp, rb_exc)
                    err_report = (
                        f"[rolled_back=true | verify_exit_code={v_rc} | files_restored={len(written_paths)}]\n"
                        f"verify_cmd failed: {verify_cmd}\n"
                        f"{_truncate(redact_secrets(v_text), 4000)}"
                    )
                    logger.warning("fs_patch verify_cmd failed (rc=%s); rolled back %d file(s)", v_rc, len(written_paths))
                    return {"ok": False, "error": err_report}
                verify_summary = f" | verify_exit_code=0"

        logger.info("fs_patch files=%d replacements=%d checkpoint=%s", len(sorted_paths), total_replacements, checkpoint_ref)
        cp_note = f" | checkpoint={checkpoint_ref}" if checkpoint_ref else ""
        header = f"Patched {len(sorted_paths)} file(s) ({total_replacements} replacement(s){verify_summary}{cp_note}):\n"
        summary = header + "\n\n".join(diff_sections)
        return {"ok": True, "output": _truncate(redact_secrets(summary), self.max_output_bytes)}

    # -----------------------------------------------------------------------
    # 1-Hop Ambient Node Pulse (v2.4.0)
    # -----------------------------------------------------------------------
    async def _pulse_tmux_sessions(self) -> list[dict[str, Any]]:
        if not shutil.which("tmux"):
            return []
        try:
            proc = await asyncio.create_subprocess_exec(
                "tmux",
                "list-sessions",
                "-F",
                "#{session_name}|#{session_windows}|#{session_attached}",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=1.5)
            if proc.returncode != 0:
                return []
            sessions: list[dict[str, Any]] = []
            for line in out_b.decode("utf-8", errors="replace").splitlines():
                parts = line.split("|")
                if len(parts) >= 3:
                    sessions.append(
                        {
                            "name": parts[0],
                            "windows": int(parts[1]) if parts[1].isdigit() else 1,
                            "attached": parts[2] == "1",
                        }
                    )
            return sessions[:20]
        except Exception:
            return []

    async def _pulse_git_repos(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        if (now - self._git_pulse_cache[0]) < 5.0:
            return list(self._git_pulse_cache[1])
        git_bin = shutil.which("git")
        if not git_bin:
            return []

        repo_dirs: list[Path] = []
        seen: set[Path] = set()
        for root in self.allowed_roots:
            if not root.is_dir():
                continue
            if (root / ".git").exists():
                if root not in seen:
                    seen.add(root)
                    repo_dirs.append(root)
            try:
                for child in root.iterdir():
                    if not child.is_dir() or child.name.startswith("."):
                        continue
                    if (child / ".git").exists():
                        r = child.resolve()
                        if r not in seen:
                            seen.add(r)
                            repo_dirs.append(r)
                    else:
                        # Depth 2 scan
                        try:
                            for sub in child.iterdir():
                                if sub.is_dir() and not sub.name.startswith(".") and (sub / ".git").exists():
                                    r = sub.resolve()
                                    if r not in seen:
                                        seen.add(r)
                                        repo_dirs.append(r)
                        except PermissionError:
                            continue
            except PermissionError:
                continue

        async def _probe_repo(repo: Path) -> dict[str, Any] | None:
            try:
                proc = await asyncio.create_subprocess_exec(
                    git_bin,
                    "-C",
                    str(repo),
                    "status",
                    "--porcelain=v1",
                    "-b",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env={**os.environ, **NON_INTERACTIVE_ENV},
                )
                out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=1.5)
                if proc.returncode != 0:
                    return None
                lines = out_b.decode("utf-8", errors="replace").splitlines()
                branch = "unknown"
                ahead = 0
                behind = 0
                if lines and lines[0].startswith("## "):
                    hdr = lines[0][3:]
                    m_ab = re.search(r"\[(.*?)\]", hdr)
                    if m_ab:
                        ab = m_ab.group(1)
                        ma = re.search(r"ahead\s+(\d+)", ab)
                        mb = re.search(r"behind\s+(\d+)", ab)
                        if ma:
                            ahead = int(ma.group(1))
                        if mb:
                            behind = int(mb.group(1))
                    branch = hdr.split("...", 1)[0].split(" ", 1)[0].strip()
                dirty = sum(1 for ln in lines[1:] if ln.strip())
                return {
                    "path": str(repo),
                    "branch": branch,
                    "dirty_count": dirty,
                    "ahead": ahead,
                    "behind": behind,
                }
            except Exception:
                return None

        results = await asyncio.gather(*(_probe_repo(r) for r in repo_dirs[:15])) if repo_dirs else []
        repos = [r for r in results if r is not None]
        self._git_pulse_cache = (time.monotonic(), repos)
        return repos

    async def _pulse_listening_ports(self) -> list[dict[str, Any]]:
        ports: list[dict[str, Any]] = []
        seen: set[tuple[int, str]] = set()
        try:
            if sys.platform == "darwin" and shutil.which("lsof"):
                proc = await asyncio.create_subprocess_exec(
                    "lsof",
                    "-iTCP",
                    "-sTCP:LISTEN",
                    "-nP",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=1.8)
                for line in out_b.decode("utf-8", errors="replace").splitlines()[1:]:
                    parts = line.split()
                    if len(parts) < 9:
                        continue
                    pname = parts[0]
                    addr = parts[-2] if parts[-1] == "(LISTEN)" else parts[-1]
                    if ":" in addr:
                        port_s = addr.rsplit(":", 1)[-1]
                        if port_s.isdigit():
                            key = (int(port_s), pname)
                            if key not in seen:
                                seen.add(key)
                                ports.append({"port": key[0], "process": pname})
            elif shutil.which("ss"):
                proc = await asyncio.create_subprocess_exec(
                    "ss",
                    "-tlnp",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=1.8)
                for line in out_b.decode("utf-8", errors="replace").splitlines()[1:]:
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    local_addr = parts[3]
                    if ":" in local_addr:
                        port_s = local_addr.rsplit(":", 1)[-1]
                        if port_s.isdigit():
                            m_proc = re.search(r'"([^"]+)"', line)
                            pname = m_proc.group(1) if m_proc else ""
                            key = (int(port_s), pname)
                            if key not in seen:
                                seen.add(key)
                                ports.append({"port": key[0], "process": pname})
        except Exception:
            pass
        return sorted(ports, key=lambda x: x["port"])[:30]

    async def handle_node_pulse(self, params: dict[str, Any]) -> dict[str, Any]:
        include_git = bool(params.get("include_git", True))
        include_ports = bool(params.get("include_ports", False))

        t0 = time.monotonic()
        tasks_summary = self.tasks.quick_summary()
        active_tasks = [t for t in self.tasks.list_tasks() if t.get("status") == "running"][:10]

        tmux_coro = self._pulse_tmux_sessions()
        git_coro = self._pulse_git_repos() if include_git else asyncio.sleep(0, result=[])
        port_coro = self._pulse_listening_ports() if include_ports else asyncio.sleep(0, result=[])
        tmux_sessions, git_repos, listening_ports = await asyncio.gather(tmux_coro, git_coro, port_coro)

        pulse: dict[str, Any] = {
            "collected_ms": round((time.monotonic() - t0) * 1000, 1),
            "tasks": {"summary": tasks_summary, "active": active_tasks},
            "tmux_sessions": tmux_sessions,
        }
        if include_git:
            pulse["git_repos"] = git_repos
        if include_ports:
            pulse["listening_ports"] = listening_ports
        return {"ok": True, "output": pulse}

    # -----------------------------------------------------------------------
    # End-to-End Proxy Health Probe & 7-Layer NodeDoctor
    # -----------------------------------------------------------------------
    async def _probe_http_healthz(self, use_proxy: bool, timeout: float = 4.0) -> dict[str, Any]:
        url = self._hub_http_healthz_url()
        proxy = self.proxy_url if use_proxy else None
        if use_proxy and not proxy:
            return {"ok": False, "rtt_ms": None, "status": None, "error": "proxy_url not configured", "clock_skew_sec": None}
        t0 = time.monotonic()
        connector = (
            aiohttp.TCPConnector()
            if use_proxy
            else aiohttp.TCPConnector(
                resolver=FallbackDNSResolver(self.fallback_dns_servers),
                family=socket.AF_INET,
                happy_eyeballs_delay=0.25,
            )
        )
        client_timeout = aiohttp.ClientTimeout(total=timeout, sock_connect=min(timeout, 3.0))
        try:
            async with aiohttp.ClientSession(timeout=client_timeout, connector=connector) as session:
                async with session.get(url, proxy=proxy) as resp:
                    rtt_ms = round((time.monotonic() - t0) * 1000, 1)
                    clock_skew: float | None = None
                    date_hdr = resp.headers.get("Date")
                    if date_hdr:
                        try:
                            srv_dt = email.utils.parsedate_to_datetime(date_hdr)
                            clock_skew = round(time.time() - srv_dt.timestamp(), 2)
                        except Exception:
                            pass
                    ok = resp.status == 200
                    return {
                        "ok": ok,
                        "rtt_ms": rtt_ms,
                        "status": resp.status,
                        "error": None if ok else f"HTTP {resp.status}",
                        "clock_skew_sec": clock_skew,
                    }
        except Exception as exc:
            return {
                "ok": False,
                "rtt_ms": round((time.monotonic() - t0) * 1000, 1),
                "status": None,
                "error": f"{type(exc).__name__}: {exc}",
                "clock_skew_sec": None,
            }

    async def _probe_dns(self, host: str) -> dict[str, Any]:
        res: dict[str, Any] = {
            "host": host,
            "default_ips": [],
            "default_ms": None,
            "fake_ip": False,
            "default_error": None,
            "fallback_ips": [],
            "fallback_ms": None,
            "fallback_error": None,
        }
        loop = asyncio.get_running_loop()
        t0 = time.monotonic()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM),
                timeout=3.0,
            )
            ips = sorted({info[4][0] for info in infos})
            res["default_ips"] = ips
            res["default_ms"] = round((time.monotonic() - t0) * 1000, 1)
            res["fake_ip"] = any(_is_fake_ip(ip) for ip in ips)
        except Exception as exc:
            res["default_ms"] = round((time.monotonic() - t0) * 1000, 1)
            res["default_error"] = str(exc)

        t1 = time.monotonic()
        try:
            fb_ips = await asyncio.to_thread(_udp_dns_lookup, host, self.fallback_dns_servers, 2.5)
            res["fallback_ips"] = sorted(set(fb_ips))
            res["fallback_ms"] = round((time.monotonic() - t1) * 1000, 1)
            if not fb_ips:
                res["fallback_error"] = f"No A record via {self.fallback_dns_servers}"
        except Exception as exc:
            res["fallback_ms"] = round((time.monotonic() - t1) * 1000, 1)
            res["fallback_error"] = str(exc)
        return res

    async def _probe_tls(self, host: str, port: int, ips: list[str] | None = None) -> dict[str, Any]:
        target_host = ips[0] if ips else host
        ctx = ssl.create_default_context()
        t0 = time.monotonic()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(target_host, port, ssl=ctx, server_hostname=host),
                timeout=4.0,
            )
            rtt_ms = round((time.monotonic() - t0) * 1000, 1)
            ssl_obj = writer.get_extra_info("ssl_object")
            cert = ssl_obj.getpeercert() if ssl_obj else {}
            tls_ver = ssl_obj.version() if ssl_obj else None
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            not_after = cert.get("notAfter") if cert else None
            days_left: int | None = None
            if not_after:
                try:
                    exp_ts = ssl.cert_time_to_seconds(not_after)
                    days_left = int((exp_ts - time.time()) // 86400)
                except Exception:
                    pass
            issuer = ""
            if cert and cert.get("issuer"):
                issuer = ", ".join(f"{k}={v}" for rdn in cert["issuer"] for k, v in rdn)
            subject = ""
            if cert and cert.get("subject"):
                subject = ", ".join(f"{k}={v}" for rdn in cert["subject"] for k, v in rdn)
            return {
                "ok": True,
                "rtt_ms": rtt_ms,
                "tls_version": tls_ver,
                "subject": subject,
                "issuer": issuer,
                "not_after": not_after,
                "days_left": days_left,
                "error": None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "rtt_ms": round((time.monotonic() - t0) * 1000, 1),
                "tls_version": None,
                "subject": "",
                "issuer": "",
                "not_after": None,
                "days_left": None,
                "error": f"{type(exc).__name__}: {exc}",
            }

    async def _probe_wss_standalone(self) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {self.agent_token}",
            "X-Node-Id": self.node_id,
            "X-Probe-Only": "1",
        }
        attempts: list[tuple[str, str | None]] = []
        if self.proxy_url:
            attempts.append(("proxy", self.proxy_url))
            if self.proxy_fallback_direct:
                attempts.append(("direct-fallback", None))
        else:
            attempts.append(("direct", None))

        last_err = ""
        for via_name, proxy in attempts:
            t0 = time.monotonic()
            connector = (
                aiohttp.TCPConnector()
                if proxy
                else aiohttp.TCPConnector(
                    resolver=FallbackDNSResolver(self.fallback_dns_servers),
                    family=socket.AF_INET,
                    happy_eyeballs_delay=0.25,
                )
            )
            timeout = aiohttp.ClientTimeout(total=8.0, sock_connect=5.0)
            try:
                async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
                    async with session.ws_connect(self.hub_ws_url, headers=headers, proxy=proxy) as ws:
                        msg = await asyncio.wait_for(ws.receive_json(), timeout=5.0)
                        rtt_ms = round((time.monotonic() - t0) * 1000, 1)
                        return {
                            "probe_ok": msg.get("type") == "probe_ok",
                            "via": via_name,
                            "handshake_ms": rtt_ms,
                            "hub_version": msg.get("hub_version"),
                            "expected_agent_version": msg.get("expected_agent_version"),
                            "daemon_online": msg.get("node_online"),
                            "error": None if msg.get("type") == "probe_ok" else f"Unexpected frame: {msg}",
                        }
            except Exception as exc:
                last_err = f"{via_name}: {type(exc).__name__}: {exc}"
        return {
            "probe_ok": False,
            "via": None,
            "handshake_ms": None,
            "hub_version": None,
            "expected_agent_version": None,
            "daemon_online": None,
            "error": last_err or "WSS probe failed",
        }

    def _find_pubkey_hint(self, key_path: Path | None, user_host: str, port: int) -> tuple[str | None, str]:
        candidates: list[Path] = []
        if key_path is not None:
            candidates.append(Path(f"{key_path}.pub"))
        candidates.extend(
            [
                Path("~/.ssh/id_ed25519.pub").expanduser(),
                Path("~/.ssh/id_rsa.pub").expanduser(),
                Path("~/.ssh/id_ecdsa.pub").expanduser(),
            ]
        )
        pub_path: Path | None = None
        for cand in candidates:
            if cand.is_file():
                pub_path = cand
                break
        fingerprint: str | None = None
        if pub_path is not None and shutil.which("ssh-keygen"):
            try:
                import subprocess

                cp = subprocess.run(
                    ["ssh-keygen", "-lf", str(pub_path)],
                    capture_output=True,
                    text=True,
                    timeout=3.0,
                )
                if cp.returncode == 0 and cp.stdout.strip():
                    fingerprint = cp.stdout.strip().splitlines()[0]
            except Exception:
                pass
        port_flag = f" -p {port}" if port and int(port) != 22 else ""
        if pub_path is not None:
            hint = f"ssh-copy-id -i {pub_path}{port_flag} {user_host}"
        else:
            hint = f"ssh-keygen -t ed25519 && ssh-copy-id{port_flag} {user_host}"
        return fingerprint, hint

    async def _check_one_ssh_target(self, alias: str, cfg: dict[str, Any], offline: bool = False) -> dict[str, Any]:
        host = str(cfg.get("host") or "").strip()
        user = str(cfg.get("user") or "").strip()
        port = int(cfg.get("port") or 22)
        user_host = f"{user}@{host}" if user else host
        raw_key = cfg.get("key_path")
        key_path = Path(str(raw_key)).expanduser() if raw_key else None

        base: dict[str, Any] = {
            "alias": alias,
            "host": host,
            "port": port,
            "user": user,
            "key_path": str(key_path) if key_path else None,
            "ok": False,
            "status": "unknown",
            "tcp_rtt_ms": None,
            "ssh_rtt_ms": None,
            "fingerprint": None,
            "error": None,
            "fix_hint": None,
        }
        if not host:
            base["status"] = "config_error"
            base["error"] = "Missing host in ssh_targets entry"
            base["fix_hint"] = f"Set ssh_targets.{alias}.host in agent_config.yaml"
            return base

        if key_path is not None:
            if not key_path.is_file():
                base["status"] = "key_missing"
                base["error"] = f"SSH private key not found: {key_path}"
                base["fix_hint"] = f"Generate or copy key to {key_path} and chmod 600 {key_path}"
                return base
            try:
                mode = stat.S_IMODE(key_path.stat().st_mode)
                if mode & 0o077:
                    base["status"] = "key_bad_perms"
                    base["error"] = f"SSH key permissions too open ({oct(mode)}): {key_path}"
                    base["fix_hint"] = f"chmod 600 {key_path}"
                    return base
            except Exception:
                pass

        if offline:
            base["ok"] = True
            base["status"] = "offline_config_ok"
            return base

        # TCP reachability
        t0 = time.monotonic()
        tcp_ok = await _tcp_probe(host, port, timeout=4.0)
        base["tcp_rtt_ms"] = round((time.monotonic() - t0) * 1000, 1)
        if not tcp_ok:
            base["status"] = "tcp_unreachable"
            base["error"] = f"Cannot reach {host}:{port} via TCP"
            base["fix_hint"] = f"Verify network/VPN/firewall route to {host}:{port}"
            return base

        if not shutil.which("ssh"):
            base["status"] = "ssh_missing"
            base["error"] = "ssh binary not found in PATH"
            base["fix_hint"] = "Install openssh-client"
            return base

        argv = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "NumberOfPasswordPrompts=0",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "PreferredAuthentications=publickey",
        ]
        if port:
            argv.extend(["-p", str(port)])
        if key_path is not None:
            argv.extend(["-i", str(key_path)])
        argv.extend([user_host, "true"])

        t1 = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={**os.environ, **NON_INTERACTIVE_ENV},
                start_new_session=True,
            )
            try:
                _, err_b = await asyncio.wait_for(proc.communicate(), timeout=8.0)
            except asyncio.TimeoutError:
                await _kill_process_group(proc, proc.pid)
                base["status"] = "ssh_timeout"
                base["error"] = f"SSH auth handshake timed out after 8s ({user_host}:{port})"
                base["fix_hint"] = f"Check sshd responsiveness on {host}:{port}"
                return base
            base["ssh_rtt_ms"] = round((time.monotonic() - t1) * 1000, 1)
            if proc.returncode == 0:
                base["ok"] = True
                base["status"] = "ok"
                return base
            err_txt = redact_secrets(err_b.decode("utf-8", errors="replace").strip())
            low = err_txt.lower()
            if "remote host identification has changed" in low or "host key verification failed" in low:
                base["status"] = "host_key_mismatch"
                base["error"] = err_txt.splitlines()[0][:200] if err_txt else "Host key mismatch"
                base["fix_hint"] = f"ssh-keygen -R {host}" if port == 22 else f"ssh-keygen -R '[{host}]:{port}'"
            elif "permission denied" in low or "publickey" in low:
                fp, hint = self._find_pubkey_hint(key_path, user_host, port)
                base["status"] = "pubkey_rejected"
                base["fingerprint"] = fp
                base["error"] = err_txt.splitlines()[-1][:200] if err_txt else "Public key rejected"
                base["fix_hint"] = hint
            else:
                base["status"] = "error"
                base["error"] = err_txt[:200] or f"ssh exited with rc={proc.returncode}"
                base["fix_hint"] = f"Run manually to inspect: ssh -vvv -p {port} {user_host} true"
            return base
        except Exception as exc:
            base["status"] = "error"
            base["error"] = f"{type(exc).__name__}: {exc}"
            return base

    async def run_doctor(
        self,
        *,
        offline: bool = False,
        check_ssh: bool = True,
        check_network: bool = True,
        force: bool = False,
        probe_wss: bool = False,
    ) -> dict[str, Any]:
        issues: list[dict[str, str]] = []

        # L1: Runtime & config
        cfg_perms_ok: bool | None = None
        if self.cfg_path is not None and self.cfg_path.is_file():
            try:
                mode = stat.S_IMODE(self.cfg_path.stat().st_mode)
                cfg_perms_ok = (mode & 0o077) == 0
                if not cfg_perms_ok:
                    issues.append(
                        {
                            "level": "warn",
                            "layer": "L1:runtime",
                            "code": "config_perms",
                            "message": f"Config file permissions too open ({oct(mode)}): {self.cfg_path}",
                            "fix_hint": f"chmod 600 {self.cfg_path}",
                        }
                    )
            except Exception:
                pass

        roots_info: list[dict[str, Any]] = []
        for root in self.allowed_roots:
            exists = root.exists()
            writable = os.access(root, os.W_OK) if exists else False
            roots_info.append({"path": str(root), "exists": exists, "writable": writable})
            if not exists:
                issues.append(
                    {
                        "level": "warn",
                        "layer": "L1:runtime",
                        "code": "allowed_root_missing",
                        "message": f"allowed_root does not exist: {root}",
                        "fix_hint": f"mkdir -p {root}",
                    }
                )

        tools_info = {
            name: (shutil.which(name) is not None)
            for name in ("git", "rg", "tmux", "ssh", "gh", "docker")
        }
        l1 = {
            "agent_version": AGENT_VERSION,
            "node_id": self.node_id,
            "supervisor": _detect_supervisor(),
            "hostname": socket.gethostname(),
            "platform": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "config_path": str(self.cfg_path) if self.cfg_path else None,
            "config_sha256": self._config_sha256,
            "config_perms_ok": cfg_perms_ok,
            "terminal_backend": self.term.name if self.term else "none",
            "allowed_roots": roots_info,
            "tools": tools_info,
        }

        parsed_hub = urllib.parse.urlparse(self.hub_ws_url)
        hub_host = parsed_hub.hostname or ""
        hub_port = parsed_hub.port or (443 if parsed_hub.scheme == "wss" else 80)

        # L2: DNS & L3: Network (proxy vs direct) & L4: TLS
        l2: dict[str, Any] = {"skipped": True}
        l3: dict[str, Any] = {"skipped": True}
        l4: dict[str, Any] = {"skipped": True}

        if not offline and check_network and hub_host:
            l2 = await self._probe_dns(hub_host)
            if l2["fake_ip"]:
                issues.append(
                    {
                        "level": "warn",
                        "layer": "L2:dns",
                        "code": "fake_ip_detected",
                        "message": f"System DNS returned FakeIP ({l2['default_ips']}) for {hub_host}",
                        "fix_hint": "Normal while sing-box TUN/FakeIP is active; ensure fallback_dns_servers is configured for direct fallback.",
                    }
                )
            elif not l2["default_ips"] and not l2["fallback_ips"]:
                issues.append(
                    {
                        "level": "error",
                        "layer": "L2:dns",
                        "code": "dns_failed",
                        "message": f"Both system DNS and fallback DNS failed to resolve {hub_host}",
                        "fix_hint": "Check local network connectivity and fallback_dns_servers in agent_config.yaml",
                    }
                )

            proxy_hp = self._parse_proxy_host_port()
            proxy_tcp_ok: bool | None = None
            proxy_tcp_ms: float | None = None
            proxy_http: dict[str, Any] | None = None

            if self.proxy_url and proxy_hp:
                t_p = time.monotonic()
                proxy_tcp_ok = await _tcp_probe(proxy_hp[0], proxy_hp[1], timeout=2.5)
                proxy_tcp_ms = round((time.monotonic() - t_p) * 1000, 1)
                if proxy_tcp_ok:
                    proxy_http = await self._probe_http_healthz(use_proxy=True, timeout=4.0)
                else:
                    proxy_http = {
                        "ok": False,
                        "rtt_ms": None,
                        "status": None,
                        "error": f"Proxy TCP {proxy_hp[0]}:{proxy_hp[1]} unreachable",
                        "clock_skew_sec": None,
                    }

            direct_http = await self._probe_http_healthz(use_proxy=False, timeout=4.0)
            l3 = {
                "proxy_url": self.proxy_url,
                "proxy_tcp_ok": proxy_tcp_ok,
                "proxy_tcp_ms": proxy_tcp_ms,
                "proxy_http_ok": proxy_http["ok"] if proxy_http else None,
                "proxy_rtt_ms": proxy_http["rtt_ms"] if proxy_http else None,
                "proxy_error": proxy_http["error"] if proxy_http else None,
                "direct_http_ok": direct_http["ok"],
                "direct_rtt_ms": direct_http["rtt_ms"],
                "direct_error": direct_http["error"],
                "clock_skew_sec": direct_http.get("clock_skew_sec")
                if direct_http.get("clock_skew_sec") is not None
                else (proxy_http.get("clock_skew_sec") if proxy_http else None),
            }

            if self.proxy_url:
                if proxy_tcp_ok and proxy_http and not proxy_http["ok"]:
                    issues.append(
                        {
                            "level": "warn",
                            "layer": "L3:network",
                            "code": "proxy_upstream_failed",
                            "message": f"Proxy {self.proxy_url} TCP is open ({proxy_tcp_ms}ms) but Hub /healthz failed: {proxy_http['error']}",
                            "fix_hint": "Check sing-box upstream node/routing; Agent will stay on direct-fallback until /healthz succeeds.",
                        }
                    )
                elif not proxy_tcp_ok and direct_http["ok"]:
                    issues.append(
                        {
                            "level": "warn",
                            "layer": "L3:network",
                            "code": "proxy_unreachable_direct_ok",
                            "message": f"Proxy {self.proxy_url} is unreachable; direct route is healthy ({direct_http['rtt_ms']}ms)",
                            "fix_hint": "Verify local/LAN sing-box service and firewall rules.",
                        }
                    )
                elif not (proxy_http and proxy_http["ok"]) and not direct_http["ok"]:
                    issues.append(
                        {
                            "level": "error",
                            "layer": "L3:network",
                            "code": "hub_unreachable",
                            "message": f"Both proxy and direct /healthz failed (direct: {direct_http['error']})",
                            "fix_hint": "Check Hub availability, Cloudflare DNS/TLS, and local internet connection.",
                        }
                    )
            elif not direct_http["ok"]:
                issues.append(
                    {
                        "level": "error",
                        "layer": "L3:network",
                        "code": "direct_hub_unreachable",
                        "message": f"Direct Hub /healthz failed: {direct_http['error']}",
                        "fix_hint": "Check Hub service status and network connectivity.",
                    }
                )

            skew = l3.get("clock_skew_sec")
            if skew is not None and abs(skew) > 30.0:
                issues.append(
                    {
                        "level": "warn",
                        "layer": "L4:tls",
                        "code": "clock_skew",
                        "message": f"Clock skew vs Hub is {skew}s (>30s)",
                        "fix_hint": "Sync NTP clock on this node.",
                    }
                )

            if parsed_hub.scheme == "wss":
                tls_ips = l2.get("fallback_ips") or (
                    [] if l2.get("fake_ip") else l2.get("default_ips") or []
                )
                l4 = await self._probe_tls(hub_host, hub_port, ips=tls_ips)
                if l4["ok"]:
                    if l4["days_left"] is not None and l4["days_left"] < 14:
                        issues.append(
                            {
                                "level": "warn",
                                "layer": "L4:tls",
                                "code": "tls_cert_expiring",
                                "message": f"Endpoint TLS cert expires in {l4['days_left']} days ({l4['not_after']})",
                                "fix_hint": "Renew Cloudflare Edge / Origin certificate.",
                            }
                        )
                elif not (proxy_http and proxy_http["ok"]):
                    issues.append(
                        {
                            "level": "warn",
                            "layer": "L4:tls",
                            "code": "tls_probe_failed",
                            "message": f"Direct TLS handshake to {hub_host}:{hub_port} failed: {l4['error']}",
                            "fix_hint": "Check TLS certificate chain and port 443 reachability.",
                        }
                    )

        # L5: WSS
        if probe_wss and not offline:
            l5 = await self._probe_wss_standalone()
            if not l5["probe_ok"]:
                issues.append(
                    {
                        "level": "error",
                        "layer": "L5:wss",
                        "code": "wss_probe_failed",
                        "message": f"WSS handshake/auth probe failed: {l5['error']}",
                        "fix_hint": "Verify node_id and agent_token match AGENT_TOKENS_JSON on Hub.",
                    }
                )
            elif l5.get("expected_agent_version") and l5["expected_agent_version"] != AGENT_VERSION:
                issues.append(
                    {
                        "level": "warn",
                        "layer": "L1:runtime",
                        "code": "version_drift",
                        "message": f"Agent v{AGENT_VERSION} differs from Hub expected v{l5['expected_agent_version']}",
                        "fix_hint": "Upgrade mac_agent.py on this node to match Hub expected version.",
                    }
                )
        else:
            ws_connected = self._active_ws is not None and not self._active_ws.closed
            l5 = {
                "connected": ws_connected,
                "mode": self._active_mode_tag,
                "ws_rtt_avg_ms": self._ws_rtt_avg_ms(),
                "ws_rtt_max_ms": self._ws_rtt_max_ms(),
                "reconnect_count": self._reconnect_count,
                "last_disconnect_reason": self._last_disconnect_reason,
                "active_tasks": self.tasks.active_count(),
                "task_summary": self.tasks.quick_summary(),
            }

        # L6: SSH targets
        l6: dict[str, Any] = {}
        if check_ssh and self.ssh_targets:
            target_keys = tuple(sorted(self.ssh_targets.keys()))
            cache_valid = (
                not force
                and not offline
                and self._ssh_check_cache_ts > 0
                and (time.time() - self._ssh_check_cache_ts) < self.ssh_check_cache_sec
                and self._ssh_check_cache_keys == target_keys
            )
            if cache_valid:
                l6 = dict(self._ssh_check_cache)
            else:
                coros = [
                    self._check_one_ssh_target(alias, self.ssh_targets[alias], offline=offline)
                    for alias in target_keys
                ]
                results = await asyncio.gather(*coros)
                l6 = {item["alias"]: item for item in results}
                if not offline:
                    self._ssh_check_cache = dict(l6)
                    self._ssh_check_cache_ts = time.time()
                    self._ssh_check_cache_keys = target_keys

            for alias, item in l6.items():
                if not item["ok"]:
                    issues.append(
                        {
                            "level": "warn",
                            "layer": "L6:ssh",
                            "code": f"ssh_{item['status']}",
                            "message": f"SSH target '{alias}' ({item['host']}:{item['port']}): {item['status']} — {item['error']}",
                            "fix_hint": item.get("fix_hint") or "",
                        }
                    )

        # L7: Overall rollup
        if any(i["level"] == "error" for i in issues):
            overall = "error"
        elif issues:
            overall = "warn"
        else:
            overall = "ok"

        checked_at = datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        report: dict[str, Any] = {
            "node_id": self.node_id,
            "checked_at_utc": checked_at,
            "overall": overall,
            "issues": issues,
            "runtime": l1,
            "dns": l2,
            "network": l3,
            "tls": l4,
            "wss": l5,
            "ssh_targets": l6,
        }

        # Compact summary cached for Hub /status telemetry
        self._last_health_summary = {
            "checked_at_utc": checked_at,
            "overall": overall,
            "issues": issues[:10],
            "proxy_rtt_ms": l3.get("proxy_rtt_ms") if not l3.get("skipped") else None,
            "proxy_http_ok": l3.get("proxy_http_ok") if not l3.get("skipped") else None,
            "direct_rtt_ms": l3.get("direct_rtt_ms") if not l3.get("skipped") else None,
            "direct_http_ok": l3.get("direct_http_ok") if not l3.get("skipped") else None,
            "fake_ip": l2.get("fake_ip") if not l2.get("skipped") else None,
            "tls_days_left": l4.get("days_left") if not l4.get("skipped") else None,
            "task_summary": self.tasks.quick_summary(),
            "ssh": {
                alias: {
                    "ok": v["ok"],
                    "status": v["status"],
                    "rtt_ms": v.get("ssh_rtt_ms") or v.get("tcp_rtt_ms"),
                    "fix_hint": v.get("fix_hint"),
                    "error": v.get("error"),
                }
                for alias, v in l6.items()
            },
        }
        return report

    async def handle_node_doctor(self, params: dict[str, Any]) -> dict[str, Any]:
        check_ssh = bool(params.get("check_ssh", True))
        check_network = bool(params.get("check_network", True))
        force = bool(params.get("force", False))
        report = await self.run_doctor(
            offline=False,
            check_ssh=check_ssh,
            check_network=check_network,
            force=force,
            probe_wss=False,
        )
        return {"ok": True, "output": report}

    async def _push_health_update(self, ws: aiohttp.ClientWebSocketResponse, force_ssh: bool = False) -> None:
        try:
            await self.run_doctor(
                offline=False,
                check_ssh=True,
                check_network=True,
                force=force_ssh,
                probe_wss=False,
            )
            if ws.closed:
                return
            await ws.send_json(
                {
                    "type": "health_update",
                    "capabilities": self._active_caps,
                    "ssh_targets": sorted(self.ssh_targets.keys()),
                    "config_sha256": self._config_sha256,
                    "ws_rtt_ms": self._ws_rtt_avg_ms(),
                    "reconnect_count": self._reconnect_count,
                    "last_disconnect_reason": self._last_disconnect_reason,
                    "active_tasks": self.tasks.active_count(),
                    "health": self._last_health_summary,
                }
            )
        except Exception as exc:
            logger.debug("Post-connect health_update failed: %s", exc)

    async def dispatch(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        handlers = {
            "exec_cli": self.handle_exec_cli,
            "task_manage": self.handle_task_manage,
            "iterm_send": self.handle_iterm_send,
            "iterm_read": self.handle_iterm_read,
            "fs_read": self.handle_fs_read,
            "fs_write": self.handle_fs_write,
            "fs_search": self.handle_fs_search,
            "fs_patch": self.handle_fs_patch,
            "node_doctor": self.handle_node_doctor,
            "node_pulse": self.handle_node_pulse,
        }
        handler = handlers.get(action)
        if handler is None:
            return {"ok": False, "error": f"Unsupported action: {action}"}
        try:
            return await handler(params)
        except Exception as exc:
            logger.exception("RPC action %s failed", action)
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    async def _heartbeat_loop(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        while not ws.closed:
            await asyncio.sleep(25)
            await ws.send_json(
                {
                    "type": "ping",
                    "ts": time.time(),
                    "mono": time.monotonic(),
                    "active_tasks": self.tasks.active_count(),
                    "ws_rtt_ms": self._ws_rtt_avg_ms(),
                }
            )

    async def _proxy_recovery_probe(
        self, ws: aiohttp.ClientWebSocketResponse, proxy_hp: tuple[str, int], switch_flag: list[bool]
    ) -> None:
        host, port = proxy_hp
        consecutive_ok = 0
        while not ws.closed:
            delay = 3.0 if consecutive_ok > 0 else self.proxy_probe_interval
            await asyncio.sleep(delay)
            if ws.closed:
                return
            res = await self._probe_http_healthz(use_proxy=True, timeout=4.0)
            rtt_ok = (
                self.proxy_max_rtt_ms <= 0
                or (res["rtt_ms"] is not None and res["rtt_ms"] <= self.proxy_max_rtt_ms)
            )
            if res["ok"] and rtt_ok:
                consecutive_ok += 1
                logger.info(
                    "Proxy %s:%d /healthz probe OK (%d/%d, rtt=%.1fms)",
                    host,
                    port,
                    consecutive_ok,
                    self.proxy_recover_successes,
                    res["rtt_ms"] or 0.0,
                )
                if consecutive_ok >= self.proxy_recover_successes:
                    for _ in range(15):
                        if self._in_flight_rpcs == 0:
                            break
                        await asyncio.sleep(1.0)
                    logger.info(
                        "Primary proxy %s:%d verified healthy (%d consecutive /healthz); switching back from direct fallback",
                        host,
                        port,
                        consecutive_ok,
                    )
                    switch_flag[0] = True
                    await ws.close(code=1000, message=b"Switching back to recovered proxy")
                    return
            else:
                if consecutive_ok > 0:
                    logger.info(
                        "Proxy %s:%d confirmation probe failed (%s); resetting hysteresis counter",
                        host,
                        port,
                        res.get("error") or f"rtt={res.get('rtt_ms')}ms",
                    )
                consecutive_ok = 0

    async def run_forever(self) -> None:
        loop = asyncio.get_running_loop()
        if hasattr(signal, "SIGHUP"):
            try:
                loop.add_signal_handler(signal.SIGHUP, self.reload_config)
            except (NotImplementedError, ValueError, RuntimeError):
                pass

        backoff = 2.0
        using_direct = self.proxy_url is None
        proxy_failures = 0
        headers = {
            "Authorization": f"Bearer {self.agent_token}",
            "X-Node-Id": self.node_id,
        }
        base_caps = ["cli", "tasks", "fs", "coding", "doctor", "pulse"]
        if self.term is not None:
            base_caps.append(f"terminal:{self.term.name}")

        while True:
            active_proxy = None if using_direct else self.proxy_url
            mode_tag = "via:direct-fallback" if (using_direct and self.proxy_url) else ("via:direct" if using_direct else "via:proxy")
            caps = base_caps + [mode_tag]
            self._active_mode_tag = mode_tag
            self._active_caps = caps
            switched_back = [False]
            try:
                logger.info(
                    "Connecting node '%s' v%s (backend=%s, mode=%s) to %s (proxy=%s)",
                    self.node_id,
                    AGENT_VERSION,
                    self.term.name if self.term else "none",
                    mode_tag,
                    self.hub_ws_url,
                    active_proxy or "direct",
                )
                timeout = aiohttp.ClientTimeout(total=None, sock_connect=12)
                connector = (
                    aiohttp.TCPConnector(
                        resolver=FallbackDNSResolver(self.fallback_dns_servers),
                        family=socket.AF_INET,
                        happy_eyeballs_delay=0.25,
                    )
                    if using_direct
                    else aiohttp.TCPConnector()
                )
                async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
                    async with session.ws_connect(
                        self.hub_ws_url,
                        headers=headers,
                        proxy=active_proxy,
                        heartbeat=30,
                        autoping=True,
                    ) as ws:
                        self._active_ws = ws
                        if self._has_connected_once:
                            self._reconnect_count += 1
                        await ws.send_json(
                            {
                                "type": "hello",
                                "node_id": self.node_id,
                                "agent_version": AGENT_VERSION,
                                "supervisor": _detect_supervisor(),
                                "config_sha256": self._config_sha256,
                                "hostname": socket.gethostname(),
                                "platform": f"{platform.system()} {platform.release()}",
                                "capabilities": caps,
                                "ssh_targets": sorted(self.ssh_targets.keys()),
                                "presets": sorted(self.presets.keys()),
                                "active_tasks": self.tasks.active_count(),
                                "reconnect_count": self._reconnect_count,
                                "last_disconnect_reason": self._last_disconnect_reason,
                                "health": self._last_health_summary,
                            }
                        )
                        ack = await asyncio.wait_for(ws.receive_json(), timeout=15)
                        if ack.get("type") != "hello_ack":
                            raise RuntimeError(f"Unexpected handshake frame: {ack}")
                        self._has_connected_once = True
                        logger.info("Connected and registered as node '%s' v%s (caps=%s)", self.node_id, AGENT_VERSION, caps)
                        backoff = 2.0
                        if not using_direct:
                            proxy_failures = 0

                        hb_task = asyncio.create_task(self._heartbeat_loop(ws))
                        health_task = asyncio.create_task(self._push_health_update(ws))
                        probe_task: asyncio.Task[Any] | None = None
                        proxy_hp = self._parse_proxy_host_port()
                        if using_direct and self.proxy_url and proxy_hp:
                            probe_task = asyncio.create_task(
                                self._proxy_recovery_probe(ws, proxy_hp, switched_back)
                            )
                        try:
                            async for msg in ws:
                                if msg.type == aiohttp.WSMsgType.TEXT:
                                    data = msg.json()
                                    mtype = data.get("type")
                                    if mtype == "rpc_request":
                                        asyncio.create_task(self._handle_rpc_frame(ws, data))
                                    elif mtype == "pong" and data.get("mono") is not None:
                                        try:
                                            rtt = round((time.monotonic() - float(data["mono"])) * 1000, 1)
                                            self._ws_rtt_samples.append(rtt)
                                        except Exception:
                                            pass
                                elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                                    self._last_disconnect_reason = f"ws_{msg.type.name.lower()}"
                                    break
                        finally:
                            self._active_ws = None
                            hb_task.cancel()
                            health_task.cancel()
                            if probe_task is not None:
                                probe_task.cancel()

                if switched_back[0]:
                    self._last_disconnect_reason = "switched_back_to_proxy"
                    using_direct = False
                    proxy_failures = 0
                    backoff = 1.0
                    continue
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._last_disconnect_reason = f"{type(exc).__name__}: {str(exc)[:120]}"
                if not using_direct and self.proxy_url and self.proxy_fallback_direct:
                    proxy_failures += 1
                    if proxy_failures >= self.proxy_fail_threshold:
                        logger.warning(
                            "Primary proxy %s failed %d times (%s); falling back to direct Cloudflare WSS",
                            self.proxy_url,
                            proxy_failures,
                            exc,
                        )
                        using_direct = True
                        backoff = 1.0
                        await asyncio.sleep(1.0)
                        continue
                elif using_direct and self.proxy_url:
                    probe_res = await self._probe_http_healthz(use_proxy=True, timeout=3.0)
                    if probe_res["ok"]:
                        logger.info(
                            "Direct connection failed (%s) but primary proxy /healthz is up (%.1fms); switching back to proxy",
                            exc,
                            probe_res["rtt_ms"] or 0.0,
                        )
                        using_direct = False
                        proxy_failures = 0
                        backoff = 1.0
                        await asyncio.sleep(1.0)
                        continue

                logger.warning("Connection lost (%s); reconnecting in %.1fs...", exc, backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2.0, 30.0)

    async def _handle_rpc_frame(self, ws: aiohttp.ClientWebSocketResponse, frame: dict[str, Any]) -> None:
        req_id = frame.get("req_id")
        action = str(frame.get("action", ""))
        params = frame.get("params") or {}
        self._in_flight_rpcs += 1
        timings_ctx: dict[str, int] = {}
        token = _RPC_TIMINGS_CTX.set(timings_ctx)
        try:
            t0 = time.monotonic()
            result = await self.dispatch(action, params)
            agent_total_ms = int((time.monotonic() - t0) * 1000)
            timings_ctx.setdefault("agent_exec_ms", agent_total_ms)
            timings_ctx["agent_total_ms"] = agent_total_ms
            if not ws.closed:
                await ws.send_json(
                    {
                        "type": "rpc_response",
                        "req_id": req_id,
                        "result": result,
                        "timings_ms": timings_ctx,
                    }
                )
        finally:
            _RPC_TIMINGS_CTX.reset(token)
            self._in_flight_rpcs -= 1


def _format_doctor_report(report: dict[str, Any]) -> str:
    rt = report["runtime"]
    lines = [
        f"=== MCP Agent Doctor · {report['node_id']} (overall: {report['overall'].upper()}) ===",
        f"L1 Runtime : v{rt['agent_version']} | supervisor={rt['supervisor']} | host={rt['hostname']} | {rt['platform']} | py={rt['python']}",
        f"             backend={rt['terminal_backend']} | sha={rt['config_sha256']} | tools={','.join(k for k, v in rt['tools'].items() if v)}",
    ]
    dns = report.get("dns") or {}
    if not dns.get("skipped"):
        lines.append(
            f"L2 DNS     : sys={dns.get('default_ips')} ({dns.get('default_ms')}ms, fake_ip={dns.get('fake_ip')}) | "
            f"fallback={dns.get('fallback_ips')} ({dns.get('fallback_ms')}ms)"
        )
    net = report.get("network") or {}
    if not net.get("skipped"):
        p_str = (
            f"proxy={'OK' if net.get('proxy_http_ok') else 'FAIL'} ({net.get('proxy_rtt_ms')}ms)"
            if net.get("proxy_url")
            else "proxy=none"
        )
        d_str = f"direct={'OK' if net.get('direct_http_ok') else 'FAIL'} ({net.get('direct_rtt_ms')}ms)"
        lines.append(f"L3 Network : {p_str} | {d_str} | skew={net.get('clock_skew_sec')}s")
    tls = report.get("tls") or {}
    if not tls.get("skipped"):
        if tls.get("ok"):
            lines.append(
                f"L4 TLS     : OK ({tls.get('tls_version')}, {tls.get('rtt_ms')}ms, days_left={tls.get('days_left')}, issuer={tls.get('issuer')})"
            )
        else:
            lines.append(f"L4 TLS     : FAIL ({tls.get('error')})")
    wss = report.get("wss") or {}
    if "probe_ok" in wss:
        lines.append(
            f"L5 WSS     : {'OK' if wss['probe_ok'] else 'FAIL'} (via={wss.get('via')}, {wss.get('handshake_ms')}ms, "
            f"hub=v{wss.get('hub_version')}, expected=v{wss.get('expected_agent_version')}, daemon_online={wss.get('daemon_online')})"
        )
    ssh_map = report.get("ssh_targets") or {}
    if ssh_map:
        lines.append("L6 SSH     :")
        for alias, item in ssh_map.items():
            mark = "OK" if item["ok"] else "FAIL"
            rtt = item.get("ssh_rtt_ms") or item.get("tcp_rtt_ms")
            lines.append(f"             - {alias} ({item['host']}:{item['port']}): {mark} [{item['status']}] {rtt or '-'}ms")
            if item.get("fix_hint"):
                lines.append(f"               fix: {item['fix_hint']}")
    issues = report.get("issues") or []
    if issues:
        lines.append(f"Issues ({len(issues)}):")
        for iss in issues:
            lines.append(f"  [{iss['level'].upper()}] {iss['layer']} {iss['code']}: {iss['message']}")
            if iss.get("fix_hint"):
                lines.append(f"         -> {iss['fix_hint']}")
    else:
        lines.append("Issues (0): All checks passed.")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=f"MCP Remote Agent v{AGENT_VERSION}")
    parser.add_argument("config", nargs="?", default="agent_config.yaml", help="Path to agent_config.yaml")
    parser.add_argument("--doctor", action="store_true", help="Run 7-layer self-diagnostics and exit")
    parser.add_argument("--offline", action="store_true", help="Skip network/WSS/SSH probes (pre-flight config check)")
    parser.add_argument("--no-ssh", action="store_true", help="Skip SSH target probes during --doctor")
    parser.add_argument("--json", action="store_true", help="Output --doctor report as JSON")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero on warnings as well as errors")
    args = parser.parse_args()

    cfg_path = Path(args.config).expanduser()
    if not cfg_path.is_file():
        logger.error("Config file not found: %s", cfg_path)
        sys.exit(1)
    with cfg_path.open("r", encoding="utf-8") as fh:
        config = yaml.safe_load(fh)
    agent = MacAgent(config, cfg_path=cfg_path)

    if args.doctor:
        report = asyncio.run(
            agent.run_doctor(
                offline=args.offline,
                check_ssh=not args.no_ssh,
                check_network=not args.offline,
                force=True,
                probe_wss=not args.offline,
            )
        )
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(_format_doctor_report(report))
        if report["overall"] == "error" or (args.strict and report["overall"] != "ok"):
            sys.exit(1)
        sys.exit(0)

    try:
        asyncio.run(agent.run_forever())
    except KeyboardInterrupt:
        logger.info("Agent stopped by user")


if __name__ == "__main__":
    main()
