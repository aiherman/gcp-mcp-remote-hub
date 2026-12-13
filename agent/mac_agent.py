#!/usr/bin/env python3
"""
Local Mac Agent (Execution Plane) v2.2.0 — Hardened + Proxy Fallback Edition
- Outbound WSS via aiohttp (supports sing-box HTTP proxy or direct roaming)
- Automatic proxy_fallback_direct: falls back to direct Cloudflare WSS (with
  fallback DNS 223.5.5.5/119.29.29.29 + Happy Eyeballs multi-IP racing) after
  consecutive proxy failures, and automatically switches back when proxy recovers
- Non-interactive env injection + explicit bash/zsh shell selection in exec_cli
- Background async TaskManager (task_manage: list/status/read/stdin/kill)
- Hardened TmuxController (=sname exact match, 200x50, capture-pane -J, load-buffer/paste-buffer -p)
- Hardened ITermController (user.mcp_session_name, dedicated 'mcp' default, chunked Bracketed Paste)
- Per-session asyncio.Lock + strict validation against simultaneous control_char & command
- Fixed safety policy (allows ssh/scp -i <key> auth while blocking private key exfiltration)
- Sensitive file denylist (.env, *.key, *.pem, id_*) + automatic token redaction (2.b)
- SIGHUP live config hot-reload (no WSS disconnect when editing ssh_targets/allowed_roots)
- Persistent rotating file log (~/mcp-agent/logs/agent.log, 10MB x 5)
"""

from __future__ import annotations

import asyncio
import collections
import difflib
import fnmatch
import logging
from logging.handlers import RotatingFileHandler
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import struct
import sys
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

NON_INTERACTIVE_ENV = {
    "GIT_TERMINAL_PROMPT": "0",
    "DEBIAN_FRONTEND": "noninteractive",
    "HOMEBREW_NO_AUTO_UPDATE": "1",
    "PAGER": "cat",
    "LESS": "-FRX",
}


def redact_secrets(text: str) -> str:
    text = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _SECRET_KV_RE.sub(r"\1[REDACTED]", text)
    text = _BEARER_RE.sub(r"\1[REDACTED]", text)
    return text


def _truncate(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    head = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return f"{head}\n\n...[truncated {len(encoded) - max_bytes} bytes]"


def _sanitize_session_name(name: str | None) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "_", (name or "mcp").strip())
    return cleaned[:48] or "mcp"


def _validate_send_args(command: str, control_char: str | None) -> None:
    if control_char and command:
        raise ValueError("Do not pass both 'command' and 'control_char' in the same call.")
    if not control_char and command == "":
        raise ValueError("Either 'command' or 'control_char' must be provided.")


# ---------------------------------------------------------------------------
# Background Task Manager (exec_cli background=True + task_manage)
# ---------------------------------------------------------------------------
@dataclass
class BackgroundTask:
    task_id: str
    command: str
    target: str
    proc: asyncio.subprocess.Process
    started_at: float = field(default_factory=time.monotonic)
    finished_at: float | None = None
    output_lines: collections.deque[str] = field(default_factory=lambda: collections.deque(maxlen=2000))
    _readers: list[asyncio.Task[Any]] = field(default_factory=list)

    @property
    def running(self) -> bool:
        return self.proc.returncode is None

    @property
    def elapsed_sec(self) -> float:
        end = self.finished_at if self.finished_at is not None else time.monotonic()
        return round(end - self.started_at, 2)


class TaskManager:
    def __init__(self, max_tasks: int = 30) -> None:
        self.tasks: dict[str, BackgroundTask] = {}
        self.max_tasks = max_tasks

    def _prune(self) -> None:
        now = time.monotonic()
        expired = [
            tid for tid, t in self.tasks.items()
            if not t.running and t.finished_at is not None and (now - t.finished_at) > 3600
        ]
        for tid in expired:
            self.tasks.pop(tid, None)
        while len(self.tasks) > self.max_tasks:
            finished = [t for t in self.tasks.values() if not t.running]
            if not finished:
                break
            oldest = min(finished, key=lambda x: x.started_at)
            self.tasks.pop(oldest.task_id, None)

    async def start(self, proc: asyncio.subprocess.Process, command: str, target: str) -> BackgroundTask:
        self._prune()
        task_id = f"t_{secrets.token_hex(4)}"
        task = BackgroundTask(task_id=task_id, command=command, target=target, proc=proc)
        self.tasks[task_id] = task

        async def _pump(stream: asyncio.StreamReader | None, prefix: str = "") -> None:
            if stream is None:
                return
            while True:
                line = await stream.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").rstrip("\r\n")
                task.output_lines.append(f"{prefix}{text}")

        async def _waiter() -> None:
            await proc.wait()
            task.finished_at = time.monotonic()

        task._readers = [
            asyncio.create_task(_pump(proc.stdout)),
            asyncio.create_task(_pump(proc.stderr, "[stderr] ")),
            asyncio.create_task(_waiter()),
        ]
        await asyncio.sleep(0.4)
        return task

    def list_tasks(self) -> list[dict[str, Any]]:
        self._prune()
        return [
            {
                "task_id": t.task_id,
                "status": "running" if t.running else "exited",
                "exit_code": t.proc.returncode,
                "elapsed_sec": t.elapsed_sec,
                "target": t.target,
                "command": t.command[:120],
            }
            for t in sorted(self.tasks.values(), key=lambda x: x.started_at, reverse=True)
        ]

    def get(self, task_id: str) -> BackgroundTask:
        t = self.tasks.get(task_id)
        if t is None:
            raise KeyError(f"Unknown task_id '{task_id}'. Call task_manage(action='list') to inspect tasks.")
        return t

    def read_tail(self, task_id: str, tail_lines: int = 80) -> str:
        t = self.get(task_id)
        want = max(1, min(int(tail_lines), 300))
        lines = list(t.output_lines)[-want:]
        header = f"[task_id={t.task_id} | status={'running' if t.running else 'exited'} | exit_code={t.proc.returncode} | elapsed={t.elapsed_sec}s]"
        body = "\n".join(lines) if lines else "(no output yet)"
        return f"{header}\n{body}"

    async def send_stdin(self, task_id: str, input_text: str, press_enter: bool = True, tail_lines: int = 80) -> str:
        t = self.get(task_id)
        if not t.running or t.proc.stdin is None:
            raise RuntimeError(f"Task '{task_id}' is not running (exit_code={t.proc.returncode}).")
        payload = input_text + ("\n" if press_enter else "")
        t.proc.stdin.write(payload.encode("utf-8"))
        await t.proc.stdin.drain()
        await asyncio.sleep(0.35)
        return self.read_tail(task_id, tail_lines=tail_lines)

    async def kill(self, task_id: str) -> str:
        t = self.get(task_id)
        if not t.running:
            return f"Task '{task_id}' already exited (exit_code={t.proc.returncode})."
        t.proc.terminate()
        try:
            await asyncio.wait_for(t.proc.wait(), timeout=2.0)
        except asyncio.TimeoutError:
            t.proc.kill()
            await t.proc.wait()
        t.finished_at = time.monotonic()
        return f"Killed task '{task_id}' (exit_code={t.proc.returncode})."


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
    ) -> str:
        if not self.available:
            raise RuntimeError("tmux is not installed (install via: brew install tmux)")
        _validate_send_args(command, control_char)
        sname = _sanitize_session_name(session_name)
        exact_target = f"={sname}"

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

            if "\n" in command or len(command.encode("utf-8")) > 256:
                buf_name = f"mcp_{secrets.token_hex(6)}"
                rc, _, err = await self._run("load-buffer", "-b", buf_name, "-", stdin_bytes=command.encode("utf-8"))
                if rc != 0:
                    raise RuntimeError(f"tmux load-buffer failed: {err.strip()}")
                rc2, _, err2 = await self._run("paste-buffer", "-d", "-p", "-b", buf_name, "-t", exact_target)
                if rc2 != 0:
                    raise RuntimeError(f"tmux paste-buffer failed: {err2.strip()}")
            else:
                rc, _, err = await self._run("send-keys", "-t", exact_target, "-l", "--", command)
                if rc != 0:
                    raise RuntimeError(err.strip())

            if press_enter:
                rc, _, err = await self._run("send-keys", "-t", exact_target, "Enter")
                if rc != 0:
                    raise RuntimeError(err.strip())
            return f"[tmux] Sent command to session '{sname}' (attach: tmux attach -t {sname})."

    async def read(self, session_name: str | None = None, lines: int = 60) -> str:
        if not self.available:
            raise RuntimeError("tmux is not installed (install via: brew install tmux)")
        sname = _sanitize_session_name(session_name)
        exact_target = f"={sname}"
        async with self._lock_for(sname):
            await self._ensure_session(sname)
            want = max(1, min(lines, 300))
            rc, out, err = await self._run("capture-pane", "-p", "-J", "-t", exact_target, "-S", f"-{want}")
            if rc != 0:
                raise RuntimeError(err.strip())
            rendered = [line.rstrip() for line in out.splitlines()]
            while rendered and rendered[-1] == "":
                rendered.pop()
            return "\n".join(rendered[-want:]) if rendered else "(empty tmux pane)"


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
    ) -> str:
        _validate_send_args(command, control_char)
        sname = _sanitize_session_name(session_name)
        async with self._lock_for(sname):
            app = await self._get_app()
            sess = await self._find_or_create_session(app, sname)
            if control_char:
                ch = control_char.strip().lower()
                if len(ch) != 1 or not ("a" <= ch <= "z"):
                    raise ValueError("control_char must be a single letter a-z (e.g. 'c' for Ctrl+C)")
                await sess.async_send_text(chr(ord(ch) - ord("a") + 1))
                return f"[iterm2] Sent Ctrl+{ch.upper()} to session '{sname}'."

            if "\n" in command or len(command.encode("utf-8")) > 256:
                payload = f"\x1b[200~{command}\x1b[201~"
                for i in range(0, len(payload), 512):
                    await sess.async_send_text(payload[i : i + 512])
                    await asyncio.sleep(0.02)
                if press_enter:
                    await sess.async_send_text("\n")
            else:
                await sess.async_send_text(command + ("\n" if press_enter else ""))
            return f"[iterm2] Sent command to session '{sname}'."

    async def read(self, session_name: str | None = None, lines: int = 60) -> str:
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
            rendered = [line.string.rstrip() for line in contents]
            while rendered and rendered[-1] == "":
                rendered.pop()
            return "\n".join(rendered) if rendered else "(empty terminal screen)"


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

    async def read(self, session_name: str | None = None, lines: int = 60) -> str:
        script = """
tell application "Terminal"
    if (count of windows) is 0 then
        return ""
    end if
    return contents of selected tab of front window
end tell
"""
        out = await self._osascript(script)
        want = max(1, min(lines, 300))
        rendered = [line.rstrip() for line in out.splitlines()]
        while rendered and rendered[-1] == "":
            rendered.pop()
        return "\n".join(rendered[-want:]) if rendered else "(empty Terminal.app window)"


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
        self.tasks = TaskManager()
        self._in_flight_rpcs = 0
        self._apply_reloadable_config(config)

    def _apply_reloadable_config(self, config: dict[str, Any]) -> None:
        self.max_output_bytes: int = int(config.get("max_output_bytes", 32768))
        raw_cwd = config.get("default_cwd") or "~"
        self.default_cwd: str = str(Path(raw_cwd).expanduser())
        self.allowed_roots: list[Path] = [
            Path(p).expanduser().resolve() for p in (config.get("allowed_roots") or ["~/workspace", "/tmp"])
        ]
        self.denied_file_patterns: list[str] = list(
            config.get("denied_file_patterns") or DEFAULT_DENIED_FILE_PATTERNS
        )
        self.ssh_targets: dict[str, dict[str, Any]] = config.get("ssh_targets") or {}
        patterns = config.get("blocked_command_patterns") or DEFAULT_BLOCKED_PATTERNS
        self.blocked_regexes = [re.compile(p, re.IGNORECASE) for p in patterns]

        self.proxy_fallback_direct: bool = bool(config.get("proxy_fallback_direct", True))
        self.proxy_fail_threshold: int = max(1, int(config.get("proxy_fail_threshold", 3)))
        self.proxy_probe_interval: float = max(10.0, float(config.get("proxy_probe_interval", 30.0)))
        self.fallback_dns_servers: list[str] = list(
            config.get("fallback_dns_servers") or ["223.5.5.5", "119.29.29.29"]
        )

    def _parse_proxy_host_port(self) -> tuple[str, int] | None:
        if not self.proxy_url:
            return None
        parsed = urllib.parse.urlparse(self.proxy_url)
        if not parsed.hostname:
            return None
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return parsed.hostname, port

    def reload_config(self) -> None:
        if self.cfg_path is None or not self.cfg_path.is_file():
            return
        try:
            with self.cfg_path.open("r", encoding="utf-8") as fh:
                new_cfg = yaml.safe_load(fh) or {}
            self._apply_reloadable_config(new_cfg)
            logger.info(
                "Hot-reloaded config from %s (ssh_targets=%s, allowed_roots=%d, proxy_fallback_direct=%s)",
                self.cfg_path,
                sorted(self.ssh_targets.keys()),
                len(self.allowed_roots),
                self.proxy_fallback_direct,
            )
        except Exception as exc:
            logger.error("Failed to hot-reload config: %s", exc)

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

    def _resolve_allowed_path(self, raw_path: str) -> Path:
        target = Path(raw_path).expanduser().resolve()
        for pat in self.denied_file_patterns:
            if fnmatch.fnmatch(target.name, pat):
                raise PermissionError(f"Access to sensitive file '{target.name}' is blocked by agent policy.")
        for root in self.allowed_roots:
            try:
                target.relative_to(root)
                return target
            except ValueError:
                continue
        roots_str = ", ".join(str(r) for r in self.allowed_roots)
        raise PermissionError(f"Path '{target}' is outside allowed_roots: [{roots_str}]")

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
            )

        work_dir = str(Path(cwd).expanduser()) if cwd else self.default_cwd
        if shell == "bash":
            shell_bin = shutil.which("bash") or "/bin/bash"
            return await asyncio.create_subprocess_exec(
                shell_bin, "-c", command,
                cwd=work_dir,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
        if shell == "zsh":
            shell_bin = shutil.which("zsh") or "/bin/zsh"
            return await asyncio.create_subprocess_exec(
                shell_bin, "-c", command,
                cwd=work_dir,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
        return await asyncio.create_subprocess_shell(
            command,
            cwd=work_dir,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )

    async def handle_exec_cli(self, params: dict[str, Any]) -> dict[str, Any]:
        command = str(params.get("command", "")).strip()
        if not command:
            return {"ok": False, "error": "Empty command"}
        blocked = self._check_command_safe(command)
        if blocked:
            logger.warning("BLOCKED exec_cli: %s", command)
            return {"ok": False, "error": blocked}

        timeout = max(1, min(int(params.get("timeout", 30)), 120))
        ssh_target = (params.get("ssh_target") or "").strip()
        shell = (params.get("shell") or "").strip().lower() or None
        cwd = params.get("cwd")
        background = bool(params.get("background", False))
        t0 = time.monotonic()

        proc = await self._spawn_cli(command, ssh_target, shell, cwd)

        if background:
            task = await self.tasks.start(proc, command, ssh_target or "local")
            logger.info("exec_cli[bg] task_id=%s target=%s cmd=%r", task.task_id, task.target, command)
            preview = redact_secrets(self.tasks.read_tail(task.task_id, tail_lines=40))
            return {"ok": True, "output": _truncate(preview, self.max_output_bytes)}

        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return {"ok": False, "error": f"Command timed out after {timeout}s (tip: use background=true for long tasks)"}

        elapsed = round(time.monotonic() - t0, 2)
        stdout = stdout_b.decode("utf-8", errors="replace")
        stderr = stderr_b.decode("utf-8", errors="replace")
        combined = f"[exit_code={proc.returncode} | elapsed={elapsed}s]\n"
        if stdout:
            combined += stdout
        if stderr:
            combined += f"\n--- stderr ---\n{stderr}"
        logger.info("exec_cli target=%s rc=%s elapsed=%ss cmd=%r", ssh_target or "local", proc.returncode, elapsed, command)
        cleaned = _truncate(redact_secrets(combined.strip()), self.max_output_bytes)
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
            return {
                "ok": True,
                "output": {
                    "task_id": t.task_id,
                    "status": "running" if t.running else "exited",
                    "exit_code": t.proc.returncode,
                    "elapsed_sec": t.elapsed_sec,
                    "target": t.target,
                },
            }
        if action == "read":
            out = self.tasks.read_tail(task_id, tail_lines=int(params.get("tail_lines", 80)))
            return {"ok": True, "output": _truncate(redact_secrets(out), self.max_output_bytes)}
        if action == "stdin":
            input_text = str(params.get("input_text", ""))
            press_enter = bool(params.get("press_enter", True))
            out = await self.tasks.send_stdin(
                task_id, input_text, press_enter=press_enter, tail_lines=int(params.get("tail_lines", 80))
            )
            logger.info("task_manage stdin task_id=%s bytes=%d", task_id, len(input_text))
            return {"ok": True, "output": _truncate(redact_secrets(out), self.max_output_bytes)}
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
        msg = await self.term.send(
            command=command,
            session_name=params.get("session_name"),
            press_enter=bool(params.get("press_enter", True)),
            control_char=control_char,
        )
        logger.info("term_send backend=%s session=%s ctrl=%s cmd=%r", self.term.name, params.get("session_name") or "mcp", control_char, command)
        return {"ok": True, "output": msg}

    async def handle_iterm_read(self, params: dict[str, Any]) -> dict[str, Any]:
        if self.term is None:
            return {"ok": False, "error": "Interactive terminal control is disabled on this node"}
        lines = int(params.get("lines", 60))
        out = await self.term.read(session_name=params.get("session_name"), lines=lines)
        return {"ok": True, "output": _truncate(redact_secrets(out), self.max_output_bytes)}

    async def handle_fs_read(self, params: dict[str, Any]) -> dict[str, Any]:
        path = self._resolve_allowed_path(str(params["path"]))
        max_bytes = min(int(params.get("max_bytes", 32768)), 131072)
        if not path.is_file():
            return {"ok": False, "error": f"File not found: {path}"}
        start_line = params.get("start_line")
        end_line = params.get("end_line")
        if start_line is not None or end_line is not None:
            raw_text = path.read_text(encoding="utf-8", errors="replace")
            lines = raw_text.splitlines()
            total = len(lines)
            s = max(1, int(start_line)) if start_line is not None else 1
            e = min(total, int(end_line)) if end_line is not None else total
            if s > total and total > 0:
                return {"ok": False, "error": f"start_line {s} exceeds total lines ({total}) in {path}"}
            numbered = [f"{idx}: {lines[idx - 1]}" for idx in range(s, e + 1)]
            header = f"[{path} lines {s}-{e} of {total}]\n"
            out = header + "\n".join(numbered)
            return {"ok": True, "output": _truncate(redact_secrets(out), max_bytes)}
        data = path.read_bytes()
        text = data[:max_bytes].decode("utf-8", errors="replace")
        if len(data) > max_bytes:
            text += f"\n\n...[truncated {len(data) - max_bytes} bytes]"
        return {"ok": True, "output": redact_secrets(text)}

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
        target = self._resolve_allowed_path(str(params.get("path", ".")))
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
                "-g", "!.env*",
                "-g", "!*.key",
                "-g", "!*.pem",
                "-g", "!id_*",
                "-g", "!.git/",
            ]
            if fixed_strings:
                argv.append("-F")
            if glob_pat:
                argv.extend(["-g", str(glob_pat)])
            argv.extend(["--", query, str(target)])
        else:
            argv = ["grep", "-rn", "--exclude=.env*", "--exclude=*.key", "--exclude=*.pem", "--exclude-dir=.git"]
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

    async def handle_fs_patch(self, params: dict[str, Any]) -> dict[str, Any]:
        path = self._resolve_allowed_path(str(params["path"]))
        if not path.is_file():
            return {"ok": False, "error": f"File not found: {path}"}
        old_text = str(params.get("old_text", ""))
        new_text = str(params.get("new_text", ""))
        replace_all = bool(params.get("replace_all", False))
        if not old_text:
            return {"ok": False, "error": "old_text must be non-empty"}
        original = path.read_text(encoding="utf-8")
        count = original.count(old_text)
        if count == 0:
            return {"ok": False, "error": f"old_text not found in {path}"}
        if count > 1 and not replace_all:
            return {
                "ok": False,
                "error": f"old_text matched {count} times in {path}; include more surrounding context or set replace_all=true",
            }
        updated = original.replace(old_text, new_text) if replace_all else original.replace(old_text, new_text, 1)
        tmp_path = path.with_name(f".{path.name}.mcp_patch_tmp")
        try:
            tmp_path.write_text(updated, encoding="utf-8")
            os.replace(tmp_path, path)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
        diff_lines = list(
            difflib.unified_diff(
                original.splitlines(),
                updated.splitlines(),
                fromfile=f"a/{path.name}",
                tofile=f"b/{path.name}",
                lineterm="",
                n=2,
            )
        )
        replaced_n = count if replace_all else 1
        logger.info("fs_patch path=%s replacements=%d", path, replaced_n)
        summary = f"Patched {path} ({replaced_n} replacement(s)):\n" + "\n".join(diff_lines[:120])
        return {"ok": True, "output": _truncate(redact_secrets(summary), self.max_output_bytes)}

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
            await ws.send_json({"type": "ping", "ts": time.time()})

    async def _proxy_recovery_probe(
        self, ws: aiohttp.ClientWebSocketResponse, proxy_hp: tuple[str, int], switch_flag: list[bool]
    ) -> None:
        host, port = proxy_hp
        while not ws.closed:
            await asyncio.sleep(self.proxy_probe_interval)
            if await _tcp_probe(host, port, timeout=2.0):
                for _ in range(15):
                    if self._in_flight_rpcs == 0:
                        break
                    await asyncio.sleep(1.0)
                logger.info(
                    "Primary proxy %s:%d recovered; closing direct fallback to switch back to proxy",
                    host,
                    port,
                )
                switch_flag[0] = True
                await ws.close(code=1000, message=b"Switching back to recovered proxy")
                return

    async def run_forever(self) -> None:
        loop = asyncio.get_running_loop()
        if hasattr(signal, "SIGHUP"):
            try:
                loop.add_signal_handler(signal.SIGHUP, self.reload_config)
            except NotImplementedError:
                pass

        backoff = 2.0
        using_direct = self.proxy_url is None
        proxy_failures = 0
        headers = {
            "Authorization": f"Bearer {self.agent_token}",
            "X-Node-Id": self.node_id,
        }
        base_caps = ["cli", "tasks", "fs", "coding"]
        if self.term is not None:
            base_caps.append(f"terminal:{self.term.name}")

        while True:
            active_proxy = None if using_direct else self.proxy_url
            mode_tag = "via:direct-fallback" if (using_direct and self.proxy_url) else ("via:direct" if using_direct else "via:proxy")
            caps = base_caps + [mode_tag]
            switched_back = [False]
            try:
                logger.info(
                    "Connecting node '%s' v2.2 (backend=%s, mode=%s) to %s (proxy=%s)",
                    self.node_id,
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
                        await ws.send_json(
                            {
                                "type": "hello",
                                "node_id": self.node_id,
                                "hostname": socket.gethostname(),
                                "platform": f"{platform.system()} {platform.release()}",
                                "capabilities": caps,
                                "ssh_targets": sorted(self.ssh_targets.keys()),
                            }
                        )
                        ack = await asyncio.wait_for(ws.receive_json(), timeout=15)
                        if ack.get("type") != "hello_ack":
                            raise RuntimeError(f"Unexpected handshake frame: {ack}")
                        logger.info("Connected and registered as node '%s' (caps=%s)", self.node_id, caps)
                        backoff = 2.0
                        if not using_direct:
                            proxy_failures = 0

                        hb_task = asyncio.create_task(self._heartbeat_loop(ws))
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
                                    if data.get("type") == "rpc_request":
                                        asyncio.create_task(self._handle_rpc_frame(ws, data))
                                elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                                    break
                        finally:
                            hb_task.cancel()
                            if probe_task is not None:
                                probe_task.cancel()

                if switched_back[0]:
                    using_direct = False
                    proxy_failures = 0
                    backoff = 1.0
                    continue
            except asyncio.CancelledError:
                raise
            except Exception as exc:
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
                    proxy_hp = self._parse_proxy_host_port()
                    if proxy_hp and await _tcp_probe(proxy_hp[0], proxy_hp[1], timeout=1.5):
                        logger.info("Direct connection failed (%s) but primary proxy is up; switching back to proxy", exc)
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
        try:
            result = await self.dispatch(action, params)
            if not ws.closed:
                await ws.send_json({"type": "rpc_response", "req_id": req_id, "result": result})
        finally:
            self._in_flight_rpcs -= 1


def main() -> None:
    cfg_path = Path(sys.argv[1] if len(sys.argv) > 1 else "agent_config.yaml").expanduser()
    if not cfg_path.is_file():
        logger.error("Config file not found: %s", cfg_path)
        sys.exit(1)
    with cfg_path.open("r", encoding="utf-8") as fh:
        config = yaml.safe_load(fh)
    agent = MacAgent(config, cfg_path=cfg_path)
    try:
        asyncio.run(agent.run_forever())
    except KeyboardInterrupt:
        logger.info("Agent stopped by user")


if __name__ == "__main__":
    main()
