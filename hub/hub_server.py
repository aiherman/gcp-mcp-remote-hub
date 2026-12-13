#!/usr/bin/env python3
"""
GCP Cloud MCP Hub (Control Plane) v1.4.0
- OAuth 2.1 + PKCE (S256) + Dynamic Client Registration (RFC 7591, bounded) + Persistent Refresh Token
- Streamable HTTP MCP endpoint (/mcp) compatible with Gemini Connected Apps
- Authenticated WSS Device Registry (/agent/ws) with read timeout, X-Probe-Only & live telemetry sync
- Non-blocking SQLite command audit log (audit_logs) with automatic secret redaction
- 11 MCP tools with annotations, streaming task_manage (offset/grep/wait), and cluster_doctor
- /status dashboard + /api/status + /api/doctor protected by ADMIN_PASSWORD cookie
- Origin CA certificate expiry inspection & agent version drift detection
"""

from __future__ import annotations

import asyncio
import base64
import datetime
import hashlib
import hmac
import html
import json
import logging
import os
import re
import resource
import secrets
import signal
import sqlite3
import ssl
import subprocess
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from status_ui import DASHBOARD_HTML, LOGIN_HTML

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("mcp-hub")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
HUB_VERSION = "1.4.0"
EXPECTED_AGENT_VERSION = os.getenv("EXPECTED_AGENT_VERSION", "2.3.0").strip()
HUB_STARTED_AT = time.time()
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "https://mcp.example.com").rstrip("/")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
DB_PATH = Path(os.getenv("HUB_DB_PATH", "/var/lib/mcp-hub/hub.db"))
TLS_CERT_PATH = os.getenv("TLS_CERT_PATH", "/opt/mcp-hub/certs/origin.pem").strip()
ACCESS_TOKEN_TTL = int(os.getenv("ACCESS_TOKEN_TTL", str(24 * 3600)))
REFRESH_TOKEN_TTL = int(os.getenv("REFRESH_TOKEN_TTL", str(90 * 24 * 3600)))
AUTH_CODE_TTL = int(os.getenv("AUTH_CODE_TTL", "300"))
RPC_DEFAULT_TIMEOUT = float(os.getenv("RPC_DEFAULT_TIMEOUT", "45"))
WS_READ_TIMEOUT = float(os.getenv("WS_READ_TIMEOUT", "90"))
AUDIT_MAX_ROWS = int(os.getenv("AUDIT_MAX_ROWS", "5000"))
MAX_OAUTH_CLIENTS = int(os.getenv("MAX_OAUTH_CLIENTS", "100"))
AGENT_TOKENS_FILE = os.getenv("AGENT_TOKENS_FILE", "").strip()
STATUS_COOKIE_NAME = "mcp_status_session"
STATUS_COOKIE_TTL = 7 * 24 * 3600

AUDITED_TOOLS = {"iterm_send", "iterm_read", "exec_cli", "task_manage", "fs_read", "fs_write", "fs_search", "fs_patch"}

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


def _load_agent_tokens() -> dict[str, str]:
    tokens: dict[str, str] = {}
    raw = os.getenv("AGENT_TOKENS_JSON", "{}")
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("AGENT_TOKENS_JSON must be a JSON object")
        tokens.update({str(k): str(v) for k, v in data.items() if v})
    except Exception as exc:
        logger.error("Failed to parse AGENT_TOKENS_JSON: %s", exc)
    if AGENT_TOKENS_FILE:
        p = Path(AGENT_TOKENS_FILE).expanduser()
        if p.is_file():
            try:
                file_data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(file_data, dict):
                    tokens.update({str(k): str(v) for k, v in file_data.items() if v})
            except Exception as exc:
                logger.error("Failed to parse AGENT_TOKENS_FILE (%s): %s", p, exc)
    return tokens


AGENT_TOKENS: dict[str, str] = _load_agent_tokens()


def inspect_tls_cert(cert_path: str | None = None) -> dict[str, Any]:
    path_str = (cert_path if cert_path is not None else TLS_CERT_PATH).strip()
    if not path_str:
        return {"configured": False, "exists": False, "path": "", "status": "missing"}
    p = Path(path_str).expanduser()
    if not p.is_file():
        return {"configured": True, "exists": False, "path": str(p), "status": "missing"}

    not_after = ""
    subject = ""
    issuer = ""
    san: list[str] = []
    try:
        decoded = ssl._ssl._test_decode_cert(str(p))  # type: ignore[attr-defined]
        not_after = str(decoded.get("notAfter") or "")
        if decoded.get("subject"):
            subject = ", ".join(f"{k}={v}" for rdn in decoded["subject"] for k, v in rdn)
        if decoded.get("issuer"):
            issuer = ", ".join(f"{k}={v}" for rdn in decoded["issuer"] for k, v in rdn)
        if decoded.get("subjectAltName"):
            san = [f"{k}:{v}" for k, v in decoded["subjectAltName"]][:12]
    except Exception:
        try:
            cp = subprocess.run(
                ["openssl", "x509", "-in", str(p), "-noout", "-enddate", "-subject", "-issuer"],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            if cp.returncode == 0:
                for line in cp.stdout.splitlines():
                    if line.startswith("notAfter="):
                        not_after = line.split("=", 1)[1].strip()
                    elif line.startswith("subject="):
                        subject = line.split("=", 1)[1].strip()
                    elif line.startswith("issuer="):
                        issuer = line.split("=", 1)[1].strip()
        except Exception as exc:
            return {
                "configured": True,
                "exists": True,
                "path": str(p),
                "status": "error",
                "error": str(exc),
            }

    days_left: int | None = None
    if not_after:
        try:
            exp_ts = ssl.cert_time_to_seconds(not_after)
            days_left = int((exp_ts - time.time()) // 86400)
        except Exception:
            pass

    if days_left is None:
        status = "unknown"
    elif days_left <= 0:
        status = "expired"
    elif days_left < 7:
        status = "critical"
    elif days_left < 30:
        status = "warn"
    else:
        status = "ok"

    return {
        "configured": True,
        "exists": True,
        "path": str(p),
        "not_after": not_after,
        "days_left": days_left,
        "subject": subject,
        "issuer": issuer,
        "san": san,
        "status": status,
    }


GOOGLE_REDIRECT_PREFIXES = (
    "https://oauth-redirect.googleusercontent.com/r/",
    "https://oauth-redirect-sandbox.googleusercontent.com/r/",
    "https://oauth-redirect-test.googleusercontent.com/r/",
    "https://oauth-redirect.googleusercontent.com/a/",
    "https://oauth-redirect-sandbox.googleusercontent.com/a/",
    "https://oauth-redirect-test.googleusercontent.com/a/",
)
EXTRA_REDIRECT_PREFIXES = tuple(
    p.strip() for p in os.getenv("EXTRA_REDIRECT_PREFIXES", "").split(",") if p.strip()
)
ALLOWED_REDIRECT_PREFIXES = GOOGLE_REDIRECT_PREFIXES + EXTRA_REDIRECT_PREFIXES


def _is_allowed_redirect_uri(uri: str) -> bool:
    return any(uri.startswith(prefix) for prefix in ALLOWED_REDIRECT_PREFIXES)


def _is_client_redirect_uri_allowed(client: sqlite3.Row, uri: str) -> bool:
    if not _is_allowed_redirect_uri(uri):
        return False
    try:
        registered = json.loads(client["redirect_uris"])
    except Exception:
        return False
    if not isinstance(registered, list) or not registered:
        return False
    if uri in registered:
        return True
    # Static client stores allowed prefixes ending with '/'
    if client["client_name"] == "Static Configured Client":
        return any(isinstance(p, str) and uri.startswith(p) for p in registered)
    return False


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _preview(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "...[truncated]"


# ---------------------------------------------------------------------------
# Lightweight Brute-Force Rate Limiter & Stateless Signed Session Cookie
# ---------------------------------------------------------------------------
class LoginRateLimiter:
    """In-memory bounded IP rate limiter: 5 failed attempts -> 15 min lockout."""

    def __init__(self, max_fails: int = 5, lock_sec: int = 900, max_ips: int = 500) -> None:
        self.max_fails = max_fails
        self.lock_sec = lock_sec
        self.max_ips = max_ips
        self._records: dict[str, tuple[int, float]] = {}

    def _client_ip(self, request: Request) -> str:
        cf_ip = request.headers.get("cf-connecting-ip")
        if cf_ip:
            return cf_ip.strip()
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    def is_locked(self, request: Request) -> int:
        ip = self._client_ip(request)
        rec = self._records.get(ip)
        if not rec:
            return 0
        fails, until = rec
        now = time.time()
        if fails >= self.max_fails and until > now:
            return int(until - now)
        if until <= now:
            self._records.pop(ip, None)
        return 0

    def record_failure(self, request: Request) -> None:
        ip = self._client_ip(request)
        now = time.time()
        if len(self._records) >= self.max_ips:
            self._records = {k: v for k, v in self._records.items() if v[1] > now}
        fails, _ = self._records.get(ip, (0, 0.0))
        fails += 1
        self._records[ip] = (fails, now + self.lock_sec)

    def clear(self, request: Request) -> None:
        self._records.pop(self._client_ip(request), None)


def _sign_session(exp: int) -> str:
    key = hashlib.sha256(f"mcp-status:{ADMIN_PASSWORD}".encode("utf-8")).digest()
    msg = str(exp).encode("ascii")
    sig = hmac.new(key, msg, hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def _verify_session_cookie(cookie_val: str | None) -> bool:
    if not cookie_val or not ADMIN_PASSWORD or "." not in cookie_val:
        return False
    exp_s, sig = cookie_val.split(".", 1)
    try:
        exp = int(exp_s)
    except ValueError:
        return False
    if exp < int(time.time()):
        return False
    expected = _sign_session(exp).split(".", 1)[1]
    return hmac.compare_digest(sig, expected)


# ---------------------------------------------------------------------------
# SQLite persistence for OAuth clients/tokens + non-blocking audit logs
# ---------------------------------------------------------------------------
class HubStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._audit_write_count = 0
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_secret TEXT NOT NULL,
                    client_name TEXT NOT NULL,
                    redirect_uris TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    access_token TEXT PRIMARY KEY,
                    refresh_token TEXT UNIQUE NOT NULL,
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    access_expires_at INTEGER NOT NULL,
                    refresh_expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    ts_iso TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    output_preview TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_logs_node ON audit_logs(node_id, ts DESC);
                """
            )
            static_id = os.getenv("STATIC_OAUTH_CLIENT_ID", "").strip()
            static_secret = os.getenv("STATIC_OAUTH_CLIENT_SECRET", "").strip()
            if static_id and static_secret:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO oauth_clients
                    (client_id, client_secret, client_name, redirect_uris, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        static_id,
                        static_secret,
                        "Static Configured Client",
                        json.dumps(list(ALLOWED_REDIRECT_PREFIXES)),
                        int(time.time()),
                    ),
                )

    def count_clients(self) -> int:
        with self._conn() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0])

    def register_client(self, client_name: str, redirect_uris: list[str]) -> dict[str, Any]:
        client_id = f"mcp_{secrets.token_urlsafe(18)}"
        client_secret = secrets.token_urlsafe(32)
        now = int(time.time())
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO oauth_clients (client_id, client_secret, client_name, redirect_uris, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (client_id, client_secret, client_name, json.dumps(redirect_uris), now),
            )
        return {
            "client_id": client_id,
            "client_secret": client_secret,
            "client_id_issued_at": now,
            "client_secret_expires_at": 0,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_post",
        }

    def get_client(self, client_id: str) -> sqlite3.Row | None:
        with self._conn() as conn:
            return conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,)
            ).fetchone()

    def create_code(
        self, client_id: str, redirect_uri: str, code_challenge: str, scope: str
    ) -> str:
        code = secrets.token_urlsafe(32)
        expires_at = int(time.time()) + AUTH_CODE_TTL
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO oauth_codes (code, client_id, redirect_uri, code_challenge, scope, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (code, client_id, redirect_uri, code_challenge, scope, expires_at),
            )
        return code

    def consume_code(self, code: str) -> sqlite3.Row | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM oauth_codes WHERE code = ?", (code,)).fetchone()
            if row is not None:
                conn.execute("DELETE FROM oauth_codes WHERE code = ?", (code,))
            return row

    def issue_tokens(self, client_id: str, scope: str) -> dict[str, Any]:
        now = int(time.time())
        access_token = f"at_{secrets.token_urlsafe(36)}"
        refresh_token = f"rt_{secrets.token_urlsafe(42)}"
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO oauth_tokens
                (access_token, refresh_token, client_id, scope, access_expires_at, refresh_expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    access_token,
                    refresh_token,
                    client_id,
                    scope,
                    now + ACCESS_TOKEN_TTL,
                    now + REFRESH_TOKEN_TTL,
                ),
            )
        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL,
            "refresh_token": refresh_token,
            "scope": scope,
        }

    def refresh_access_token(self, refresh_token: str, client_id: str) -> dict[str, Any] | None:
        now = int(time.time())
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_tokens WHERE refresh_token = ?", (refresh_token,)
            ).fetchone()
            if row is None or row["refresh_expires_at"] < now:
                return None
            if client_id and row["client_id"] != client_id:
                return None
            new_access = f"at_{secrets.token_urlsafe(36)}"
            conn.execute(
                """
                UPDATE oauth_tokens
                SET access_token = ?, access_expires_at = ?, refresh_expires_at = ?
                WHERE refresh_token = ?
                """,
                (new_access, now + ACCESS_TOKEN_TTL, now + REFRESH_TOKEN_TTL, refresh_token),
            )
            return {
                "access_token": new_access,
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL,
                "refresh_token": refresh_token,
                "scope": row["scope"],
            }

    def validate_access_token(self, token: str) -> bool:
        now = int(time.time())
        with self._conn() as conn:
            row = conn.execute(
                "SELECT access_expires_at FROM oauth_tokens WHERE access_token = ?", (token,)
            ).fetchone()
            return row is not None and row["access_expires_at"] >= now

    def revoke_token(self, token: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "DELETE FROM oauth_tokens WHERE access_token = ? OR refresh_token = ?",
                (token, token),
            )

    def write_audit_log(
        self,
        node_id: str,
        tool_name: str,
        args: dict[str, Any],
        ok: bool,
        duration_ms: int,
        output_text: str,
    ) -> None:
        now = int(time.time())
        ts_iso = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        args_str = _preview(redact_secrets(json.dumps(args, ensure_ascii=False)), 2000)
        out_str = _preview(redact_secrets(output_text), 500)
        self._audit_write_count += 1
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (ts, ts_iso, node_id, tool_name, args_json, ok, duration_ms, output_preview)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (now, ts_iso, node_id, tool_name, args_str, 1 if ok else 0, duration_ms, out_str),
            )
            if self._audit_write_count % 50 == 0:
                conn.execute(
                    """
                    DELETE FROM audit_logs
                    WHERE id <= (SELECT COALESCE(MAX(id), 0) - ? FROM audit_logs)
                    """,
                    (AUDIT_MAX_ROWS,),
                )

    def query_audit_logs(
        self,
        limit: int = 20,
        node_id: str | None = None,
        tool_name: str | None = None,
        only_errors: bool = False,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        clauses: list[str] = []
        params: list[Any] = []
        if node_id:
            clauses.append("node_id = ?")
            params.append(node_id.strip())
        if tool_name:
            clauses.append("tool_name = ?")
            params.append(tool_name.strip())
        if only_errors:
            clauses.append("ok = 0")

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, ts_iso, node_id, tool_name, args_json, ok, duration_ms, output_preview
            FROM audit_logs
            {where}
            ORDER BY id DESC
            LIMIT ?
        """
        params.append(limit)
        with self._conn() as conn:
            rows = conn.execute(sql, params).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            try:
                parsed_args = json.loads(r["args_json"])
            except Exception:
                parsed_args = r["args_json"]
            results.append(
                {
                    "id": r["id"],
                    "ts_utc": r["ts_iso"],
                    "node_id": r["node_id"],
                    "tool_name": r["tool_name"],
                    "args": parsed_args,
                    "ok": bool(r["ok"]),
                    "duration_ms": r["duration_ms"],
                    "output_preview": r["output_preview"],
                }
            )
        return results

    def get_status_metrics(self) -> dict[str, Any]:
        since = int(time.time()) - 24 * 3600
        with self._conn() as conn:
            total_rows = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            row24 = conn.execute(
                "SELECT COUNT(*) AS total, COALESCE(SUM(ok), 0) AS ok_cnt FROM audit_logs WHERE ts >= ?",
                (since,),
            ).fetchone()
        db_size_kb = round(self.db_path.stat().st_size / 1024, 1) if self.db_path.exists() else 0.0
        return {
            "total_audit_rows": int(total_rows),
            "db_size_kb": db_size_kb,
            "stats_24h": {"total": int(row24["total"]), "ok": int(row24["ok_cnt"])},
        }


# ---------------------------------------------------------------------------
# WebSocket Agent Registry & RPC Dispatcher
# ---------------------------------------------------------------------------
@dataclass
class AgentSession:
    node_id: str
    websocket: WebSocket
    hostname: str = ""
    platform: str = ""
    agent_version: str = ""
    supervisor: str = ""
    config_sha256: str = ""
    capabilities: list[str] = field(default_factory=list)
    ssh_targets: list[str] = field(default_factory=list)
    ws_rtt_ms: float | None = None
    reconnect_count: int = 0
    last_disconnect_reason: str = ""
    active_tasks: int = 0
    health: dict[str, Any] = field(default_factory=dict)
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    pending: dict[str, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)


class DeviceRegistry:
    def __init__(self) -> None:
        self.sessions: dict[str, AgentSession] = {}
        self.last_known: dict[str, dict[str, Any]] = {}
        self._lock = asyncio.Lock()

    def _snapshot(self, session: AgentSession) -> dict[str, Any]:
        return {
            "node_id": session.node_id,
            "hostname": session.hostname,
            "platform": session.platform,
            "agent_version": session.agent_version,
            "supervisor": session.supervisor,
            "config_sha256": session.config_sha256,
            "capabilities": list(session.capabilities),
            "ssh_targets": list(session.ssh_targets),
            "ws_rtt_ms": session.ws_rtt_ms,
            "reconnect_count": session.reconnect_count,
            "last_disconnect_reason": session.last_disconnect_reason,
            "active_tasks": session.active_tasks,
            "health": dict(session.health),
            "last_seen": session.last_seen,
        }

    async def register(self, session: AgentSession) -> None:
        async with self._lock:
            old = self.sessions.get(session.node_id)
            if old is not None and old.websocket is not session.websocket:
                logger.info("Replacing stale WebSocket session for node %s", session.node_id)
                for fut in old.pending.values():
                    if not fut.done():
                        fut.set_exception(RuntimeError("Agent reconnected; previous session closed"))
                try:
                    await old.websocket.close(code=1001, reason="Replaced by new connection")
                except Exception:
                    pass
            self.sessions[session.node_id] = session
            self.last_known[session.node_id] = self._snapshot(session)
            logger.info(
                "Node online: %s (v=%s, sup=%s, host=%s, caps=%s, ssh=%s)",
                session.node_id,
                session.agent_version or "?",
                session.supervisor or "?",
                session.hostname,
                session.capabilities,
                session.ssh_targets,
            )

    async def update_session(self, node_id: str, websocket: WebSocket, data: dict[str, Any]) -> None:
        async with self._lock:
            sess = self.sessions.get(node_id)
            if sess is None or sess.websocket is not websocket:
                return
            if "capabilities" in data and isinstance(data["capabilities"], list):
                sess.capabilities = [str(c) for c in data["capabilities"]]
            if "ssh_targets" in data and isinstance(data["ssh_targets"], list):
                sess.ssh_targets = [str(t) for t in data["ssh_targets"]]
            if "agent_version" in data and data["agent_version"]:
                sess.agent_version = str(data["agent_version"])
            if "supervisor" in data and data["supervisor"]:
                sess.supervisor = str(data["supervisor"])
            if "config_sha256" in data and data["config_sha256"]:
                sess.config_sha256 = str(data["config_sha256"])
            if "ws_rtt_ms" in data and data["ws_rtt_ms"] is not None:
                try:
                    sess.ws_rtt_ms = float(data["ws_rtt_ms"])
                except (TypeError, ValueError):
                    pass
            if "reconnect_count" in data and data["reconnect_count"] is not None:
                try:
                    sess.reconnect_count = int(data["reconnect_count"])
                except (TypeError, ValueError):
                    pass
            if "last_disconnect_reason" in data and data["last_disconnect_reason"] is not None:
                sess.last_disconnect_reason = str(data["last_disconnect_reason"])
            if "active_tasks" in data and data["active_tasks"] is not None:
                try:
                    sess.active_tasks = int(data["active_tasks"])
                except (TypeError, ValueError):
                    pass
            if "health" in data and isinstance(data["health"], dict):
                sess.health = data["health"]
            self.last_known[node_id] = self._snapshot(sess)

    async def update_health(self, node_id: str, health_summary: dict[str, Any]) -> None:
        async with self._lock:
            sess = self.sessions.get(node_id)
            if sess is not None:
                sess.health = health_summary
                self.last_known[node_id] = self._snapshot(sess)

    async def unregister(self, node_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            current = self.sessions.get(node_id)
            if current is not None and current.websocket is websocket:
                for fut in current.pending.values():
                    if not fut.done():
                        fut.set_exception(RuntimeError(f"Node '{node_id}' disconnected"))
                self.last_known[node_id] = self._snapshot(current)
                del self.sessions[node_id]
                logger.info("Node offline: %s", node_id)

    def list_nodes(self) -> list[dict[str, Any]]:
        now = time.time()
        all_ids = sorted(set(AGENT_TOKENS.keys()) | set(self.last_known.keys()) | set(self.sessions.keys()))
        result: list[dict[str, Any]] = []
        for nid in all_ids:
            sess = self.sessions.get(nid)
            if sess is not None:
                drift = bool(
                    sess.agent_version
                    and EXPECTED_AGENT_VERSION
                    and sess.agent_version != EXPECTED_AGENT_VERSION
                )
                result.append(
                    {
                        "node_id": nid,
                        "status": "online",
                        "hostname": sess.hostname,
                        "platform": sess.platform,
                        "agent_version": sess.agent_version,
                        "version_drift": drift,
                        "supervisor": sess.supervisor,
                        "config_sha256": sess.config_sha256,
                        "capabilities": sess.capabilities,
                        "ssh_targets": sess.ssh_targets,
                        "ws_rtt_ms": sess.ws_rtt_ms,
                        "reconnect_count": sess.reconnect_count,
                        "last_disconnect_reason": sess.last_disconnect_reason,
                        "active_tasks": sess.active_tasks,
                        "health": sess.health,
                        "uptime_sec": int(now - sess.connected_at),
                        "last_seen_sec_ago": int(now - sess.last_seen),
                    }
                )
            else:
                meta = self.last_known.get(nid, {})
                result.append(
                    {
                        "node_id": nid,
                        "status": "offline",
                        "hostname": meta.get("hostname", ""),
                        "platform": meta.get("platform", ""),
                        "agent_version": meta.get("agent_version", ""),
                        "version_drift": False,
                        "supervisor": meta.get("supervisor", ""),
                        "config_sha256": meta.get("config_sha256", ""),
                        "capabilities": meta.get("capabilities", []),
                        "ssh_targets": meta.get("ssh_targets", []),
                        "ws_rtt_ms": meta.get("ws_rtt_ms"),
                        "reconnect_count": meta.get("reconnect_count", 0),
                        "last_disconnect_reason": meta.get("last_disconnect_reason", ""),
                        "active_tasks": 0,
                        "health": meta.get("health", {}),
                        "last_seen_sec_ago": (
                            int(now - meta["last_seen"]) if "last_seen" in meta else None
                        ),
                    }
                )
        return result

    async def call_node(
        self, node_id: str, action: str, params: dict[str, Any], timeout: float = RPC_DEFAULT_TIMEOUT
    ) -> dict[str, Any]:
        sess = self.sessions.get(node_id)
        if sess is None:
            return {
                "ok": False,
                "error": f"Node '{node_id}' is offline or not registered. Call list_nodes to inspect online nodes.",
            }
        req_id = secrets.token_hex(12)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        sess.pending[req_id] = fut
        try:
            await sess.websocket.send_json(
                {"type": "rpc_request", "req_id": req_id, "action": action, "params": params}
            )
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError:
            return {"ok": False, "error": f"RPC '{action}' on node '{node_id}' timed out after {timeout}s"}
        except Exception as exc:
            return {"ok": False, "error": f"RPC '{action}' on node '{node_id}' failed: {exc}"}
        finally:
            sess.pending.pop(req_id, None)


# ---------------------------------------------------------------------------
# MCP Tool Definitions (11 tools with annotations)
# ---------------------------------------------------------------------------
MCP_TOOLS = [
    {
        "name": "list_nodes",
        "description": (
            "List all registered personal machines (e.g. mac-mini, nas-q4, mbp), their online/offline status, "
            "agent version & drift, supervisor (launchd/docker/systemd), RTT/reconnect telemetry, health summary, "
            "capabilities, and configured SSH targets."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "cluster_doctor",
        "description": (
            "Run 7-layer full-link diagnostics across the Hub (Origin CA cert expiry, uptime, DB, version drift) "
            "and online nodes (L1 runtime/version/supervisor, L2 DNS/FakeIP, L3 proxy vs direct /healthz RTT, "
            "L4 TLS, L5 WSS RTT/reconnects/tasks, L6 SSH passwordless key checks with exact fix hints)."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {
                    "type": "string",
                    "description": "Optional single node_id to inspect; omit to diagnose all nodes.",
                },
                "check_ssh": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether to run passwordless SSH pre-checks on configured ssh_targets.",
                },
                "check_network": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether to probe DNS, proxy vs direct /healthz RTT, and TLS.",
                },
                "force": {
                    "type": "boolean",
                    "default": False,
                    "description": "Bypass SSH check cache and force fresh probes.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "exec_cli",
        "description": (
            "Primary tool for executing CLI commands, multi-line scripts, or SSH commands via ssh_target "
            "(e.g. 'gz-relay', 'home-nas'). Supports explicit shell ('bash' or 'zsh'), background=true "
            "for long-running or interactive-prompt commands (managed via task_manage), and promote_on_timeout=true "
            "to keep slow foreground commands running as a background task instead of killing them."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string", "description": "Agent node ID, e.g. 'mac-mini', 'nas-q4', or 'mbp'."},
                "command": {"type": "string", "description": "Shell command or script to execute."},
                "ssh_target": {
                    "type": "string",
                    "description": "Optional SSH target alias defined on the agent (e.g. 'gz-relay', 'home-nas').",
                },
                "shell": {
                    "type": "string",
                    "enum": ["bash", "zsh"],
                    "description": "Optional local shell override. Use 'bash' for Linux-style scripts with # comments or 0-based arrays.",
                },
                "cwd": {"type": "string", "description": "Optional working directory (local execution only)."},
                "timeout": {
                    "type": "integer",
                    "default": 30,
                    "minimum": 1,
                    "maximum": 120,
                    "description": "Execution timeout in seconds (foreground mode).",
                },
                "background": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, start asynchronously and return a task_id for task_manage.",
                },
                "promote_on_timeout": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true in foreground mode, promote to a background task on timeout instead of killing it.",
                },
            },
            "required": ["node_id", "command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "task_manage",
        "description": (
            "Manage disk-backed background tasks launched via exec_cli(background=true): list tasks, "
            "inspect 5-state liveness (running_active/running_quiet_busy/waiting_input_suspect/stalled_suspect/exited), "
            "read incrementally via byte offset (with Head+Tail burst folding), inspect earlier output via start_line/end_line or grep, "
            "wait efficiently with action='wait' (wait_sec, until_regex), send stdin, or kill the entire process group."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string", "description": "Target device ID, e.g. 'mac-mini' or 'nas-q4'."},
                "action": {
                    "type": "string",
                    "enum": ["list", "status", "read", "wait", "stdin", "kill"],
                    "description": "Operation to perform on background tasks.",
                },
                "task_id": {
                    "type": "string",
                    "description": "Background task ID returned by exec_cli. Required for status/read/wait/stdin/kill.",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Byte offset cursor (pass previous next_offset) for lossless incremental read/wait.",
                },
                "start_line": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional 1-indexed start line for historical log range inspection (action='read').",
                },
                "end_line": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional 1-indexed inclusive end line for historical log range inspection (action='read').",
                },
                "grep": {
                    "type": "string",
                    "description": "Optional regex/substring filter across the full persisted log (action='read').",
                },
                "wait_sec": {
                    "type": "integer",
                    "default": 25,
                    "minimum": 1,
                    "maximum": 55,
                    "description": "Max seconds to block waiting for exit/output/prompt/regex (action='wait').",
                },
                "until_regex": {
                    "type": "string",
                    "description": "Optional regex that wakes action='wait' immediately when matched in new output.",
                },
                "input_text": {
                    "type": "string",
                    "description": "Text to write to process stdin (used when action='stdin').",
                },
                "press_enter": {
                    "type": "boolean",
                    "default": True,
                    "description": "Append newline after input_text when action='stdin'.",
                },
                "tail_lines": {
                    "type": "integer",
                    "default": 80,
                    "minimum": 1,
                    "maximum": 300,
                    "description": "Number of trailing/matched lines to return when action='read', 'wait', or 'stdin'.",
                },
            },
            "required": ["node_id", "action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "iterm_send",
        "description": (
            "Send a command or control character to a persistent tmux/iTerm2 session for TUI or human-handoff workflows. "
            "Always call iterm_read first to verify the shell prompt before sending commands. Do not pass command and control_char together."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string", "description": "Target device ID, e.g. 'mac-mini' or 'mbp'."},
                "command": {"type": "string", "description": "Text or shell command to type into the terminal session."},
                "session_name": {
                    "type": "string",
                    "description": "Named session/tab (created if missing; defaults to dedicated 'mcp' session).",
                },
                "press_enter": {"type": "boolean", "default": True, "description": "Append newline to execute."},
                "control_char": {
                    "type": "string",
                    "description": "Optional single control letter (e.g. 'c' for Ctrl+C, 'd' for Ctrl+D, 'z' for Ctrl+Z).",
                },
            },
            "required": ["node_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "iterm_read",
        "description": "Read the last N lines of terminal output from a tmux/iTerm2 session on a target node.",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string", "description": "Target device ID, e.g. 'mac-mini' or 'mbp'."},
                "session_name": {
                    "type": "string",
                    "description": "Named session/tab (defaults to dedicated 'mcp' session).",
                },
                "lines": {
                    "type": "integer",
                    "default": 60,
                    "minimum": 1,
                    "maximum": 300,
                    "description": "Number of trailing screen/scrollback lines to return.",
                },
            },
            "required": ["node_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fs_read",
        "description": (
            "Read a UTF-8 text file within the agent's allowed workspace directories (streaming, OOM-safe). "
            "Private keys and .env files are blocked; tokens are automatically redacted."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string", "description": "Target device ID."},
                "path": {"type": "string", "description": "Absolute or ~-prefixed file path."},
                "start_line": {"type": "integer", "minimum": 1, "description": "Optional 1-indexed start line for range reads."},
                "end_line": {"type": "integer", "minimum": 1, "description": "Optional 1-indexed inclusive end line for range reads."},
                "max_bytes": {"type": "integer", "default": 32768, "minimum": 1, "maximum": 131072},
            },
            "required": ["node_id", "path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fs_write",
        "description": "Write or append UTF-8 text to a file within the agent's allowed workspace directories.",
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string", "description": "Target device ID."},
                "path": {"type": "string", "description": "Absolute or ~-prefixed file path."},
                "content": {"type": "string", "description": "Text content to write."},
                "append": {"type": "boolean", "default": False},
            },
            "required": ["node_id", "path", "content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fs_search",
        "description": "Search code or text using ripgrep (rg) within the agent's allowed workspace directories. Denied sensitive file patterns are excluded.",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string", "description": "Target device ID, e.g. 'cloud-dev' or 'mac-mini'."},
                "query": {"type": "string", "description": "Regex or literal search pattern."},
                "path": {"type": "string", "description": "Directory or file path within allowed_roots."},
                "glob": {"type": "string", "description": "Optional file glob filter, e.g. '*.py'."},
                "fixed_strings": {"type": "boolean", "default": False, "description": "Treat query as a literal string instead of regex."},
                "max_results": {"type": "integer", "default": 50, "minimum": 1, "maximum": 200},
            },
            "required": ["node_id", "query", "path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fs_patch",
        "description": "Apply a safe, atomic, permission-preserving search-and-replace patch to a UTF-8 file within allowed_roots and return a unified diff.",
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string", "description": "Target device ID, e.g. 'cloud-dev' or 'mac-mini'."},
                "path": {"type": "string", "description": "Absolute or ~-prefixed file path."},
                "old_text": {"type": "string", "description": "Exact existing text block to replace."},
                "new_text": {"type": "string", "description": "Replacement text block."},
                "replace_all": {"type": "boolean", "default": False, "description": "Replace all occurrences (default requires unique match)."},
            },
            "required": ["node_id", "path", "old_text", "new_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_audit_logs",
        "description": (
            "Query recent command and tool execution history stored on the GCP Hub SQLite audit_logs table. "
            "Supports filtering by node_id, tool_name, or errors only."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "default": 20,
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Maximum number of recent records to return (newest first).",
                },
                "node_id": {"type": "string", "description": "Optional filter by device ID (e.g. 'mac-mini', 'nas-q4', 'mbp')."},
                "tool_name": {
                    "type": "string",
                    "description": "Optional filter by tool name (e.g. 'exec_cli', 'task_manage', 'cluster_doctor').",
                },
                "only_errors": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, return only failed executions.",
                },
            },
            "additionalProperties": False,
        },
    },
]

# ---------------------------------------------------------------------------
# FastAPI Application
# ---------------------------------------------------------------------------
app = FastAPI(title="GCP MCP Remote Terminal Hub", docs_url=None, redoc_url=None)
store = HubStore(DB_PATH)
registry = DeviceRegistry()
rate_limiter = LoginRateLimiter()


def _reload_agent_tokens() -> None:
    global AGENT_TOKENS
    refreshed = _load_agent_tokens()
    if refreshed:
        AGENT_TOKENS = refreshed
        logger.info("Reloaded AGENT_TOKENS (%d nodes)", len(AGENT_TOKENS))


@app.on_event("startup")
async def _on_startup() -> None:
    if hasattr(signal, "SIGHUP"):
        try:
            asyncio.get_running_loop().add_signal_handler(signal.SIGHUP, _reload_agent_tokens)
        except (NotImplementedError, ValueError, RuntimeError):
            pass


def _schedule_audit_log(
    node_id: str,
    tool_name: str,
    args: dict[str, Any],
    ok: bool,
    duration_ms: int,
    output_text: str,
) -> None:
    async def _worker() -> None:
        try:
            await asyncio.to_thread(
                store.write_audit_log, node_id, tool_name, args, ok, duration_ms, output_text
            )
        except Exception as exc:
            logger.warning("Non-blocking audit log write failed: %s", exc)

    asyncio.create_task(_worker())


def _compact_health_from_report(report: dict[str, Any]) -> dict[str, Any]:
    l2 = report.get("dns") or {}
    l3 = report.get("network") or {}
    l4 = report.get("tls") or {}
    l5 = report.get("wss") or {}
    l6 = report.get("ssh_targets") or {}
    return {
        "checked_at_utc": report.get("checked_at_utc"),
        "overall": report.get("overall", "unknown"),
        "issues": (report.get("issues") or [])[:10],
        "proxy_rtt_ms": l3.get("proxy_rtt_ms") if not l3.get("skipped") else None,
        "proxy_http_ok": l3.get("proxy_http_ok") if not l3.get("skipped") else None,
        "direct_rtt_ms": l3.get("direct_rtt_ms") if not l3.get("skipped") else None,
        "direct_http_ok": l3.get("direct_http_ok") if not l3.get("skipped") else None,
        "fake_ip": l2.get("fake_ip") if not l2.get("skipped") else None,
        "tls_days_left": l4.get("days_left") if not l4.get("skipped") else None,
        "task_summary": l5.get("task_summary") or {},
        "ssh": {
            alias: {
                "ok": v.get("ok"),
                "status": v.get("status"),
                "rtt_ms": v.get("ssh_rtt_ms") or v.get("tcp_rtt_ms"),
                "fix_hint": v.get("fix_hint"),
                "error": v.get("error"),
            }
            for alias, v in l6.items()
            if isinstance(v, dict)
        },
    }


async def run_cluster_doctor(
    *,
    node_id: str | None = None,
    check_ssh: bool = True,
    check_network: bool = True,
    force: bool = False,
) -> dict[str, Any]:
    cert_info, metrics = await asyncio.gather(
        asyncio.to_thread(inspect_tls_cert),
        asyncio.to_thread(store.get_status_metrics),
    )
    all_nodes = registry.list_nodes()
    if node_id:
        target_nodes = [n for n in all_nodes if n["node_id"] == node_id]
        if not target_nodes:
            target_nodes = [{"node_id": node_id, "status": "offline"}]
    else:
        target_nodes = all_nodes

    hub_issues: list[dict[str, str]] = []
    if cert_info.get("status") in ("expired", "critical"):
        hub_issues.append(
            {
                "level": "error",
                "layer": "hub:tls",
                "code": f"origin_cert_{cert_info['status']}",
                "message": f"Hub TLS cert {cert_info.get('path')} status={cert_info['status']} (days_left={cert_info.get('days_left')})",
                "fix_hint": "Renew Cloudflare Origin CA certificate and restart mcp-hub.",
            }
        )
    elif cert_info.get("status") == "warn":
        hub_issues.append(
            {
                "level": "warn",
                "layer": "hub:tls",
                "code": "origin_cert_expiring",
                "message": f"Hub TLS cert expires in {cert_info.get('days_left')} days ({cert_info.get('not_after')})",
                "fix_hint": "Schedule Cloudflare Origin CA renewal.",
            }
        )

    online_ids = [n["node_id"] for n in target_nodes if n.get("status") == "online"]
    offline_ids = [n["node_id"] for n in target_nodes if n.get("status") != "online"]

    async def _probe_one(nid: str) -> tuple[str, dict[str, Any]]:
        res = await registry.call_node(
            nid,
            "node_doctor",
            {"check_ssh": check_ssh, "check_network": check_network, "force": force},
            timeout=25.0,
        )
        return nid, res

    probe_pairs = await asyncio.gather(*(_probe_one(nid) for nid in online_ids)) if online_ids else []
    node_reports: dict[str, Any] = {}
    all_issues: list[dict[str, Any]] = [dict(i, node_id="hub") for i in hub_issues]
    version_drifts: list[str] = []

    for nid in offline_ids:
        node_reports[nid] = {"node_id": nid, "status": "offline", "overall": "error"}
        all_issues.append(
            {
                "node_id": nid,
                "level": "error",
                "layer": "L5:wss",
                "code": "node_offline",
                "message": f"Node '{nid}' is offline",
                "fix_hint": f"Run `python3 mac_agent.py --doctor` on {nid} to diagnose connectivity.",
            }
        )

    for nid, res in probe_pairs:
        if not res.get("ok") or not isinstance(res.get("output"), dict):
            err_msg = str(res.get("error") or "node_doctor failed")
            node_reports[nid] = {"node_id": nid, "status": "online", "overall": "error", "error": err_msg}
            all_issues.append(
                {
                    "node_id": nid,
                    "level": "error",
                    "layer": "L1:runtime",
                    "code": "doctor_rpc_failed",
                    "message": f"Node '{nid}' doctor RPC failed: {err_msg}",
                    "fix_hint": "Agent may be running an older version (<2.3.0); upgrade mac_agent.py.",
                }
            )
            continue

        rep = res["output"]
        node_reports[nid] = rep
        compact = _compact_health_from_report(rep)
        await registry.update_health(nid, compact)

        agent_ver = str((rep.get("runtime") or {}).get("agent_version") or "")
        if agent_ver and EXPECTED_AGENT_VERSION and agent_ver != EXPECTED_AGENT_VERSION:
            version_drifts.append(f"{nid} (v{agent_ver} != v{EXPECTED_AGENT_VERSION})")
            all_issues.append(
                {
                    "node_id": nid,
                    "level": "warn",
                    "layer": "L1:runtime",
                    "code": "version_drift",
                    "message": f"Node '{nid}' runs v{agent_ver}, expected v{EXPECTED_AGENT_VERSION}",
                    "fix_hint": f"Upgrade {nid} with deploy/upgrade_verify.py --upgrade --nodes {nid}",
                }
            )
        for iss in rep.get("issues") or []:
            all_issues.append(dict(iss, node_id=nid))

    if any(i.get("level") == "error" for i in all_issues):
        overall = "error"
    elif all_issues:
        overall = "warn"
    else:
        overall = "ok"

    return {
        "checked_at_utc": datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "overall": overall,
        "hub": {
            "version": HUB_VERSION,
            "expected_agent_version": EXPECTED_AGENT_VERSION,
            "uptime_sec": int(time.time() - HUB_STARTED_AT),
            "db_size_kb": metrics["db_size_kb"],
            "tls_cert": cert_info,
        },
        "summary": {
            "online_nodes": online_ids,
            "offline_nodes": offline_ids,
            "version_drifts": version_drifts,
            "issue_count": len(all_issues),
        },
        "issues": all_issues,
        "nodes": node_reports,
    }


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# /status Dashboard, /api/status & /api/doctor (ADMIN_PASSWORD cookie auth)
# ---------------------------------------------------------------------------
@app.get("/status", response_class=HTMLResponse)
async def status_page(request: Request) -> HTMLResponse:
    if _verify_session_cookie(request.cookies.get(STATUS_COOKIE_NAME)):
        return HTMLResponse(DASHBOARD_HTML, headers={"Cache-Control": "no-store"})
    return HTMLResponse(
        LOGIN_HTML.replace("__ERROR_BLOCK__", ""),
        headers={"Cache-Control": "no-store"},
    )


@app.post("/status/login")
async def status_login(request: Request, password: str = Form(...)) -> Response:
    wait = rate_limiter.is_locked(request)
    if wait > 0:
        err = f'<div class="err">密码错误次数过多，请 {wait} 秒后再试。</div>'
        return HTMLResponse(LOGIN_HTML.replace("__ERROR_BLOCK__", err), status_code=429)
    if not ADMIN_PASSWORD or not hmac.compare_digest(password, ADMIN_PASSWORD):
        rate_limiter.record_failure(request)
        err = '<div class="err">管理员密码错误，请重试。</div>'
        return HTMLResponse(LOGIN_HTML.replace("__ERROR_BLOCK__", err), status_code=403)

    rate_limiter.clear(request)
    exp = int(time.time()) + STATUS_COOKIE_TTL
    resp = RedirectResponse(url="/status", status_code=303)
    resp.set_cookie(
        key=STATUS_COOKIE_NAME,
        value=_sign_session(exp),
        max_age=STATUS_COOKIE_TTL,
        httponly=True,
        secure=PUBLIC_BASE_URL.startswith("https://"),
        samesite="lax",
    )
    return resp


@app.post("/status/logout")
async def status_logout() -> RedirectResponse:
    resp = RedirectResponse(url="/status", status_code=303)
    resp.delete_cookie(STATUS_COOKIE_NAME)
    return resp


@app.get("/api/status")
async def api_status(
    request: Request,
    limit: int = 80,
    node_id: str | None = None,
    tool_name: str | None = None,
    only_errors: bool = False,
) -> JSONResponse:
    if not _verify_session_cookie(request.cookies.get(STATUS_COOKIE_NAME)):
        return JSONResponse({"error": "unauthorized"}, status_code=401)

    nodes = registry.list_nodes()
    online_nodes = [n["node_id"] for n in nodes if n["status"] == "online"]
    metrics, logs, tls_cert = await asyncio.gather(
        asyncio.to_thread(store.get_status_metrics),
        asyncio.to_thread(
            store.query_audit_logs,
            limit=max(1, min(limit, 100)),
            node_id=node_id,
            tool_name=tool_name,
            only_errors=only_errors,
        ),
        asyncio.to_thread(inspect_tls_cert),
    )
    rss_raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_mb = round(rss_raw / (1024 * 1024) if os.uname().sysname == "Darwin" else rss_raw / 1024, 1)

    return JSONResponse(
        {
            "hub": {
                "version": HUB_VERSION,
                "expected_agent_version": EXPECTED_AGENT_VERSION,
                "uptime_sec": int(time.time() - HUB_STARTED_AT),
                "online_nodes": online_nodes,
                "online_count": len(online_nodes),
                "total_nodes": len(nodes),
                "db_size_kb": metrics["db_size_kb"],
                "total_audit_rows": metrics["total_audit_rows"],
                "rss_mb": rss_mb,
                "tls_cert": tls_cert,
            },
            "stats_24h": metrics["stats_24h"],
            "nodes": nodes,
            "audit_logs": logs,
        },
        headers={"Cache-Control": "no-store"},
    )


@app.post("/api/doctor")
async def api_doctor(request: Request, node_id: str | None = None) -> JSONResponse:
    if not _verify_session_cookie(request.cookies.get(STATUS_COOKIE_NAME)):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    report = await run_cluster_doctor(node_id=node_id, check_ssh=True, check_network=True, force=True)
    return JSONResponse(report, headers={"Cache-Control": "no-store"})


# ---------------------------------------------------------------------------
# OAuth 2.1 Discovery & Endpoints
# ---------------------------------------------------------------------------
@app.get("/.well-known/oauth-protected-resource")
async def oauth_protected_resource() -> dict[str, Any]:
    return {
        "resource": f"{PUBLIC_BASE_URL}/mcp",
        "authorization_servers": [PUBLIC_BASE_URL],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools"],
    }


@app.get("/.well-known/oauth-authorization-server")
@app.get("/.well-known/openid-configuration")
async def oauth_metadata() -> dict[str, Any]:
    return {
        "issuer": PUBLIC_BASE_URL,
        "authorization_endpoint": f"{PUBLIC_BASE_URL}/oauth/authorize",
        "token_endpoint": f"{PUBLIC_BASE_URL}/oauth/token",
        "registration_endpoint": f"{PUBLIC_BASE_URL}/oauth/register",
        "revocation_endpoint": f"{PUBLIC_BASE_URL}/oauth/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": ["mcp:tools"],
    }


@app.post("/oauth/register")
async def oauth_register(request: Request) -> JSONResponse:
    wait = rate_limiter.is_locked(request)
    if wait > 0:
        raise HTTPException(status_code=429, detail=f"Too many requests; retry in {wait}s")
    if store.count_clients() >= MAX_OAUTH_CLIENTS:
        raise HTTPException(status_code=429, detail="Maximum registered OAuth clients reached")
    body = await request.json()
    redirect_uris = body.get("redirect_uris") or []
    if not isinstance(redirect_uris, list) or not redirect_uris:
        raise HTTPException(status_code=400, detail="redirect_uris is required")
    for uri in redirect_uris:
        if not isinstance(uri, str) or not _is_allowed_redirect_uri(uri):
            raise HTTPException(status_code=400, detail=f"Disallowed redirect_uri: {uri}")
    client_name = str(body.get("client_name", "Gemini Connected App"))[:128]
    client = store.register_client(client_name, redirect_uris)
    return JSONResponse(content=client, status_code=201)


@app.get("/oauth/authorize", response_class=HTMLResponse)
async def oauth_authorize_get(
    response_type: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str = "S256",
    scope: str = "mcp:tools",
    state: str = "",
) -> HTMLResponse:
    if response_type != "code":
        raise HTTPException(status_code=400, detail="Only response_type=code is supported")
    if code_challenge_method != "S256" or not code_challenge:
        raise HTTPException(status_code=400, detail="PKCE S256 is required")
    client = store.get_client(client_id)
    if client is None:
        raise HTTPException(status_code=400, detail="Unknown client_id")
    if not _is_client_redirect_uri_allowed(client, redirect_uri):
        raise HTTPException(status_code=400, detail="Disallowed redirect_uri for this client")

    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize MCP Remote Terminal Hub</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; max-width: 420px; margin: 64px auto; padding: 24px; background: #0f1115; color: #e6e8ec; }}
    .card {{ background: #181c24; border: 1px solid #2b3240; border-radius: 12px; padding: 24px; }}
    h2 {{ margin-top: 0; font-size: 20px; }}
    p {{ color: #a7b0be; font-size: 14px; line-height: 1.5; }}
    input[type=password] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; margin: 12px 0 16px; border-radius: 8px; border: 1px solid #394254; background: #0f1115; color: #fff; font-size: 15px; }}
    button {{ width: 100%; padding: 11px; border: 0; border-radius: 8px; background: #3b82f6; color: #fff; font-size: 15px; font-weight: 600; cursor: pointer; }}
  </style>
</head>
<body>
  <div class="card">
    <h2>Authorize Remote Terminal Hub</h2>
    <p><strong>Client:</strong> {html.escape(client["client_name"])}<br/>
       <strong>Scope:</strong> {html.escape(scope)}</p>
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="{html.escape(client_id)}" />
      <input type="hidden" name="redirect_uri" value="{html.escape(redirect_uri)}" />
      <input type="hidden" name="code_challenge" value="{html.escape(code_challenge)}" />
      <input type="hidden" name="scope" value="{html.escape(scope)}" />
      <input type="hidden" name="state" value="{html.escape(state)}" />
      <label for="password">Hub Admin Password</label>
      <input id="password" name="password" type="password" required autofocus />
      <button type="submit">Approve &amp; Connect</button>
    </form>
  </div>
</body>
</html>"""
    return HTMLResponse(page)


@app.post("/oauth/authorize")
async def oauth_authorize_post(
    request: Request,
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    code_challenge: str = Form(...),
    scope: str = Form("mcp:tools"),
    state: str = Form(""),
    password: str = Form(...),
) -> RedirectResponse:
    wait = rate_limiter.is_locked(request)
    if wait > 0:
        raise HTTPException(status_code=429, detail=f"Too many failed attempts; retry in {wait}s")
    if not ADMIN_PASSWORD:
        raise HTTPException(status_code=500, detail="ADMIN_PASSWORD is not configured on server")
    if not hmac.compare_digest(password, ADMIN_PASSWORD):
        rate_limiter.record_failure(request)
        raise HTTPException(status_code=403, detail="Invalid admin password")
    rate_limiter.clear(request)
    client = store.get_client(client_id)
    if client is None or not _is_client_redirect_uri_allowed(client, redirect_uri):
        raise HTTPException(status_code=400, detail="Invalid client or redirect_uri")

    code = store.create_code(client_id, redirect_uri, code_challenge, scope)
    params = {"code": code}
    if state:
        params["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(url=f"{redirect_uri}{sep}{urllib.parse.urlencode(params)}", status_code=302)


def _extract_client_credentials(
    request: Request, form_client_id: str | None, form_client_secret: str | None
) -> tuple[str, str]:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
            cid, csec = decoded.split(":", 1)
            return cid, csec
        except Exception:
            pass
    return (form_client_id or "").strip(), (form_client_secret or "").strip()


@app.post("/oauth/token")
async def oauth_token(
    request: Request,
    grant_type: str = Form(...),
    code: str | None = Form(None),
    redirect_uri: str | None = Form(None),
    code_verifier: str | None = Form(None),
    refresh_token: str | None = Form(None),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
) -> JSONResponse:
    cid, csec = _extract_client_credentials(request, client_id, client_secret)
    if grant_type == "authorization_code":
        if not code or not code_verifier:
            return JSONResponse({"error": "invalid_request", "error_description": "Missing code or code_verifier"}, 400)
        row = store.consume_code(code)
        if row is None or row["expires_at"] < int(time.time()):
            return JSONResponse({"error": "invalid_grant", "error_description": "Invalid or expired code"}, 400)
        if cid and row["client_id"] != cid:
            return JSONResponse({"error": "invalid_grant", "error_description": "client_id mismatch"}, 400)
        if redirect_uri and row["redirect_uri"] != redirect_uri:
            return JSONResponse({"error": "invalid_grant", "error_description": "redirect_uri mismatch"}, 400)
        if not hmac.compare_digest(_pkce_s256(code_verifier), row["code_challenge"]):
            return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed"}, 400)
        if csec:
            client = store.get_client(row["client_id"])
            if client is None or not hmac.compare_digest(csec, client["client_secret"]):
                return JSONResponse({"error": "invalid_client"}, 401)
        tokens = store.issue_tokens(row["client_id"], row["scope"])
        return JSONResponse(tokens, headers={"Cache-Control": "no-store"})

    if grant_type == "refresh_token":
        if not refresh_token:
            return JSONResponse({"error": "invalid_request", "error_description": "Missing refresh_token"}, 400)
        tokens = store.refresh_access_token(refresh_token, cid)
        if tokens is None:
            return JSONResponse({"error": "invalid_grant", "error_description": "Invalid or expired refresh_token"}, 400)
        return JSONResponse(tokens, headers={"Cache-Control": "no-store"})

    return JSONResponse({"error": "unsupported_grant_type"}, 400)


@app.post("/oauth/revoke")
async def oauth_revoke(token: str = Form(...)) -> Response:
    store.revoke_token(token)
    return Response(status_code=200)


# ---------------------------------------------------------------------------
# Streamable HTTP MCP Endpoint (/mcp)
# ---------------------------------------------------------------------------
@app.get("/mcp")
async def mcp_get_not_allowed() -> Response:
    return Response(status_code=405, headers={"Allow": "POST"})


def _jsonrpc_ok(req_id: Any, result: dict[str, Any]) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": result})


def _jsonrpc_err(req_id: Any, code: int, message: str) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})


@app.post("/mcp")
async def mcp_post(request: Request) -> Response:
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    valid = bool(token) and await asyncio.to_thread(store.validate_access_token, token)
    if not valid:
        return JSONResponse(
            {"error": "unauthorized"},
            status_code=401,
            headers={
                "WWW-Authenticate": (
                    f'Bearer resource_metadata="{PUBLIC_BASE_URL}/.well-known/oauth-protected-resource"'
                )
            },
        )

    try:
        payload = await request.json()
    except Exception:
        return _jsonrpc_err(None, -32700, "Parse error")

    method = payload.get("method")
    req_id = payload.get("id")
    params = payload.get("params") or {}

    if method == "initialize":
        proto = params.get("protocolVersion") or "2025-03-26"
        return _jsonrpc_ok(
            req_id,
            {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "gcp-mcp-remote-hub", "version": HUB_VERSION},
                "instructions": (
                    "Personal multi-device terminal hub. Routing rules: "
                    "1) Call list_nodes first if unsure which node_id/ssh_target is online, or cluster_doctor "
                    "for full-link diagnostics (version drift, proxy/direct RTT, TLS cert, SSH key checks). "
                    "2) Always prefer exec_cli (with ssh_target for remote Linux hosts, shell='bash' for bash scripts) "
                    "and fs_write/fs_patch for automation and coding. "
                    "3) For long-running or interactive commands, use exec_cli(background=true) or promote_on_timeout=true, "
                    "then use task_manage(action='wait', offset=<next_offset>) for lossless incremental progress, "
                    "and action='read' with grep or start_line/end_line to inspect earlier context. "
                    "4) Reserve iterm_send/iterm_read solely for persistent TUI or human-handoff tmux/iTerm2 sessions."
                ),
            },
        )

    if isinstance(method, str) and method.startswith("notifications/"):
        return Response(status_code=202)
    if req_id is None and method != "tools/call":
        return Response(status_code=202)

    if method == "ping":
        return _jsonrpc_ok(req_id, {})

    if method == "tools/list":
        return _jsonrpc_ok(req_id, {"tools": MCP_TOOLS})

    if method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments") or {}

        if tool_name == "list_nodes":
            nodes = registry.list_nodes()
            return _jsonrpc_ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(nodes, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            )

        if tool_name == "cluster_doctor":
            t0 = time.monotonic()
            report = await run_cluster_doctor(
                node_id=(str(args.get("node_id") or "").strip() or None),
                check_ssh=bool(args.get("check_ssh", True)),
                check_network=bool(args.get("check_network", True)),
                force=bool(args.get("force", False)),
            )
            duration_ms = int((time.monotonic() - t0) * 1000)
            text = json.dumps(report, ensure_ascii=False, indent=2)
            _schedule_audit_log(
                str(args.get("node_id") or "cluster"),
                "cluster_doctor",
                args,
                report["overall"] != "error",
                duration_ms,
                text,
            )
            return _jsonrpc_ok(
                req_id,
                {"content": [{"type": "text", "text": text}], "isError": False},
            )

        if tool_name == "get_audit_logs":
            logs = await asyncio.to_thread(
                store.query_audit_logs,
                limit=int(args.get("limit", 20)),
                node_id=args.get("node_id"),
                tool_name=args.get("tool_name"),
                only_errors=bool(args.get("only_errors", False)),
            )
            return _jsonrpc_ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(logs, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            )

        if tool_name in AUDITED_TOOLS:
            node_id = str(args.get("node_id", "")).strip()
            if not node_id:
                return _jsonrpc_ok(
                    req_id,
                    {"content": [{"type": "text", "text": "Missing required parameter: node_id"}], "isError": True},
                )
            t0 = time.monotonic()
            if tool_name == "task_manage" and str(args.get("action", "")).lower() == "wait":
                rpc_timeout = max(RPC_DEFAULT_TIMEOUT, float(args.get("wait_sec", 25)) + 15.0)
            else:
                rpc_timeout = float(args.get("timeout", RPC_DEFAULT_TIMEOUT)) + 10.0
            res = await registry.call_node(node_id, tool_name, args, timeout=min(rpc_timeout, 130.0))
            duration_ms = int((time.monotonic() - t0) * 1000)
            ok = bool(res.get("ok", False))
            text = res.get("output") if ok else res.get("error", "Unknown agent error")
            if not isinstance(text, str):
                text = json.dumps(text, ensure_ascii=False, indent=2)

            _schedule_audit_log(node_id, tool_name, args, ok, duration_ms, text)

            return _jsonrpc_ok(
                req_id,
                {"content": [{"type": "text", "text": text}], "isError": not ok},
            )

        return _jsonrpc_err(req_id, -32601, f"Unknown tool: {tool_name}")

    return _jsonrpc_err(req_id, -32601, f"Unsupported method: {method}")


# ---------------------------------------------------------------------------
# Southbound WSS Endpoint for Local Agents (/agent/ws)
# ---------------------------------------------------------------------------
@app.websocket("/agent/ws")
async def agent_ws(websocket: WebSocket) -> None:
    node_id = websocket.headers.get("x-node-id", "").strip()
    auth = websocket.headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    probe_only = websocket.headers.get("x-probe-only", "").strip() in ("1", "true", "yes")

    expected = AGENT_TOKENS.get(node_id)
    if not node_id or not expected or not hmac.compare_digest(token, expected):
        await websocket.close(code=4401, reason="Unauthorized node")
        return

    await websocket.accept()

    if probe_only:
        try:
            await websocket.send_json(
                {
                    "type": "probe_ok",
                    "node_id": node_id,
                    "hub_version": HUB_VERSION,
                    "expected_agent_version": EXPECTED_AGENT_VERSION,
                    "node_online": node_id in registry.sessions,
                }
            )
            await websocket.close(code=1000, reason="Probe complete")
        except Exception:
            pass
        return

    session = AgentSession(node_id=node_id, websocket=websocket)
    try:
        hello = await asyncio.wait_for(websocket.receive_json(), timeout=15.0)
        if hello.get("type") != "hello":
            await websocket.close(code=4400, reason="Expected hello frame")
            return
        session.hostname = str(hello.get("hostname", ""))
        session.platform = str(hello.get("platform", ""))
        session.agent_version = str(hello.get("agent_version", ""))
        session.supervisor = str(hello.get("supervisor", ""))
        session.config_sha256 = str(hello.get("config_sha256", ""))
        session.capabilities = list(hello.get("capabilities", []))
        session.ssh_targets = list(hello.get("ssh_targets", []))
        session.active_tasks = int(hello.get("active_tasks", 0) or 0)
        session.reconnect_count = int(hello.get("reconnect_count", 0) or 0)
        session.last_disconnect_reason = str(hello.get("last_disconnect_reason", ""))
        if isinstance(hello.get("health"), dict):
            session.health = hello["health"]
        await registry.register(session)
        await websocket.send_json(
            {
                "type": "hello_ack",
                "node_id": node_id,
                "hub_version": HUB_VERSION,
                "expected_agent_version": EXPECTED_AGENT_VERSION,
            }
        )

        while True:
            try:
                msg = await asyncio.wait_for(websocket.receive_json(), timeout=WS_READ_TIMEOUT)
            except asyncio.TimeoutError:
                logger.warning("Agent %s read timeout after %.0fs; closing stale session", node_id, WS_READ_TIMEOUT)
                try:
                    await websocket.close(code=1001, reason="Heartbeat timeout")
                except Exception:
                    pass
                break
            session.last_seen = time.time()
            mtype = msg.get("type")
            if mtype == "ping":
                if "active_tasks" in msg and msg["active_tasks"] is not None:
                    try:
                        session.active_tasks = int(msg["active_tasks"])
                    except (TypeError, ValueError):
                        pass
                if "ws_rtt_ms" in msg and msg["ws_rtt_ms"] is not None:
                    try:
                        session.ws_rtt_ms = float(msg["ws_rtt_ms"])
                    except (TypeError, ValueError):
                        pass
                await websocket.send_json({"type": "pong", "ts": time.time(), "mono": msg.get("mono")})
            elif mtype in ("hello_update", "health_update"):
                await registry.update_session(node_id, websocket, msg)
            elif mtype == "rpc_response":
                req_id = msg.get("req_id")
                fut = session.pending.get(req_id)
                if fut is not None and not fut.done():
                    fut.set_result(msg.get("result") or {"ok": False, "error": "Empty response"})
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.warning("Agent %s WebSocket error: %s", node_id, exc)
    finally:
        await registry.unregister(node_id, websocket)
