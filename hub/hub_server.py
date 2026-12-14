#!/usr/bin/env python3
"""
GCP Cloud MCP Hub (Control Plane) v1.5.0
- OAuth 2.1 + PKCE (S256) + Dynamic Client Registration (RFC 7591, bounded) + Persistent Refresh Token
- Streamable HTTP MCP endpoint (/mcp) compatible with Gemini Connected Apps
- Authenticated WSS Device Registry (/agent/ws) with read timeout, X-Probe-Only & live telemetry sync
- Non-blocking SQLite command audit log (audit_logs) + persistent kv_settings (readonly_freeze)
- 12 MCP tools with annotations: list_nodes(pulse), fs_read(batch/outline), fs_patch(2PC+rollback),
  iterm_send(bracketed+wait), run_pipeline (Hub-side declarative orchestration), cluster_doctor
- /status dashboard + /api/status + /api/doctor + /api/freeze protected by ADMIN_PASSWORD cookie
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
HUB_VERSION = "1.5.0"
EXPECTED_AGENT_VERSION = os.getenv("EXPECTED_AGENT_VERSION", "2.4.0").strip()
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
PIPELINE_MAX_TOTAL_TIMEOUT = float(os.getenv("PIPELINE_MAX_TOTAL_TIMEOUT", "75"))
AUDIT_MAX_ROWS = int(os.getenv("AUDIT_MAX_ROWS", "5000"))
MAX_OAUTH_CLIENTS = int(os.getenv("MAX_OAUTH_CLIENTS", "100"))
AGENT_TOKENS_FILE = os.getenv("AGENT_TOKENS_FILE", "").strip()
STATUS_COOKIE_NAME = "mcp_status_session"
STATUS_COOKIE_TTL = 7 * 24 * 3600

AUDITED_TOOLS = {"iterm_send", "iterm_read", "exec_cli", "task_manage", "fs_read", "fs_write", "fs_search", "fs_patch"}


def _parse_semver(version: str) -> tuple[int, int, int] | None:
    m = re.match(r"^\s*v?(\d+)\.(\d+)\.(\d+)", str(version or ""))
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _requires_v24_agent(tool_name: str, args: dict[str, Any]) -> list[str]:
    v15_params: list[str] = []
    if tool_name == "fs_read":
        if args.get("paths"):
            v15_params.append("paths")
        if str(args.get("mode", "content")).lower() == "outline":
            v15_params.append("mode='outline'")
    elif tool_name == "fs_patch":
        for key in ("edits", "verify_cmd", "verify_cwd", "fuzzy_match", "expected_sha256", "checkpoint", "dry_run"):
            if args.get(key):
                v15_params.append(key)
    elif tool_name == "iterm_send":
        if int(args.get("wait_sec", 0) or 0) > 0:
            v15_params.append("wait_sec")
        if args.get("until_regex"):
            v15_params.append("until_regex")
        if str(args.get("paste_mode", "auto") or "auto").lower() != "auto":
            v15_params.append("paste_mode")
    return v15_params


def _is_write_tool_call(tool_name: str, args: dict[str, Any]) -> bool:
    if tool_name in ("exec_cli", "fs_write", "fs_patch", "iterm_send"):
        return True
    if tool_name == "task_manage":
        return str(args.get("action", "")).strip().lower() in ("stdin", "kill")
    return False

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
                CREATE TABLE IF NOT EXISTS kv_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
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

    def get_setting(self, key: str, default: str = "") -> str:
        with self._conn() as conn:
            row = conn.execute("SELECT value FROM kv_settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row is not None else default

    def set_setting(self, key: str, value: str) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO kv_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, int(time.time())),
            )

    def is_readonly_freeze(self) -> bool:
        return self.get_setting("readonly_freeze", "false").lower() in ("1", "true", "yes")

    def set_readonly_freeze(self, enabled: bool) -> bool:
        self.set_setting("readonly_freeze", "true" if enabled else "false")
        return enabled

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
# MCP Tool Definitions (12 tools with annotations)
# ---------------------------------------------------------------------------
MCP_TOOLS = [
    {
        "name": "list_nodes",
        "description": (
            "List all registered personal machines (e.g. mac-mini, nas-q4, mbp), their online/offline status, "
            "agent version & drift, supervisor, RTT/reconnect telemetry, health summary, and SSH targets. "
            "Set detail='pulse' for a 1-hop ambient workspace snapshot (active tasks, tmux sessions, git repos, optional ports)."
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
                "detail": {
                    "type": "string",
                    "enum": ["basic", "pulse"],
                    "default": "basic",
                    "description": "'basic' returns registry/telemetry only; 'pulse' queries online nodes in parallel for live workspace state.",
                },
                "node_id": {
                    "type": "string",
                    "description": "Optional single node_id to inspect (recommended with detail='pulse' to minimize latency and tokens).",
                },
                "include_git": {
                    "type": "boolean",
                    "default": True,
                    "description": "When detail='pulse', include git branch and dirty file count for repos under allowed_roots.",
                },
                "include_ports": {
                    "type": "boolean",
                    "default": False,
                    "description": "When detail='pulse', include listening TCP ports (off by default to keep pulse fast).",
                },
            },
            "additionalProperties": False,
        },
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
            "Send text or a control character to a persistent tmux/iTerm2 session. Supports Bracketed Paste "
            "(paste_mode) for multi-line/TUI inputs and optional wait_sec/until_regex to block and return the "
            "updated screen snapshot in a single round-trip. Do not pass command and control_char together."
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
                "press_enter": {"type": "boolean", "default": True, "description": "Append Enter to execute."},
                "control_char": {
                    "type": "string",
                    "description": "Optional single control letter (e.g. 'c' for Ctrl+C, 'd' for Ctrl+D, 'z' for Ctrl+Z).",
                },
                "paste_mode": {
                    "type": "string",
                    "enum": ["auto", "bracketed", "raw"],
                    "default": "auto",
                    "description": "'auto' uses Bracketed Paste for multi-line or >200 char inputs; 'bracketed' forces it; 'raw' sends literal keys.",
                },
                "wait_sec": {
                    "type": "integer",
                    "default": 0,
                    "minimum": 0,
                    "maximum": 45,
                    "description": "If >0, wait up to N seconds for until_regex or output settle, then return trailing screen lines in the same call.",
                },
                "until_regex": {
                    "type": "string",
                    "description": "Optional regex that wakes wait_sec immediately when matched in updated pane output.",
                },
                "tail_lines": {
                    "type": "integer",
                    "default": 60,
                    "minimum": 1,
                    "maximum": 300,
                    "description": "Trailing screen lines to return when wait_sec > 0.",
                },
                "strip_ansi": {
                    "type": "boolean",
                    "default": True,
                    "description": "Strip ANSI escape sequences from returned screen lines.",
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
                "strip_ansi": {
                    "type": "boolean",
                    "default": True,
                    "description": "Strip ANSI escape sequences from returned screen lines.",
                },
                "trim": {
                    "type": "boolean",
                    "default": True,
                    "description": "Trim trailing blank lines from captured output.",
                },
            },
            "required": ["node_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fs_read",
        "description": (
            "Read one or multiple UTF-8 files within allowed_roots (OOM-safe, secret-redacted). "
            "Pass either 'path' (single file) or 'paths' (batch up to 15 files with fair byte budget & binary/10MB guard). "
            "Use mode='outline' to return only class/function signatures and line ranges."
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
                "path": {"type": "string", "description": "Single file path (absolute or ~-prefixed). Mutually exclusive with 'paths'."},
                "start_line": {"type": "integer", "minimum": 1, "description": "Optional 1-indexed start line (single-file mode)."},
                "end_line": {"type": "integer", "minimum": 1, "description": "Optional 1-indexed inclusive end line (single-file mode)."},
                "paths": {
                    "type": "array",
                    "maxItems": 15,
                    "description": "Batch read specification (up to 15 files). Mutually exclusive with 'path'.",
                    "items": {
                        "type": "object",
                        "required": ["path"],
                        "properties": {
                            "path": {"type": "string"},
                            "start_line": {"type": "integer", "minimum": 1},
                            "end_line": {"type": "integer", "minimum": 1},
                        },
                        "additionalProperties": False,
                    },
                },
                "mode": {
                    "type": "string",
                    "enum": ["content", "outline"],
                    "default": "content",
                    "description": "'content' returns text; 'outline' returns structural symbols (classes/functions/headings) with line ranges.",
                },
                "max_bytes": {"type": "integer", "default": 32768, "minimum": 1, "maximum": 131072},
            },
            "required": ["node_id"],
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
        "description": (
            "Apply atomic, permission/BOM/EOL-preserving search-and-replace patches within allowed_roots and return unified diffs. "
            "Supports multi-file 'edits' (2PC all-or-nothing), optional 'verify_cmd' with automatic rollback on failure, "
            "indentation-tolerant 'fuzzy_match', optimistic 'expected_sha256', pre-edit 'checkpoint', and 'dry_run'."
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
                "node_id": {"type": "string", "description": "Target device ID, e.g. 'cloud-dev' or 'mac-mini'."},
                "path": {"type": "string", "description": "Single file path. Mutually exclusive with 'edits'."},
                "old_text": {"type": "string", "description": "Exact existing text block to replace (single-file mode)."},
                "new_text": {"type": "string", "description": "Replacement text block (single-file mode)."},
                "replace_all": {"type": "boolean", "default": False, "description": "Replace all occurrences (single-file mode)."},
                "expected_sha256": {"type": "string", "description": "Optional SHA-256 hex digest for optimistic concurrency check (single-file mode)."},
                "edits": {
                    "type": "array",
                    "maxItems": 20,
                    "description": "Multi-file atomic patch list (2PC: validated in memory first; zero files written if any edit fails).",
                    "items": {
                        "type": "object",
                        "required": ["path", "old_text", "new_text"],
                        "properties": {
                            "path": {"type": "string"},
                            "old_text": {"type": "string"},
                            "new_text": {"type": "string"},
                            "replace_all": {"type": "boolean", "default": False},
                            "expected_sha256": {"type": "string"},
                        },
                        "additionalProperties": False,
                    },
                },
                "fuzzy_match": {
                    "type": "boolean",
                    "default": False,
                    "description": "If exact match fails, retry with line-ending and leading-indentation normalization (still requires unique match).",
                },
                "verify_cmd": {
                    "type": "string",
                    "description": "Optional verification command run after writing. On non-zero exit or timeout, all modified files are automatically rolled back.",
                },
                "verify_cwd": {
                    "type": "string",
                    "description": "Optional working directory within allowed_roots for verify_cmd (defaults to first edited file's parent).",
                },
                "verify_timeout": {
                    "type": "integer",
                    "default": 30,
                    "minimum": 1,
                    "maximum": 60,
                    "description": "Timeout in seconds for verify_cmd.",
                },
                "checkpoint": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, snapshot pre-edit state before writing and return checkpoint ref.",
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, validate all matches and return unified diffs without writing to disk.",
                },
            },
            "required": ["node_id"],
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
                    "description": "Optional filter by tool name (e.g. 'exec_cli', 'task_manage', 'cluster_doctor', 'run_pipeline').",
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
    {
        "name": "run_pipeline",
        "description": (
            "Execute an ordered sequence of 1-12 Hub tool calls in a single MCP round-trip (declarative, zero eval). "
            "Supports cross-tool and cross-node workflows with '{{steps.<idxOrId>.text}}' or '{{steps.<idxOrId>.json.path}}' references. "
            "Every step enforces full auth, write-freeze guard, secret redaction, and audit logging."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "required": ["steps"],
            "properties": {
                "steps": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 12,
                    "description": "Ordered tool calls to execute sequentially.",
                    "items": {
                        "type": "object",
                        "required": ["tool"],
                        "properties": {
                            "id": {"type": "string", "description": "Optional alias (e.g. 'search') for '{{steps.search.json...}}'."},
                            "tool": {"type": "string", "description": "Registered Hub tool name (recursive 'run_pipeline' is forbidden)."},
                            "arguments": {"type": "object", "default": {}, "description": "Tool arguments; supports '{{steps.<idxOrId>.text}}' or '{{steps.<idxOrId>.json.field}}'."},
                            "continue_on_error": {"type": "boolean", "default": False},
                        },
                        "additionalProperties": False,
                    },
                },
                "stop_on_error": {
                    "type": "boolean",
                    "default": True,
                    "description": "Abort remaining steps on first failure unless the step sets continue_on_error=true.",
                },
                "return_all_steps": {
                    "type": "boolean",
                    "default": False,
                    "description": "If false (default), return compact status summaries for intermediate steps and full output only for the final step.",
                },
                "max_output_chars": {
                    "type": "integer",
                    "default": 24000,
                    "minimum": 1000,
                    "maximum": 48000,
                    "description": "Hard character cap for the combined pipeline response.",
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
    metrics, logs, tls_cert, frozen = await asyncio.gather(
        asyncio.to_thread(store.get_status_metrics),
        asyncio.to_thread(
            store.query_audit_logs,
            limit=max(1, min(limit, 100)),
            node_id=node_id,
            tool_name=tool_name,
            only_errors=only_errors,
        ),
        asyncio.to_thread(inspect_tls_cert),
        asyncio.to_thread(store.is_readonly_freeze),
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
                "readonly_freeze": frozen,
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


@app.post("/api/freeze")
async def api_freeze(request: Request) -> JSONResponse:
    if not _verify_session_cookie(request.cookies.get(STATUS_COOKIE_NAME)):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    enabled: bool | None = None
    try:
        body = await request.json()
        if isinstance(body, dict) and "enabled" in body:
            enabled = bool(body["enabled"])
    except Exception:
        pass
    if enabled is None:
        current = await asyncio.to_thread(store.is_readonly_freeze)
        enabled = not current
    await asyncio.to_thread(store.set_readonly_freeze, enabled)
    logger.warning("Global readonly_freeze set to %s via /api/freeze", enabled)
    return JSONResponse({"readonly_freeze": enabled}, headers={"Cache-Control": "no-store"})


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


_PIPELINE_REF_RE = re.compile(
    r"\{\{\s*steps\.([a-zA-Z0-9_-]+)(?:\.(text|json(?:\.([a-zA-Z0-9_.-]+))?))?\s*\}\}"
)
_PIPELINE_FULL_REF_RE = re.compile(
    r"^\{\{\s*steps\.([a-zA-Z0-9_-]+)(?:\.(text|json(?:\.([a-zA-Z0-9_.-]+))?))?\s*\}\}$"
)
_UNRESOLVED_STEPS_RE = re.compile(r"\{\{\s*steps\.[^}]*\}\}")


def _lookup_pipeline_ref(
    step_key: str,
    mode: str | None,
    json_path: str | None,
    results_by_key: dict[str, dict[str, Any]],
) -> Any:
    if step_key not in results_by_key:
        raise ValueError(f"Unresolved pipeline step reference: 'steps.{step_key}'")
    rec = results_by_key[step_key]
    if mode is None or mode == "text":
        return rec["text"]
    # mode starts with 'json'
    parsed = rec.get("json")
    if parsed is None and not rec.get("json_parsed"):
        try:
            parsed = json.loads(rec["text"])
            rec["json"] = parsed
            rec["json_parsed"] = True
        except Exception as exc:
            raise ValueError(f"Step '{step_key}' output is not valid JSON: {exc}") from exc
    if not json_path:
        return parsed
    cur: Any = parsed
    for seg in json_path.split("."):
        if seg.startswith("__") and seg.endswith("__"):
            raise ValueError(f"Disallowed dunder attribute in pipeline path: '{seg}'")
        if isinstance(cur, dict):
            if seg not in cur:
                raise ValueError(f"Key '{seg}' not found in steps.{step_key}.json.{json_path}")
            cur = cur[seg]
        elif isinstance(cur, list):
            if not seg.isdigit():
                raise ValueError(f"List index '{seg}' must be an integer in steps.{step_key}.json.{json_path}")
            idx = int(seg)
            if idx < 0 or idx >= len(cur):
                raise ValueError(f"List index {idx} out of range in steps.{step_key}.json.{json_path}")
            cur = cur[idx]
        else:
            raise ValueError(f"Cannot traverse '{seg}' on non-container value in steps.{step_key}.json.{json_path}")
    return cur


def _resolve_pipeline_value(val: Any, results_by_key: dict[str, dict[str, Any]]) -> Any:
    if isinstance(val, dict):
        return {k: _resolve_pipeline_value(v, results_by_key) for k, v in val.items()}
    if isinstance(val, list):
        return [_resolve_pipeline_value(v, results_by_key) for v in val]
    if not isinstance(val, str):
        return val

    # Exact single placeholder preserves native JSON type (int/bool/list/dict/str)
    full_m = _PIPELINE_FULL_REF_RE.match(val)
    if full_m:
        return _lookup_pipeline_ref(full_m.group(1), full_m.group(2), full_m.group(3), results_by_key)

    def _sub(match: re.Match[str]) -> str:
        resolved = _lookup_pipeline_ref(match.group(1), match.group(2), match.group(3), results_by_key)
        if isinstance(resolved, (dict, list)):
            return json.dumps(resolved, ensure_ascii=False)
        return str(resolved)

    out = _PIPELINE_REF_RE.sub(_sub, val)
    if _UNRESOLVED_STEPS_RE.search(out):
        raise ValueError(f"Invalid or unresolved pipeline template expression in: {val!r}")
    return out


async def _run_list_nodes(args: dict[str, Any], deadline_mono: float | None = None) -> tuple[bool, str]:
    detail = str(args.get("detail", "basic") or "basic").strip().lower()
    filter_node = str(args.get("node_id") or "").strip()
    include_git = bool(args.get("include_git", True))
    include_ports = bool(args.get("include_ports", False))

    nodes = registry.list_nodes()
    if filter_node:
        nodes = [n for n in nodes if n["node_id"] == filter_node]

    if detail == "pulse":
        async def _attach_pulse(node: dict[str, Any]) -> None:
            nid = node["node_id"]
            if node.get("status") != "online":
                node["pulse"] = None
                node["pulse_warning"] = "Node is offline"
                return
            ver = _parse_semver(str(node.get("agent_version") or ""))
            if ver is not None and ver < (2, 4, 0):
                node["pulse"] = None
                node["pulse_warning"] = (
                    f"Agent v{node.get('agent_version')} (< 2.4.0); upgrade required for node_pulse"
                )
                return
            timeout = 3.0
            if deadline_mono is not None:
                timeout = max(0.5, min(timeout, deadline_mono - time.monotonic()))
            res = await registry.call_node(
                nid,
                "node_pulse",
                {"include_git": include_git, "include_ports": include_ports},
                timeout=timeout,
            )
            if res.get("ok"):
                node["pulse"] = res.get("output")
            else:
                node["pulse"] = None
                node["pulse_warning"] = str(res.get("error") or "node_pulse failed")

        if nodes:
            await asyncio.gather(*(_attach_pulse(n) for n in nodes))

    return True, json.dumps(nodes, ensure_ascii=False, indent=2)


async def _execute_tool_call(
    tool_name: str,
    args: dict[str, Any],
    *,
    deadline_mono: float | None = None,
    in_pipeline: bool = False,
) -> tuple[bool, str, bool]:
    """Unified tool dispatcher returning (ok, text, is_unknown_tool)."""
    if tool_name == "run_pipeline":
        if in_pipeline:
            return False, "RECURSIVE_PIPELINE_FORBIDDEN: Nested run_pipeline calls are not allowed.", False
        ok, text = await _run_pipeline(args)
        return ok, text, False

    # Write kill-switch enforcement
    if _is_write_tool_call(tool_name, args):
        frozen = await asyncio.to_thread(store.is_readonly_freeze)
        if frozen:
            msg = (
                f"READONLY_FREEZE_ACTIVE: Tool '{tool_name}' is blocked because global readonly_freeze "
                "is enabled. Disable it on /status to resume write/execution operations."
            )
            _schedule_audit_log(str(args.get("node_id") or "hub"), tool_name, args, False, 0, msg)
            return False, msg, False

    if tool_name == "list_nodes":
        ok, text = await _run_list_nodes(args, deadline_mono=deadline_mono)
        return ok, text, False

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
        return True, text, False

    if tool_name == "get_audit_logs":
        logs = await asyncio.to_thread(
            store.query_audit_logs,
            limit=int(args.get("limit", 20)),
            node_id=args.get("node_id"),
            tool_name=args.get("tool_name"),
            only_errors=bool(args.get("only_errors", False)),
        )
        return True, json.dumps(logs, ensure_ascii=False, indent=2), False

    if tool_name in AUDITED_TOOLS:
        node_id = str(args.get("node_id", "")).strip()
        if not node_id:
            return False, "Missing required parameter: node_id", False

        # Fail fast if v1.5-only params target an older Agent (< 2.4.0)
        v15_params = _requires_v24_agent(tool_name, args)
        if v15_params:
            sess = registry.sessions.get(node_id)
            if sess is not None and sess.agent_version:
                ver = _parse_semver(sess.agent_version)
                if ver is not None and ver < (2, 4, 0):
                    msg = (
                        f"AGENT_UPGRADE_REQUIRED: Node '{node_id}' runs Agent v{sess.agent_version} (< 2.4.0), "
                        f"which does not support {tool_name} parameters {v15_params}. Upgrade agent/mac_agent.py to >= 2.4.0."
                    )
                    _schedule_audit_log(node_id, tool_name, args, False, 0, msg)
                    return False, msg, False

        t0 = time.monotonic()
        if tool_name == "task_manage" and str(args.get("action", "")).lower() == "wait":
            rpc_timeout = max(RPC_DEFAULT_TIMEOUT, float(args.get("wait_sec", 25)) + 15.0)
        elif tool_name == "fs_patch" and args.get("verify_cmd"):
            rpc_timeout = max(RPC_DEFAULT_TIMEOUT, float(args.get("verify_timeout", 30)) + 20.0)
        elif tool_name == "iterm_send" and int(args.get("wait_sec", 0) or 0) > 0:
            rpc_timeout = max(RPC_DEFAULT_TIMEOUT, float(args.get("wait_sec", 0)) + 15.0)
        else:
            rpc_timeout = float(args.get("timeout", RPC_DEFAULT_TIMEOUT)) + 10.0

        rpc_timeout = min(rpc_timeout, 130.0)
        if deadline_mono is not None:
            rem = deadline_mono - time.monotonic()
            if rem <= 0.2:
                return False, f"Pipeline total timeout budget ({PIPELINE_MAX_TOTAL_TIMEOUT:.0f}s) exceeded before '{tool_name}'", False
            rpc_timeout = min(rpc_timeout, rem)

        res = await registry.call_node(node_id, tool_name, args, timeout=rpc_timeout)
        duration_ms = int((time.monotonic() - t0) * 1000)
        ok = bool(res.get("ok", False))
        text = res.get("output") if ok else res.get("error", "Unknown agent error")
        if not isinstance(text, str):
            text = json.dumps(text, ensure_ascii=False, indent=2)
        text = redact_secrets(text)
        _schedule_audit_log(node_id, tool_name, args, ok, duration_ms, text)
        return ok, text, False

    return False, f"Unknown tool: {tool_name}", True


async def _run_pipeline(args: dict[str, Any]) -> tuple[bool, str]:
    steps = args.get("steps")
    if not isinstance(steps, list) or not (1 <= len(steps) <= 12):
        return False, "run_pipeline requires 'steps' as a list of 1 to 12 step objects."

    stop_on_error = bool(args.get("stop_on_error", True))
    return_all_steps = bool(args.get("return_all_steps", False))
    max_output_chars = max(1000, min(int(args.get("max_output_chars", 24000) or 24000), 48000))

    t_start = time.monotonic()
    deadline = t_start + PIPELINE_MAX_TOTAL_TIMEOUT
    results_by_key: dict[str, dict[str, Any]] = {}
    step_reports: list[dict[str, Any]] = []
    overall_ok = True
    aborted_at: int | None = None

    for idx, step in enumerate(steps):
        if not isinstance(step, dict) or not step.get("tool"):
            overall_ok = False
            aborted_at = idx
            step_reports.append({"index": idx, "ok": False, "error": "Step must be an object with 'tool'"})
            break

        step_tool = str(step["tool"]).strip()
        step_id = str(step.get("id") or "").strip()
        raw_step_args = step.get("arguments") or {}
        continue_on_error = bool(step.get("continue_on_error", False))

        if step_tool == "run_pipeline":
            overall_ok = False
            aborted_at = idx
            step_reports.append(
                {
                    "index": idx,
                    "id": step_id or None,
                    "tool": step_tool,
                    "ok": False,
                    "error": "RECURSIVE_PIPELINE_FORBIDDEN: Nested run_pipeline calls are not allowed.",
                }
            )
            break

        if not isinstance(raw_step_args, dict):
            overall_ok = False
            aborted_at = idx
            step_reports.append({"index": idx, "id": step_id or None, "tool": step_tool, "ok": False, "error": "Step 'arguments' must be an object"})
            break

        if time.monotonic() >= deadline:
            overall_ok = False
            aborted_at = idx
            step_reports.append(
                {
                    "index": idx,
                    "id": step_id or None,
                    "tool": step_tool,
                    "ok": False,
                    "error": f"Pipeline total timeout budget ({PIPELINE_MAX_TOTAL_TIMEOUT:.0f}s) exceeded.",
                }
            )
            break

        try:
            resolved_args = _resolve_pipeline_value(raw_step_args, results_by_key)
        except Exception as exc:
            overall_ok = False
            aborted_at = idx
            step_reports.append(
                {"index": idx, "id": step_id or None, "tool": step_tool, "ok": False, "error": f"Template error: {exc}"}
            )
            break

        st0 = time.monotonic()
        ok, text, unknown = await _execute_tool_call(
            step_tool,
            resolved_args,
            deadline_mono=deadline,
            in_pipeline=True,
        )
        step_ms = int((time.monotonic() - st0) * 1000)
        if unknown:
            ok = False

        rec = {"text": text, "ok": ok, "json_parsed": False, "json": None}
        results_by_key[str(idx)] = rec
        if step_id:
            results_by_key[step_id] = rec

        step_reports.append(
            {
                "index": idx,
                "id": step_id or None,
                "tool": step_tool,
                "node_id": resolved_args.get("node_id") if isinstance(resolved_args, dict) else None,
                "ok": ok,
                "duration_ms": step_ms,
                "output": text,
            }
        )

        if not ok:
            overall_ok = False
            if stop_on_error and not continue_on_error:
                aborted_at = idx
                break

    total_ms = int((time.monotonic() - t_start) * 1000)
    last_idx = len(step_reports) - 1
    rendered_steps: list[dict[str, Any]] = []
    for i, sr in enumerate(step_reports):
        entry = {k: v for k, v in sr.items() if k != "output"}
        if "output" in sr:
            if return_all_steps or i == last_idx or not sr["ok"]:
                entry["output"] = sr["output"]
            else:
                entry["output_preview"] = _preview(sr["output"], 240)
        rendered_steps.append(entry)

    payload = {
        "ok": overall_ok,
        "executed_steps": len(step_reports),
        "total_steps": len(steps),
        "aborted_at": aborted_at,
        "duration_ms": total_ms,
        "steps": rendered_steps,
    }
    text_out = redact_secrets(json.dumps(payload, ensure_ascii=False, indent=2))
    if len(text_out) > max_output_chars:
        text_out = text_out[:max_output_chars] + f"\n...[truncated to {max_output_chars} chars]"
    _schedule_audit_log("pipeline", "run_pipeline", {"steps": len(steps)}, overall_ok, total_ms, text_out)
    return overall_ok, text_out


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
                    "Personal multi-device remote OS layer for Gemini Web. Routing rules: "
                    "1) Call list_nodes(detail='pulse') for a 1-hop ambient snapshot (tasks, tmux, git, ports), "
                    "or cluster_doctor for 7-layer full-link diagnostics. "
                    "2) Use fs_read(paths=[...]) or mode='outline' to inspect codebases with minimal round-trips; "
                    "use fs_patch(edits=[...], verify_cmd='...') for atomic multi-file edits with automatic rollback on failure. "
                    "3) Use run_pipeline to chain 2-12 cross-tool or cross-node steps in a single round-trip. "
                    "4) For long-running commands use exec_cli(background=true / promote_on_timeout=true) + task_manage(action='wait', offset=...). "
                    "5) Use iterm_send(paste_mode='auto', wait_sec=N) for persistent TUI/human-handoff sessions."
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
        tool_name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        ok, text, unknown = await _execute_tool_call(tool_name, args)
        if unknown:
            return _jsonrpc_err(req_id, -32601, text)
        return _jsonrpc_ok(
            req_id,
            {"content": [{"type": "text", "text": text}], "isError": not ok},
        )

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
