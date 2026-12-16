#!/usr/bin/env python3
"""Multi-node pre-deploy preflight check for gcp-mcp-remote-hub.

Checks:
  1. Git working tree status & branch
  2. Python syntax compilation (py_compile) across hub/, agent/, deploy/, tests/
  3. Local pytest suite (unless --skip-tests)
  4. Hub /healthz endpoint reachability
  5. Hub TLS certificate expiration (days remaining)
  6. Configured node online status & EXPECTED_AGENT_VERSION parity via /api/status
     (when HUB_ADMIN_PASSWORD or --admin-password is provided)
"""

from __future__ import annotations

import argparse
import datetime
import http.cookiejar
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def check_git_status(repo_root: Path, *, allow_dirty: bool = False) -> dict[str, Any]:
    proc = subprocess.run(
        ["git", "status", "-sb"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if proc.returncode != 0:
        return {"ok": False, "error": proc.stderr.strip() or "git status failed"}
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    branch_line = lines[0] if lines else ""
    dirty_files = lines[1:]
    ok = allow_dirty or len(dirty_files) == 0
    return {"ok": ok, "branch": branch_line, "dirty_count": len(dirty_files), "dirty_files": dirty_files[:10]}


def check_py_compile(repo_root: Path) -> dict[str, Any]:
    py_files: list[str] = []
    for sub in ("hub", "agent", "deploy", "tests"):
        d = repo_root / sub
        if d.is_dir():
            py_files.extend(str(p) for p in sorted(d.glob("*.py")))
    if not py_files:
        return {"ok": True, "checked": 0}
    proc = subprocess.run(
        [sys.executable, "-m", "py_compile", *py_files],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return {
        "ok": proc.returncode == 0,
        "checked": len(py_files),
        "error": proc.stderr.strip() if proc.returncode != 0 else None,
    }


def check_pytest(repo_root: Path) -> dict[str, Any]:
    venv_pytest = repo_root / ".venv" / "bin" / "pytest"
    cmd = [str(venv_pytest), "-q"] if venv_pytest.exists() else [sys.executable, "-m", "pytest", "-q"]
    proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, timeout=120)
    summary = (proc.stdout.strip().splitlines() or [""])[-1]
    return {
        "ok": proc.returncode == 0,
        "summary": summary,
        "error": proc.stderr.strip() if proc.returncode != 0 else None,
    }


def check_hub_healthz(hub_url: str, *, timeout: float = 8.0) -> dict[str, Any]:
    url = f"{hub_url.rstrip('/')}/healthz"
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            rtt_ms = int((time.monotonic() - t0) * 1000)
            ok = resp.getcode() == 200 and body.get("status") == "ok"
            return {"ok": ok, "url": url, "rtt_ms": rtt_ms, "body": body}
    except Exception as exc:
        return {"ok": False, "url": url, "rtt_ms": int((time.monotonic() - t0) * 1000), "error": str(exc)}


def check_tls_cert(hub_url: str, *, warn_days: int = 30, min_days: int = 7, timeout: float = 8.0) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(hub_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return {"ok": True, "skipped": True, "reason": "non-HTTPS URL"}
    host = parsed.hostname
    port = parsed.port or 443
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        not_after_raw = cert.get("notAfter") if cert else None
        if not not_after_raw:
            return {"ok": False, "error": "missing notAfter in peer certificate"}
        exp = datetime.datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
        days_left = int((exp - datetime.datetime.now(tz=datetime.timezone.utc)).total_seconds() // 86400)
        return {
            "ok": days_left >= min_days,
            "warn": days_left < warn_days,
            "days_left": days_left,
            "not_after": exp.strftime("%Y-%m-%d"),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def check_nodes_parity(
    hub_url: str,
    admin_password: str,
    expected_version: str,
    configured_nodes: list[str],
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    if not admin_password:
        return {"ok": True, "skipped": True, "reason": "no admin password provided"}
    base = hub_url.rstrip("/")
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    data = urllib.parse.urlencode({"password": admin_password}).encode("utf-8")
    req = urllib.request.Request(f"{base}/status/login", data=data, method="POST")
    try:
        with opener.open(req, timeout=timeout) as resp:
            if resp.getcode() >= 400:
                return {"ok": False, "error": f"login failed HTTP {resp.getcode()}"}
        with opener.open(f"{base}/api/status?limit=1", timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    hub_expected = expected_version or str((payload.get("hub") or {}).get("expected_agent_version") or "")
    by_id = {n["node_id"]: n for n in payload.get("nodes") or [] if isinstance(n, dict) and "node_id" in n}
    target_ids = configured_nodes or sorted(by_id.keys())
    issues: list[str] = []
    node_states: dict[str, dict[str, Any]] = {}

    for nid in target_ids:
        info = by_id.get(nid)
        if not info:
            issues.append(f"{nid}: missing from Hub")
            node_states[nid] = {"status": "missing", "version": None}
            continue
        ver = str(info.get("agent_version") or "")
        online = info.get("status") == "online"
        drift = bool(hub_expected and ver and ver != hub_expected) or bool(info.get("version_drift"))
        if not online:
            issues.append(f"{nid}: offline")
        if drift:
            issues.append(f"{nid}: version drift (got v{ver}, expected v{hub_expected})")
        node_states[nid] = {"status": info.get("status"), "version": ver, "drift": drift}

    return {"ok": len(issues) == 0, "expected_version": hub_expected, "nodes": node_states, "issues": issues}


def _load_inventory(config_path: Path) -> tuple[str, str, list[str]]:
    if not config_path.exists():
        return "", "", []
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    hub_cfg = raw.get("hub") or {}
    nodes_cfg = raw.get("nodes") or {}
    return (
        str(hub_cfg.get("base_url") or "").strip(),
        str(hub_cfg.get("expected_agent_version") or "").strip(),
        sorted(nodes_cfg.keys()) if isinstance(nodes_cfg, dict) else [],
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-node pre-deploy preflight check")
    parser.add_argument("--config", default=str(REPO_ROOT / "deploy" / "nodes.yaml"), help="Path to nodes.yaml")
    parser.add_argument("--hub-url", default=os.getenv("HUB_URL", ""), help="Hub base URL (overrides config)")
    parser.add_argument("--expected-version", default=os.getenv("EXPECTED_AGENT_VERSION", ""), help="Expected agent version")
    parser.add_argument("--admin-password", default=os.getenv("HUB_ADMIN_PASSWORD", ""), help="Hub /status admin password")
    parser.add_argument("--nodes", default=os.getenv("PREFLIGHT_NODES", ""), help="Comma-separated node IDs to check")
    parser.add_argument("--allow-dirty", action="store_true", help="Do not fail on dirty git working tree")
    parser.add_argument("--skip-tests", action="store_true", help="Skip pytest execution")
    parser.add_argument("--json", action="store_true", help="Output compact JSON")
    args = parser.parse_args(argv)

    cfg_url, cfg_ver, cfg_nodes = _load_inventory(Path(args.config).expanduser())
    hub_url = (args.hub_url or cfg_url).strip()
    expected_ver = (args.expected_version or cfg_ver).strip()
    nodes = [n.strip() for n in args.nodes.split(",") if n.strip()] if args.nodes else cfg_nodes

    checks: dict[str, Any] = {
        "git": check_git_status(REPO_ROOT, allow_dirty=args.allow_dirty),
        "py_compile": check_py_compile(REPO_ROOT),
    }
    if not args.skip_tests:
        checks["pytest"] = check_pytest(REPO_ROOT)
    if hub_url:
        checks["healthz"] = check_hub_healthz(hub_url)
        checks["tls"] = check_tls_cert(hub_url)
        checks["nodes"] = check_nodes_parity(hub_url, args.admin_password, expected_ver, nodes)

    overall_ok = all(bool(v.get("ok")) for v in checks.values())
    if args.json:
        print(json.dumps({"ok": overall_ok, "checks": checks}, ensure_ascii=False, separators=(",", ":")))
    else:
        for name, res in checks.items():
            tag = "SKIP" if res.get("skipped") else ("OK" if res["ok"] else "ERR")
            print(f"[preflight:{tag}] {name}: {json.dumps(res, ensure_ascii=False)}")

    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
