#!/usr/bin/env python3
"""
Unified Heterogeneous Node Upgrade & Full-Link Verification Tool
Supports macOS (launchd), Linux (systemd), and Docker (docker compose) nodes.

Safe default mode (--check-only):
  Runs remote `mac_agent.py --doctor --json` on each node and verifies against Hub `/api/status`.

Upgrade mode (--upgrade):
  1. Syncs `agent/mac_agent.py` (or rebuilds Docker image)
  2. Runs pre-flight `--doctor --offline --json` (aborts restart if error)
  3. Restarts the node supervisor (`launchctl kickstart -k` / `docker compose up -d --build` / `systemctl restart`)
  4. Runs post-upgrade `--doctor --json` and asserts online + expected version on Hub `/api/status`
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
LOCAL_AGENT_SCRIPT = REPO_ROOT / "agent" / "mac_agent.py"


def _ssh_base(node: dict[str, Any]) -> list[str]:
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=accept-new"]
    if node.get("ssh_port"):
        argv.extend(["-p", str(node["ssh_port"])])
    if node.get("ssh_key"):
        argv.extend(["-i", str(Path(str(node["ssh_key"])).expanduser())])
    host = str(node["ssh_host"])
    user = node.get("ssh_user")
    argv.append(f"{user}@{host}" if user else host)
    return argv


def _run_on_node(node: dict[str, Any], command: str, timeout: int = 120) -> tuple[int, str, str]:
    is_local = bool(node.get("local")) or not node.get("ssh_host")
    if is_local:
        cp = subprocess.run(
            ["bash", "-lc", command],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return cp.returncode, cp.stdout, cp.stderr
    argv = _ssh_base(node) + [command]
    cp = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return cp.returncode, cp.stdout, cp.stderr


def _sync_agent_file(node: dict[str, Any], dest_dir: str) -> None:
    is_local = bool(node.get("local")) or not node.get("ssh_host")
    if is_local:
        dest = Path(dest_dir).expanduser() / "mac_agent.py"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(LOCAL_AGENT_SCRIPT, dest)
        return
    argv = ["scp", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]
    if node.get("ssh_port"):
        argv.extend(["-P", str(node["ssh_port"])])
    if node.get("ssh_key"):
        argv.extend(["-i", str(Path(str(node["ssh_key"])).expanduser())])
    host = str(node["ssh_host"])
    user = node.get("ssh_user")
    remote = f"{user}@{host}:{dest_dir.rstrip('/')}/mac_agent.py" if user else f"{host}:{dest_dir.rstrip('/')}/mac_agent.py"
    argv.extend([str(LOCAL_AGENT_SCRIPT), remote])
    cp = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    if cp.returncode != 0:
        raise RuntimeError(f"scp failed: {cp.stderr.strip() or cp.stdout.strip()}")


def _doctor_cmd(node: dict[str, Any], offline: bool) -> str:
    ntype = str(node.get("type", "systemd")).lower()
    flags = "--doctor --json" + (" --offline" if offline else "")
    cfg = str(node.get("config_path") or "agent_config.yaml")
    if ntype == "docker":
        cname = shlex.quote(str(node.get("container_name") or "mcp-agent"))
        return f"docker exec {cname} python3 /app/mac_agent.py {shlex.quote(cfg)} {flags}"
    py_bin = str(node.get("python_bin") or "python3")
    agent_dir = str(node.get("agent_dir") or "/opt/mcp-agent").rstrip("/")
    return f"{py_bin} {agent_dir}/mac_agent.py {cfg} {flags}"


def _restart_cmd(node: dict[str, Any]) -> str:
    ntype = str(node.get("type", "systemd")).lower()
    if ntype == "launchd":
        label = shlex.quote(str(node["launchd_label"]))
        return f"launchctl kickstart -k gui/$(id -u)/{label}"
    if ntype == "docker":
        compose_file = shlex.quote(str(node["compose_file"]))
        svc = shlex.quote(str(node.get("service_name") or "mcp-agent"))
        return f"docker compose -f {compose_file} up -d --build {svc}"
    if ntype == "systemd":
        unit = shlex.quote(str(node.get("systemd_unit") or "mcp-agent"))
        return f"sudo systemctl restart {unit}"
    raise ValueError(f"Unsupported node type: {ntype}")


def _fetch_hub_status(hub_url: str, admin_password: str) -> dict[str, Any] | None:
    if not hub_url or not admin_password:
        return None
    base = hub_url.rstrip("/")
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    data = urllib.parse.urlencode({"password": admin_password}).encode("utf-8")
    req = urllib.request.Request(f"{base}/status/login", data=data, method="POST")
    with opener.open(req, timeout=10) as resp:
        resp.read()
    with opener.open(f"{base}/api/status?limit=5", timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _parse_json_output(raw: str) -> dict[str, Any] | None:
    text = raw.strip()
    if not text:
        return None
    idx = text.find("{")
    if idx == -1:
        return None
    try:
        return json.loads(text[idx:])
    except Exception:
        return None


def process_node(
    name: str,
    node: dict[str, Any],
    *,
    do_upgrade: bool,
) -> dict[str, Any]:
    ntype = str(node.get("type", "systemd")).lower()
    result: dict[str, Any] = {"node_id": name, "type": ntype, "ok": False, "overall": "error", "issues": []}

    try:
        if do_upgrade:
            if ntype == "docker":
                repo_dir = node.get("repo_dir")
                if repo_dir:
                    _sync_agent_file(node, f"{str(repo_dir).rstrip('/')}/agent")
                rc, out, err = _run_on_node(node, _restart_cmd(node), timeout=300)
                if rc != 0:
                    result["error"] = f"docker compose rebuild failed: {err.strip() or out.strip()}"
                    return result
            else:
                agent_dir = str(node.get("agent_dir") or "/opt/mcp-agent")
                _sync_agent_file(node, agent_dir)
                # Pre-flight offline config check before restarting supervisor
                rc_pre, out_pre, err_pre = _run_on_node(node, _doctor_cmd(node, offline=True), timeout=30)
                pre_rep = _parse_json_output(out_pre)
                if rc_pre != 0 or not pre_rep or pre_rep.get("overall") == "error":
                    result["error"] = f"Pre-flight --doctor --offline failed; restart aborted: {err_pre.strip() or out_pre[:200]}"
                    return result
                rc_rst, out_rst, err_rst = _run_on_node(node, _restart_cmd(node), timeout=60)
                if rc_rst != 0:
                    result["error"] = f"Service restart failed: {err_rst.strip() or out_rst.strip()}"
                    return result
            time.sleep(3.0)

        rc, out, err = _run_on_node(node, _doctor_cmd(node, offline=False), timeout=45)
        rep = _parse_json_output(out)
        if rep is None:
            result["error"] = f"Failed to parse --doctor JSON (rc={rc}): {err.strip() or out.strip()[:200]}"
            return result
        result["report"] = rep
        result["overall"] = rep.get("overall", "error")
        result["agent_version"] = (rep.get("runtime") or {}).get("agent_version")
        result["issues"] = rep.get("issues") or []
        result["ok"] = result["overall"] != "error"
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Upgrade and verify heterogeneous MCP Agent nodes")
    parser.add_argument("--inventory", default="deploy/nodes.yaml", help="Path to nodes inventory YAML")
    parser.add_argument("--nodes", default="", help="Comma-separated subset of node_ids to target")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-only", action="store_true", help="Run remote --doctor & Hub verification only (default)")
    mode.add_argument("--upgrade", action="store_true", help="Sync code, run pre-flight check, restart, and verify")
    parser.add_argument("--hub-url", default="", help="Override Hub base URL")
    parser.add_argument("--admin-password", default="", help="Hub ADMIN_PASSWORD (or set HUB_ADMIN_PASSWORD)")
    args = parser.parse_args()

    inv_path = Path(args.inventory).expanduser()
    if not inv_path.is_file():
        print(f"ERROR: Inventory file not found: {inv_path} (copy deploy/nodes.example.yaml to customize)", file=sys.stderr)
        sys.exit(2)

    inv = yaml.safe_load(inv_path.read_text(encoding="utf-8")) or {}
    hub_cfg = inv.get("hub") or {}
    hub_url = args.hub_url or str(hub_cfg.get("base_url") or "")
    expected_ver = str(hub_cfg.get("expected_agent_version") or "")
    admin_pw = args.admin_password or os.getenv("HUB_ADMIN_PASSWORD", "")

    all_nodes: dict[str, Any] = inv.get("nodes") or {}
    selected = [n.strip() for n in args.nodes.split(",") if n.strip()] if args.nodes else list(all_nodes.keys())

    any_failed = False
    results: list[dict[str, Any]] = []
    for nid in selected:
        if nid not in all_nodes:
            print(f"ERROR: Unknown node '{nid}' in {inv_path}", file=sys.stderr)
            any_failed = True
            continue
        print(f"[{nid}] Running {'upgrade + verify' if args.upgrade else 'doctor check'}...")
        res = process_node(nid, all_nodes[nid], do_upgrade=args.upgrade)
        results.append(res)
        if not res["ok"]:
            any_failed = True

    # Optional Hub /api/status verification
    hub_nodes: dict[str, dict[str, Any]] = {}
    if hub_url and admin_pw:
        try:
            if args.upgrade:
                time.sleep(2.0)
            st = _fetch_hub_status(hub_url, admin_pw)
            if st:
                for n in st.get("nodes") or []:
                    hub_nodes[n["node_id"]] = n
                cert = (st.get("hub") or {}).get("tls_cert") or {}
                if cert.get("exists"):
                    print(f"\nHub v{st['hub']['version']} | Origin CA: {cert.get('status')} (days_left={cert.get('days_left')})")
        except Exception as exc:
            print(f"\nWARN: Could not query Hub /api/status ({hub_url}): {exc}", file=sys.stderr)

    print("\n=== Node Verification Matrix ===")
    for r in results:
        nid = r["node_id"]
        hub_n = hub_nodes.get(nid)
        hub_status = hub_n["status"] if hub_n else "n/a"
        ver = r.get("agent_version") or (hub_n.get("agent_version") if hub_n else "?")
        drift = bool(expected_ver and ver != "?" and ver != expected_ver)
        status_str = r["overall"].upper() + (" (VERSION DRIFT)" if drift else "")
        print(f"- {nid:12s} | type={r['type']:7s} | ver={ver:6s} | hub={hub_status:7s} | doctor={status_str}")
        if r.get("error"):
            print(f"    ERROR: {r['error']}")
        for iss in r.get("issues") or []:
            print(f"    [{iss.get('level', '').upper()}] {iss.get('layer')} {iss.get('code')}: {iss.get('message')}")
            if iss.get("fix_hint"):
                print(f"      -> {iss['fix_hint']}")
        if hub_n and hub_n.get("status") != "online":
            any_failed = True
        if drift:
            any_failed = True

    sys.exit(1 if any_failed else 0)


if __name__ == "__main__":
    main()
