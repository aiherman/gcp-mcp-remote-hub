#!/usr/bin/env python3
"""Zero-dependency macOS launchd daemon health & proxy-aware kickstart helper.

Examples:
  python3 launchd_health.py --label com.example.daemon --proxy-url http://127.0.0.1:2080 --listen-ports 8080
  python3 launchd_health.py --label com.example.daemon --listen-ports 8080,8443 --kickstart
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.parse
from typing import Any


def _tcp_probe(host: str, port: int, timeout: float = 2.0) -> tuple[bool, int, str | None]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, int((time.monotonic() - t0) * 1000), None
    except Exception as exc:
        return False, int((time.monotonic() - t0) * 1000), str(exc)


def _check_launchd_service(label: str, uid: int, timeout: int = 10) -> dict[str, Any]:
    target = f"gui/{uid}/{label}"
    try:
        proc = subprocess.run(
            ["launchctl", "print", target],
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
    except FileNotFoundError:
        return {"ok": False, "running": False, "pid": None, "error": "launchctl not found (not macOS?)"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "running": False, "pid": None, "error": f"launchctl print timed out ({timeout}s)"}

    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip() or f"rc={proc.returncode}"
        return {"ok": False, "running": False, "pid": None, "error": err}

    pid: int | None = None
    running = False
    for line in proc.stdout.splitlines():
        s = line.strip()
        if s.startswith("state = "):
            running = "running" in s.lower()
        elif s.startswith("pid = "):
            try:
                pid = int(s.split("=", 1)[1].strip())
            except ValueError:
                pass
    return {"ok": running, "running": running, "pid": pid, "error": None if running else "service not running"}


def _kickstart_service(label: str, uid: int, timeout: int = 15) -> tuple[bool, str]:
    target = f"gui/{uid}/{label}"
    try:
        proc = subprocess.run(
            ["launchctl", "kickstart", "-k", target],
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        if proc.returncode == 0:
            return True, "kickstarted"
        return False, proc.stderr.strip() or proc.stdout.strip() or f"rc={proc.returncode}"
    except Exception as exc:
        return False, str(exc)


def check_daemon(
    *,
    label: str,
    proxy_url: str = "",
    listen_ports: list[int] | None = None,
    kickstart: bool = False,
    force_restart: bool = False,
    wait_sec: float = 2.0,
) -> dict[str, Any]:
    uid = os.getuid() if hasattr(os, "getuid") else 0
    ports = listen_ports or []

    proxy_res: dict[str, Any] | None = None
    if proxy_url:
        parsed = urllib.parse.urlparse(proxy_url)
        p_host = parsed.hostname or "127.0.0.1"
        p_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        p_ok, p_rtt, p_err = _tcp_probe(p_host, p_port)
        proxy_res = {"url": proxy_url, "ok": p_ok, "rtt_ms": p_rtt, "error": p_err}

    svc = _check_launchd_service(label, uid)
    port_results = []
    for port in ports:
        ok, rtt, err = _tcp_probe("127.0.0.1", port)
        port_results.append({"port": port, "ok": ok, "rtt_ms": rtt, "error": err})

    needs_restart = force_restart or (kickstart and (not svc["ok"] or any(not p["ok"] for p in port_results)))
    restarted = False
    restart_msg: str | None = None

    if needs_restart:
        r_ok, r_msg = _kickstart_service(label, uid)
        restarted = r_ok
        restart_msg = r_msg
        if r_ok and wait_sec > 0:
            time.sleep(wait_sec)
        svc = _check_launchd_service(label, uid)
        port_results = []
        for port in ports:
            ok, rtt, err = _tcp_probe("127.0.0.1", port)
            port_results.append({"port": port, "ok": ok, "rtt_ms": rtt, "error": err})

    overall_ok = (
        svc["ok"]
        and (proxy_res["ok"] if proxy_res is not None else True)
        and all(p["ok"] for p in port_results)
    )
    return {
        "ok": overall_ok,
        "label": label,
        "service": svc,
        "proxy": proxy_res,
        "ports": port_results,
        "restarted": restarted,
        "restart_msg": restart_msg,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generic macOS launchd daemon health & proxy-aware kickstart")
    parser.add_argument("--label", default=os.getenv("LAUNCHD_LABEL", ""), required=not os.getenv("LAUNCHD_LABEL"), help="launchd service label")
    parser.add_argument("--proxy-url", default=os.getenv("PROXY_URL", ""), help="Optional proxy URL (e.g. http://127.0.0.1:2080)")
    parser.add_argument("--listen-ports", default=os.getenv("LISTEN_PORTS", ""), help="Comma-separated local TCP ports to verify")
    parser.add_argument("--kickstart", action="store_true", help="Run launchctl kickstart -k if service or ports are unhealthy")
    parser.add_argument("--force-restart", action="store_true", help="Unconditionally run launchctl kickstart -k and re-verify")
    parser.add_argument("--wait-sec", type=float, default=2.0, help="Seconds to wait after kickstart before re-checking")
    parser.add_argument("--json", action="store_true", help="Output compact JSON")
    args = parser.parse_args(argv)

    ports: list[int] = []
    for raw in args.listen_ports.split(","):
        s = raw.strip()
        if s:
            ports.append(int(s))

    rep = check_daemon(
        label=args.label.strip(),
        proxy_url=args.proxy_url.strip(),
        listen_ports=ports,
        kickstart=args.kickstart,
        force_restart=args.force_restart,
        wait_sec=args.wait_sec,
    )

    if args.json:
        print(json.dumps(rep, ensure_ascii=False, separators=(",", ":")))
    else:
        svc = rep["service"]
        tag = "OK" if rep["ok"] else "ERR"
        pid_str = f"pid={svc['pid']}" if svc.get("pid") else (svc.get("error") or "stopped")
        rst = f" | restarted={rep['restart_msg']}" if rep["restarted"] or rep["restart_msg"] else ""
        print(f"[launchd:{tag}] {rep['label']} | running={svc['running']} ({pid_str}){rst}")
        if rep["proxy"]:
            px = rep["proxy"]
            print(f"[proxy:{'OK' if px['ok'] else 'ERR'}] {px['url']} ({px['rtt_ms']}ms{', ' + px['error'] if px['error'] else ''})")
        for p in rep["ports"]:
            print(f"[port:{'OK' if p['ok'] else 'ERR'}] 127.0.0.1:{p['port']} ({p['rtt_ms']}ms{', ' + p['error'] if p['error'] else ''})")

    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
