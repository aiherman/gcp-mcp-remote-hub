#!/usr/bin/env python3
"""Zero-dependency Docker container health/self-heal & HTTP probe helper.

Examples:
  python3 docker_health.py --containers app-web,app-worker --probe-urls http://127.0.0.1:8080/healthz
  python3 docker_health.py --containers app-web,app-worker --heal --json
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any


def _run_cmd(argv: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, errors="replace")
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout}s"
    except FileNotFoundError:
        return 127, "", f"binary not found: {argv[0]}"


def inspect_containers(targets: list[str], *, heal: bool = False, timeout: int = 15) -> dict[str, Any]:
    rc, out, err = _run_cmd(
        ["docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}\t{{.Status}}"],
        timeout=timeout,
    )
    if rc != 0:
        return {"ok": False, "error": err.strip() or out.strip() or f"docker ps failed (rc={rc})", "containers": []}

    found: dict[str, tuple[str, str]] = {}
    for line in out.splitlines():
        parts = line.split("\t", 2)
        if len(parts) == 3:
            found[parts[0].strip()] = (parts[1].strip().lower(), parts[2].strip())

    names = targets if targets else sorted(found.keys())
    results: list[dict[str, Any]] = []
    all_ok = True

    for name in names:
        if name not in found:
            all_ok = False
            results.append({"name": name, "state": "missing", "status": "not found", "healed": False, "ok": False})
            continue
        state, status = found[name]
        healed = False
        ok = state == "running"
        if not ok and heal and state in ("exited", "created", "dead"):
            s_rc, _, s_err = _run_cmd(["docker", "start", name], timeout=timeout)
            if s_rc == 0:
                healed = True
                ok = True
                state = "running"
                status = f"restarted (was: {status})"
            else:
                status = f"{status} | start_failed: {s_err.strip()}"
        if not ok:
            all_ok = False
        results.append({"name": name, "state": state, "status": status, "healed": healed, "ok": ok})

    return {"ok": all_ok, "containers": results}


def probe_http(urls: list[str], *, timeout: int = 5) -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []
    for url in urls:
        t0 = time.monotonic()
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                code = int(resp.getcode() or 0)
                rtt_ms = int((time.monotonic() - t0) * 1000)
                probes.append({"url": url, "ok": 200 <= code < 400, "status_code": code, "rtt_ms": rtt_ms})
        except urllib.error.HTTPError as exc:
            rtt_ms = int((time.monotonic() - t0) * 1000)
            probes.append({"url": url, "ok": False, "status_code": exc.code, "rtt_ms": rtt_ms, "error": str(exc.reason)})
        except Exception as exc:
            rtt_ms = int((time.monotonic() - t0) * 1000)
            probes.append({"url": url, "ok": False, "status_code": None, "rtt_ms": rtt_ms, "error": str(exc)})
    return probes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generic Docker container health/self-heal & HTTP probe")
    parser.add_argument(
        "--containers",
        default=os.getenv("DOCKER_WATCH_CONTAINERS", ""),
        help="Comma-separated container names (default: all containers)",
    )
    parser.add_argument(
        "--probe-urls",
        default=os.getenv("HTTP_PROBE_URLS", ""),
        help="Comma-separated HTTP/HTTPS URLs to probe",
    )
    parser.add_argument("--heal", action="store_true", help="Auto-start exited/created/dead containers")
    parser.add_argument("--timeout", type=int, default=5, help="Per-check timeout in seconds (default: 5)")
    parser.add_argument("--json", action="store_true", help="Output compact JSON")
    args = parser.parse_args(argv)

    targets = [c.strip() for c in args.containers.split(",") if c.strip()]
    urls = [u.strip() for u in args.probe_urls.split(",") if u.strip()]

    c_res = inspect_containers(targets, heal=args.heal, timeout=max(5, args.timeout * 2))
    p_res = probe_http(urls, timeout=max(1, args.timeout)) if urls else []

    overall_ok = bool(c_res.get("ok")) and all(p["ok"] for p in p_res)
    report = {"ok": overall_ok, "containers": c_res.get("containers", []), "probes": p_res}
    if "error" in c_res:
        report["error"] = c_res["error"]

    if args.json:
        print(json.dumps(report, ensure_ascii=False, separators=(",", ":")))
    else:
        if "error" in report:
            print(f"[docker] ERROR: {report['error']}")
        for c in report["containers"]:
            tag = "HEALED" if c["healed"] else ("OK" if c["ok"] else "ERR")
            print(f"[docker:{tag}] {c['name']} | {c['state']} | {c['status']}")
        for p in report["probes"]:
            tag = "OK" if p["ok"] else "ERR"
            code = p["status_code"] if p["status_code"] is not None else p.get("error", "err")
            print(f"[http:{tag}] {p['url']} -> {code} ({p['rtt_ms']}ms)")

    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
