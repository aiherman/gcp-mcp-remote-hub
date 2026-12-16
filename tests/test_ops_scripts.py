from __future__ import annotations

import http.server
import json
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agent"))
sys.path.insert(0, str(ROOT / "deploy"))

import docker_health  # type: ignore
import launchd_health  # type: ignore
import preflight  # type: ignore


def test_docker_health_inspect_and_heal(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def _fake_run(argv: list[str], timeout: int = 15) -> tuple[int, str, str]:
        calls.append(argv)
        if argv[:2] == ["docker", "ps"]:
            return (
                0,
                "app-web\trunning\tUp 2 hours\napp-worker\texited\tExited (1) 5 minutes ago\n",
                "",
            )
        if argv[:2] == ["docker", "start"]:
            return 0, argv[2], ""
        return 1, "", "unexpected"

    monkeypatch.setattr(docker_health, "_run_cmd", _fake_run)

    res_check = docker_health.inspect_containers(["app-web", "app-worker"], heal=False)
    assert res_check["ok"] is False
    assert res_check["containers"][1]["state"] == "exited"
    assert res_check["containers"][1]["healed"] is False

    res_heal = docker_health.inspect_containers(["app-web", "app-worker"], heal=True)
    assert res_heal["ok"] is True
    assert res_heal["containers"][1]["healed"] is True
    assert res_heal["containers"][1]["state"] == "running"
    assert any(c == ["docker", "start", "app-worker"] for c in calls)


def test_docker_health_http_probe() -> None:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        probes = docker_health.probe_http([f"http://127.0.0.1:{port}/healthz", "http://127.0.0.1:1/bad"], timeout=2)
        assert probes[0]["ok"] is True and probes[0]["status_code"] == 200
        assert probes[1]["ok"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_launchd_health_kickstart_on_stopped_service(monkeypatch: pytest.MonkeyPatch) -> None:
    state = {"running": False, "kickstarted": False}

    def _fake_check(label: str, uid: int, timeout: int = 10) -> dict[str, Any]:
        if state["running"]:
            return {"ok": True, "running": True, "pid": 4321, "error": None}
        return {"ok": False, "running": False, "pid": None, "error": "service not running"}

    def _fake_kickstart(label: str, uid: int, timeout: int = 15) -> tuple[bool, str]:
        state["kickstarted"] = True
        state["running"] = True
        return True, "kickstarted"

    monkeypatch.setattr(launchd_health, "_check_launchd_service", _fake_check)
    monkeypatch.setattr(launchd_health, "_kickstart_service", _fake_kickstart)

    rep = launchd_health.check_daemon(label="com.example.daemon", kickstart=True, wait_sec=0.0)
    assert rep["ok"] is True
    assert rep["restarted"] is True
    assert state["kickstarted"] is True
    assert rep["service"]["pid"] == 4321


def test_preflight_checks_and_inventory(tmp_path: Path) -> None:
    inv = tmp_path / "nodes.yaml"
    inv.write_text(
        "hub:\n  base_url: https://mcp.example.com\n  expected_agent_version: '2.4.2'\nnodes:\n  node-a: {}\n  node-b: {}\n",
        encoding="utf-8",
    )
    url, ver, nodes = preflight._load_inventory(inv)
    assert url == "https://mcp.example.com"
    assert ver == "2.4.2"
    assert nodes == ["node-a", "node-b"]

    comp = preflight.check_py_compile(ROOT)
    assert comp["ok"] is True and comp["checked"] >= 8
