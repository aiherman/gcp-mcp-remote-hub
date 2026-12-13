from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

import aiohttp
import httpx
import pytest
import uvicorn
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _gen_self_signed_cert(cert_path: Path, key_path: Path, days: int = 120) -> None:
    cp = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            str(days),
            "-nodes",
            "-subj",
            "/CN=mcp.test.local",
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert cp.returncode == 0, cp.stderr


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@pytest.fixture(scope="module")
def live_hub(tmp_path_factory: pytest.TempPathFactory):
    tmp = tmp_path_factory.mktemp("hub_e2e")
    cert_path = tmp / "origin.pem"
    key_path = tmp / "origin.key"
    _gen_self_signed_cert(cert_path, key_path, days=120)

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"

    os.environ["PUBLIC_BASE_URL"] = base_url
    os.environ["ADMIN_PASSWORD"] = "test-admin-pw"
    os.environ["HUB_DB_PATH"] = str(tmp / "hub.db")
    os.environ["TLS_CERT_PATH"] = str(cert_path)
    os.environ["EXPECTED_AGENT_VERSION"] = "2.3.0"
    os.environ["MAX_OAUTH_CLIENTS"] = "3"
    os.environ["AGENT_TOKENS_JSON"] = json.dumps({"mac-mini": "tok_mini_secret", "mbp": "tok_mbp_secret"})

    sys.path.insert(0, str(REPO_ROOT / "hub"))
    sys.path.insert(0, str(REPO_ROOT / "agent"))

    if "hub_server" in sys.modules:
        hub_server = importlib.reload(sys.modules["hub_server"])
    else:
        import hub_server  # type: ignore

    config = uvicorn.Config(hub_server.app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    # Wait until /healthz responds
    for _ in range(50):
        try:
            r = httpx.get(f"{base_url}/healthz", timeout=1.0)
            if r.status_code == 200:
                break
        except Exception:
            pass
        time.sleep(0.1)
    else:
        raise RuntimeError("Hub failed to start")

    yield {
        "base_url": base_url,
        "ws_url": f"ws://127.0.0.1:{port}/agent/ws",
        "hub_server": hub_server,
        "tmp": tmp,
    }

    server.should_exit = True
    thread.join(timeout=5.0)


def test_tls_cert_inspection_and_oauth_hardening(live_hub: dict) -> None:
    hub_server = live_hub["hub_server"]
    base = live_hub["base_url"]

    # inspect_tls_cert parses real self-signed cert
    info = hub_server.inspect_tls_cert()
    assert info["exists"] is True
    assert info["status"] == "ok"
    assert 115 <= info["days_left"] <= 121

    # OAuth register + client-specific redirect_uri validation + MAX_OAUTH_CLIENTS=3
    r1 = httpx.post(
        f"{base}/oauth/register",
        json={
            "client_name": "Client1",
            "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/app1"],
        },
    )
    assert r1.status_code == 201
    c1 = r1.json()

    # Different redirect_uri (even with allowed Google prefix) must be rejected for c1
    verifier = "v" * 48
    challenge = _pkce_s256(verifier)
    bad_auth = httpx.get(
        f"{base}/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": c1["client_id"],
            "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/other_app",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert bad_auth.status_code == 400

    # Valid authorize -> token exchange
    ok_auth = httpx.post(
        f"{base}/oauth/authorize",
        data={
            "client_id": c1["client_id"],
            "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/app1",
            "code_challenge": challenge,
            "scope": "mcp:tools",
            "state": "st1",
            "password": "test-admin-pw",
        },
        follow_redirects=False,
    )
    assert ok_auth.status_code == 302
    loc = ok_auth.headers["location"]
    code = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]

    tok_res = httpx.post(
        f"{base}/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/app1",
            "code_verifier": verifier,
            "client_id": c1["client_id"],
            "client_secret": c1["client_secret"],
        },
    )
    assert tok_res.status_code == 200
    access_token = tok_res.json()["access_token"]
    live_hub["access_token"] = access_token

    # Register 2 more clients to hit MAX_OAUTH_CLIENTS=3, 4th must fail with 429
    for idx in (2, 3):
        rx = httpx.post(
            f"{base}/oauth/register",
            json={"client_name": f"C{idx}", "redirect_uris": [f"https://oauth-redirect.googleusercontent.com/r/app{idx}"]},
        )
        assert rx.status_code == 201
    r_over = httpx.post(
        f"{base}/oauth/register",
        json={"client_name": "C4", "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/app4"]},
    )
    assert r_over.status_code == 429


@pytest.mark.asyncio
async def test_end_to_end_agent_mcp_doctor_and_probe_only(live_hub: dict) -> None:
    import mac_agent  # type: ignore

    base = live_hub["base_url"]
    ws_url = live_hub["ws_url"]
    tmp = live_hub["tmp"]
    token = live_hub["access_token"]
    mcp_headers = {"Authorization": f"Bearer {token}"}

    ws_dir = tmp / "agent_ws"
    ws_dir.mkdir(exist_ok=True)
    cfg_path = tmp / "mac_mini.yaml"
    cfg = {
        "node_id": "mac-mini",
        "hub_ws_url": ws_url,
        "agent_token": "tok_mini_secret",
        "terminal_backend": "none",
        "default_cwd": str(ws_dir),
        "allowed_roots": [str(ws_dir)],
        "task_log_dir": str(tmp / "agent_tasks"),
    }
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    os.chmod(cfg_path, 0o600)

    agent = mac_agent.MacAgent(cfg, cfg_path=cfg_path)
    agent_task = asyncio.create_task(agent.run_forever())

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            # Wait for mac-mini to come online and finish initial health_update
            for _ in range(40):
                r = await client.post(
                    f"{base}/mcp",
                    headers=mcp_headers,
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_nodes", "arguments": {}}},
                )
                assert r.status_code == 200
                nodes = json.loads(r.json()["result"]["content"][0]["text"])
                mini = next(n for n in nodes if n["node_id"] == "mac-mini")
                if mini["status"] == "online" and mini.get("agent_version") == "2.3.0":
                    break
                await asyncio.sleep(0.15)
            else:
                pytest.fail("mac-mini did not register online in time")

            # 1) tools/list returns 11 tools with annotations
            tl = await client.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            tools = tl.json()["result"]["tools"]
            assert len(tools) == 11
            assert all("annotations" in t for t in tools)
            assert any(t["name"] == "cluster_doctor" for t in tools)

            # 2) Notification returns 202
            notif = await client.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}},
            )
            assert notif.status_code == 202

            # 3) X-Probe-Only handshake succeeds AND does NOT kick live mac-mini daemon
            probe = await agent._probe_wss_standalone()
            assert probe["probe_ok"] is True
            assert probe["hub_version"] == "1.4.0"
            assert probe["daemon_online"] is True
            assert agent._active_ws is not None and not agent._active_ws.closed

            # 4) SIGHUP reload_config pushes hello_update immediately without disconnecting
            cfg["ssh_targets"] = {"demo-box": {"host": "127.0.0.1", "port": 1, "user": "nobody"}}
            cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
            agent.reload_config()
            await asyncio.sleep(0.4)
            r_nodes = await client.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_nodes", "arguments": {}}},
            )
            nodes_after = json.loads(r_nodes.json()["result"]["content"][0]["text"])
            mini_after = next(n for n in nodes_after if n["node_id"] == "mac-mini")
            assert "demo-box" in mini_after["ssh_targets"]

            # 5) End-to-end streaming background task via /mcp (exec_cli + task_manage wait/grep)
            r_bg = await client.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "exec_cli",
                        "arguments": {
                            "node_id": "mac-mini",
                            "command": f"{sys.executable} -c \"import time; print('FIRST_MARKER', flush=True); time.sleep(0.3); print('FINAL_MARKER', flush=True)\"",
                            "background": True,
                        },
                    },
                },
            )
            bg_text = r_bg.json()["result"]["content"][0]["text"]
            assert "task_id=t_" in bg_text
            tid = bg_text.split("task_id=")[1].split(" ")[0]

            r_wait = await client.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "task_manage",
                        "arguments": {"node_id": "mac-mini", "action": "wait", "task_id": tid, "offset": 0, "wait_sec": 5},
                    },
                },
            )
            wait_text = r_wait.json()["result"]["content"][0]["text"]
            assert "FINAL_MARKER" in wait_text

            # 6) cluster_doctor via /mcp
            r_doc = await client.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "cluster_doctor", "arguments": {"node_id": "mac-mini", "check_ssh": False, "check_network": True}},
                },
            )
            doc = json.loads(r_doc.json()["result"]["content"][0]["text"])
            assert doc["hub"]["version"] == "1.4.0"
            assert doc["hub"]["tls_cert"]["status"] == "ok"
            assert "mac-mini" in doc["nodes"]
            assert doc["nodes"]["mac-mini"]["runtime"]["agent_version"] == "2.3.0"

            # 7) /api/doctor auth gate (401 without cookie, 200 with cookie)
            unauth = await client.post(f"{base}/api/doctor")
            assert unauth.status_code == 401

            login = await client.post(
                f"{base}/status/login",
                data={"password": "test-admin-pw"},
                follow_redirects=False,
            )
            assert login.status_code == 303
            authed_doc = await client.post(f"{base}/api/doctor?node_id=mac-mini")
            assert authed_doc.status_code == 200
            assert authed_doc.json()["hub"]["version"] == "1.4.0"

            st = await client.get(f"{base}/api/status")
            assert st.status_code == 200
            assert st.json()["hub"]["tls_cert"]["status"] == "ok"
    finally:
        agent_task.cancel()
        try:
            await agent_task
        except asyncio.CancelledError:
            pass


def test_upgrade_verify_cli_help() -> None:
    cp = subprocess.run(
        [sys.executable, str(REPO_ROOT / "deploy" / "upgrade_verify.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert cp.returncode == 0
    assert "--inventory" in cp.stdout
    assert "--upgrade" in cp.stdout
