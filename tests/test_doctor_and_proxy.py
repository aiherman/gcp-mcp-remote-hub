from __future__ import annotations

import asyncio
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent"))

import mac_agent  # noqa: E402


def _make_agent(tmp_path: Path, extra: dict | None = None) -> mac_agent.MacAgent:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = {
        "node_id": "mbp-test",
        "hub_ws_url": "ws://127.0.0.1:9999/agent/ws",
        "agent_token": "tok_mbp_secret",
        "terminal_backend": "none",
        "default_cwd": str(ws),
        "allowed_roots": [str(ws)],
        "task_log_dir": str(tmp_path / "tasks"),
    }
    if extra:
        cfg.update(extra)
    cfg_path = tmp_path / "agent_config.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    return mac_agent.MacAgent(cfg, cfg_path=cfg_path)


def test_fake_ip_and_ps_time_parsing() -> None:
    assert mac_agent._is_fake_ip("198.18.0.1") is True
    assert mac_agent._is_fake_ip("198.19.255.254") is True
    assert mac_agent._is_fake_ip("1.1.1.1") is False
    assert mac_agent._is_fake_ip("not-an-ip") is False

    assert mac_agent._parse_ps_time("00:01:30") == 90.0
    assert mac_agent._parse_ps_time("1-00:00:10") == 86410.0
    assert mac_agent._parse_ps_time("02:15.50") == 135.5


def test_expanded_redact_secrets() -> None:
    sample = (
        "ghp_1234567890abcdefghij1234567890 "
        "AIzaSyD1234567890abcdefghij1234567890 "
        "AKIAIOSFODNN7EXAMPLE "
        "sk-proj-1234567890abcdefghijklmnop "
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature1234567890"
    )
    redacted = mac_agent.redact_secrets(sample)
    assert "ghp_" not in redacted
    assert "AIza" not in redacted
    assert "AKIA" not in redacted
    assert "sk-proj-" not in redacted
    assert "eyJhbG" not in redacted
    assert "[REDACTED_GITHUB_TOKEN]" in redacted
    assert "[REDACTED_GOOGLE_KEY]" in redacted
    assert "[REDACTED_AWS_KEY]" in redacted
    assert "[REDACTED_API_KEY]" in redacted
    assert "[REDACTED_JWT]" in redacted


@pytest.mark.asyncio
async def test_ssh_target_doctor_classifications(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad_perms_key = tmp_path / "id_bad"
    bad_perms_key.write_text("dummy-key", encoding="utf-8")
    os.chmod(bad_perms_key, 0o644)

    good_key = tmp_path / "id_good"
    good_key.write_text("dummy-key", encoding="utf-8")
    os.chmod(good_key, 0o600)
    (tmp_path / "id_good.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@mbp\n", encoding="utf-8")

    agent = _make_agent(
        tmp_path,
        extra={
            "ssh_targets": {
                "missing-key": {"host": "127.0.0.1", "user": "root", "port": 22, "key_path": str(tmp_path / "nope")},
                "bad-perms": {"host": "127.0.0.1", "user": "root", "port": 22, "key_path": str(bad_perms_key)},
                "unreachable": {"host": "127.0.0.1", "user": "root", "port": 1, "key_path": str(good_key)},
                "gz-relay": {"host": "127.0.0.1", "user": "root", "port": 2222, "key_path": str(good_key)},
            }
        },
    )

    # Check key_missing & key_bad_perms directly
    r_miss = await agent._check_one_ssh_target("missing-key", agent.ssh_targets["missing-key"], offline=False)
    assert r_miss["status"] == "key_missing"

    r_perm = await agent._check_one_ssh_target("bad-perms", agent.ssh_targets["bad-perms"], offline=False)
    assert r_perm["status"] == "key_bad_perms"
    assert "chmod 600" in (r_perm["fix_hint"] or "")

    # Check tcp_unreachable
    async def fake_tcp_false(host: str, port: int, timeout: float = 2.0) -> bool:
        return False

    monkeypatch.setattr(mac_agent, "_tcp_probe", fake_tcp_false)
    r_unreach = await agent._check_one_ssh_target("unreachable", agent.ssh_targets["unreachable"], offline=False)
    assert r_unreach["status"] == "tcp_unreachable"

    # Check pubkey_rejected classification & ssh-copy-id fix_hint
    async def fake_tcp_true(host: str, port: int, timeout: float = 2.0) -> bool:
        return True

    class FakeProc:
        pid = 999999
        returncode = 255

        async def communicate(self):
            return b"", b"root@127.0.0.1: Permission denied (publickey).\n"

    async def fake_exec(*args, **kwargs):
        return FakeProc()

    monkeypatch.setattr(mac_agent, "_tcp_probe", fake_tcp_true)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    r_pub = await agent._check_one_ssh_target("gz-relay", agent.ssh_targets["gz-relay"], offline=False)
    assert r_pub["ok"] is False
    assert r_pub["status"] == "pubkey_rejected"
    assert "ssh-copy-id" in (r_pub["fix_hint"] or "")
    assert "-p 2222" in (r_pub["fix_hint"] or "")


@pytest.mark.asyncio
async def test_proxy_recovery_hysteresis_prevents_flapping(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = _make_agent(
        tmp_path,
        extra={
            "proxy_url": "http://127.0.0.1:7890",
            "proxy_probe_interval": 10,
            "proxy_recover_successes": 2,
        },
    )
    agent.proxy_probe_interval = 0.05  # speed up test

    # Sequence: fail, ok (1/2), fail (reset!), ok (1/2), ok (2/2 -> switch!)
    outcomes = iter(
        [
            {"ok": False, "rtt_ms": 50.0, "error": "upstream dead"},
            {"ok": True, "rtt_ms": 20.0, "error": None},
            {"ok": False, "rtt_ms": 50.0, "error": "flaky"},
            {"ok": True, "rtt_ms": 18.0, "error": None},
            {"ok": True, "rtt_ms": 19.0, "error": None},
        ]
    )
    calls = 0

    async def fake_probe(use_proxy: bool, timeout: float = 4.0):
        nonlocal calls
        calls += 1
        return next(outcomes)

    orig_sleep = asyncio.sleep

    async def fast_sleep(_sec: float):
        await orig_sleep(0.01)

    class FakeWS:
        closed = False

        async def close(self, code: int = 1000, message: bytes = b""):
            self.closed = True

    monkeypatch.setattr(agent, "_probe_http_healthz", fake_probe)
    monkeypatch.setattr(asyncio, "sleep", fast_sleep)

    ws = FakeWS()
    switch_flag = [False]
    await agent._proxy_recovery_probe(ws, ("127.0.0.1", 7890), switch_flag)
    assert switch_flag[0] is True
    assert ws.closed is True
    assert calls == 5


@pytest.mark.asyncio
async def test_fs_hardening_streaming_patch_perms_and_search_denylist(tmp_path: Path) -> None:
    agent = _make_agent(
        tmp_path,
        extra={"denied_file_patterns": [".env*", "*.secret"]},
    )
    ws = tmp_path / "workspace"

    # Streaming fs_read on a multi-line file with max_bytes and range
    big = ws / "big.txt"
    big.write_text("\n".join(f"line-{i:04d}-" + ("x" * 100) for i in range(1, 501)) + "\n", encoding="utf-8")
    r_raw = await agent.handle_fs_read({"path": str(big), "max_bytes": 512})
    assert r_raw["ok"] is True
    assert "truncated" in r_raw["output"]

    r_rng = await agent.handle_fs_read({"path": str(big), "start_line": 10, "end_line": 12})
    assert r_rng["ok"] is True
    assert "10: line-0010-" in r_rng["output"]
    assert "12: line-0012-" in r_rng["output"]
    assert "13: line-0013-" not in r_rng["output"]

    # fs_patch preserves executable mode (+x)
    script = ws / "run.sh"
    script.write_text("#!/bin/bash\necho old\n", encoding="utf-8")
    os.chmod(script, 0o755)
    p_res = await agent.handle_fs_patch({"path": str(script), "old_text": "echo old", "new_text": "echo new"})
    assert p_res["ok"] is True
    assert stat.S_IMODE(script.stat().st_mode) == 0o755
    assert "echo new" in script.read_text(encoding="utf-8")

    # fs_search respects custom denied_file_patterns (*.secret)
    (ws / "visible.txt").write_text("FINDME_TOKEN_1\n", encoding="utf-8")
    (ws / "hidden.secret").write_text("FINDME_TOKEN_2\n", encoding="utf-8")
    s_res = await agent.handle_fs_search({"query": "FINDME_TOKEN", "path": str(ws)})
    assert s_res["ok"] is True
    assert "visible.txt" in s_res["output"]
    assert "hidden.secret" not in s_res["output"]


def test_cli_doctor_offline_json(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    cfg_path = tmp_path / "agent_config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "node_id": "cli-test",
                "hub_ws_url": "ws://127.0.0.1:9999/agent/ws",
                "agent_token": "tok_cli",
                "terminal_backend": "none",
                "allowed_roots": [str(ws)],
                "task_log_dir": str(tmp_path / "tasks"),
            }
        ),
        encoding="utf-8",
    )
    os.chmod(cfg_path, 0o600)
    cp = subprocess.run(
        [sys.executable, str(REPO_ROOT / "agent" / "mac_agent.py"), str(cfg_path), "--doctor", "--offline", "--json"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert cp.returncode == 0, cp.stderr
    data = json.loads(cp.stdout)
    assert data["node_id"] == "cli-test"
    assert data["overall"] == "ok"
    assert data["runtime"]["agent_version"] == mac_agent.AGENT_VERSION
