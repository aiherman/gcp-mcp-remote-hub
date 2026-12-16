from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agent"))
sys.path.insert(0, str(ROOT / "hub"))

import mac_agent  # type: ignore


def _make_agent(tmp_path: Path) -> mac_agent.MacAgent:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = {
        "node_id": "test-node",
        "hub_ws_url": "wss://localhost:9999/agent/ws",
        "agent_token": "tok-test",
        "terminal_backend": "none",
        "default_cwd": str(ws),
        "allowed_roots": [str(ws)],
        "task_log_dir": str(tmp_path / "tasks"),
    }
    return mac_agent.MacAgent(cfg)


class _DummyWS:
    def __init__(self) -> None:
        self.closed = False
        self.sent: list[dict[str, Any]] = []

    async def send_json(self, data: dict[str, Any]) -> None:
        self.sent.append(data)


@pytest.mark.asyncio
async def test_agent_rpc_frame_emits_integer_timings_ms_without_mutating_result(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    agent._ssh_check_cache["nas-q4"] = {"ssh_rtt_ms": 12.6}

    ws = _DummyWS()
    await agent._handle_rpc_frame(
        ws,
        {
            "type": "rpc_request",
            "req_id": "req-1",
            "action": "exec_cli",
            "params": {"command": f'{sys.executable} -c "print(123)"'},
        },
    )
    assert len(ws.sent) == 1
    frame = ws.sent[0]
    assert frame["type"] == "rpc_response"
    assert frame["req_id"] == "req-1"
    assert "timings_ms" not in frame["result"]
    assert "_timings_ms" not in frame["result"]
    assert "timings_ms" in frame
    tm = frame["timings_ms"]
    assert isinstance(tm["agent_exec_ms"], int) and tm["agent_exec_ms"] >= 0
    assert isinstance(tm["sanitize_ms"], int) and tm["sanitize_ms"] >= 0
    assert isinstance(tm["agent_total_ms"], int) and tm["agent_total_ms"] >= 0
    assert "ssh_hop_ms" not in tm


def test_hub_store_migrates_timings_json_and_roundtrips(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy_timings.db"
    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        """
        CREATE TABLE audit_logs (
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
        INSERT INTO audit_logs (ts, ts_iso, node_id, tool_name, args_json, ok, duration_ms, output_preview)
        VALUES (1700000000, '2023-11-14T22:13:20Z', 'sg-dev', 'exec_cli', '{}', 1, 50, 'ok');
        """
    )
    conn.commit()
    conn.close()

    os.environ["HUB_DB_PATH"] = str(db_file)
    import hub_server  # type: ignore

    st = hub_server.HubStore(db_file)
    timings = {
        "hub_queue_ms": 1,
        "ws_rtt_ms": 180,
        "agent_exec_ms": 42,
        "ssh_hop_ms": 15,
        "sanitize_ms": 2,
    }
    st.write_audit_log("mac-mini", "exec_cli", {"command": "ls"}, True, 240, "file.txt", timings_ms=timings)

    rows = st.query_audit_logs(limit=5)
    assert len(rows) == 2
    assert rows[0]["timings_ms"] == timings
    assert rows[1]["timings_ms"] == {}
    assert "分段耗时" in hub_server.DASHBOARD_HTML


@pytest.mark.asyncio
async def test_hub_execute_tool_call_zero_overhead_normal_and_slow_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.environ["HUB_DB_PATH"] = str(tmp_path / "hub_slow.db")
    import hub_server  # type: ignore

    st = hub_server.HubStore(tmp_path / "hub_slow.db")
    monkeypatch.setattr(hub_server, "store", st)

    recorded: list[dict[str, Any]] = []

    def _capture_audit(
        node_id: str,
        tool_name: str,
        args: dict[str, Any],
        ok: bool,
        duration_ms: int,
        output_text: str,
        timings_ms: dict[str, int] | None = None,
    ) -> None:
        recorded.append(
            {
                "node_id": node_id,
                "tool_name": tool_name,
                "duration_ms": duration_ms,
                "timings_ms": timings_ms,
                "output_text": output_text,
            }
        )

    monkeypatch.setattr(hub_server, "_schedule_audit_log", _capture_audit)

    async def _fast_call_node(node_id: str, action: str, params: dict[str, Any], timeout: float = 45.0) -> dict[str, Any]:
        t = hub_server.time.monotonic()
        return {
            "ok": True,
            "output": "hello-world",
            "_agent_timings_ms": {"agent_exec_ms": 12, "sanitize_ms": 1, "agent_total_ms": 13},
            "_hub_rpc_timings": {"t_sent": t, "t_recv": t + 0.025},
        }

    monkeypatch.setattr(hub_server.registry, "call_node", _fast_call_node)
    monkeypatch.setattr(hub_server, "SLOW_CALL_THRESHOLD_MS", 3000)

    ok, text, unknown = await hub_server._execute_tool_call("exec_cli", {"node_id": "sg-dev", "command": "echo hi"})
    assert ok is True and unknown is False
    assert text == "hello-world"
    assert "[slow:" not in text
    assert recorded[-1]["timings_ms"]["agent_exec_ms"] == 12
    assert isinstance(recorded[-1]["timings_ms"]["ws_rtt_ms"], int)
    assert isinstance(recorded[-1]["timings_ms"]["hub_queue_ms"], int)
    assert isinstance(recorded[-1]["timings_ms"]["sanitize_ms"], int)

    async def _slow_call_node(node_id: str, action: str, params: dict[str, Any], timeout: float = 45.0) -> dict[str, Any]:
        t = hub_server.time.monotonic()
        await asyncio.sleep(0.06)
        return {
            "ok": True,
            "output": "slow-done",
            "_agent_timings_ms": {"agent_exec_ms": 50, "ssh_hop_ms": 18, "sanitize_ms": 2, "agent_total_ms": 52},
            "_hub_rpc_timings": {"t_sent": t, "t_recv": t + 0.06},
        }

    monkeypatch.setattr(hub_server.registry, "call_node", _slow_call_node)
    monkeypatch.setattr(hub_server, "SLOW_CALL_THRESHOLD_MS", 20)

    ok2, text2, _ = await hub_server._execute_tool_call("exec_cli", {"node_id": "mac-mini", "command": "sleep 1"})
    assert ok2 is True
    assert text2.startswith("slow-done\n[slow: total=")
    assert "exec=50ms" in text2
    assert "ssh=18ms" in text2
    assert "ws=" in text2
