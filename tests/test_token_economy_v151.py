from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent"))
sys.path.insert(0, str(REPO_ROOT / "hub"))

import mac_agent  # type: ignore


def _make_agent(tmp_path: Path, presets: dict[str, str] | None = None) -> mac_agent.MacAgent:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    cfg = {
        "node_id": "eco-node",
        "hub_ws_url": "ws://127.0.0.1:1/agent/ws",
        "agent_token": "tok",
        "terminal_backend": "none",
        "default_cwd": str(ws),
        "allowed_roots": [str(ws)],
        "task_log_dir": str(tmp_path / "outside_tasks"),
        "presets": presets or {},
    }
    return mac_agent.MacAgent(cfg)


def test_clean_cli_output_strips_ansi_collapses_progress_and_folds_dups() -> None:
    raw = (
        "\x1b[32mPulling layer 1\x1b[0m\n"
        "Downloading 10%\rDownloading 50%\rDownloading 100%\n"
        + ("WARN: retrying\n" * 6)
        + "DONE\n"
    )
    cleaned = mac_agent._clean_cli_output(raw)
    assert "\x1b[" not in cleaned
    assert "Downloading 10%" not in cleaned
    assert "Downloading 100%" in cleaned
    assert "... (repeated 5 more times)" in cleaned
    assert cleaned.strip().endswith("DONE")


@pytest.mark.asyncio
async def test_exec_cli_oversized_spills_redacted_0600_and_allows_readonly_fs_read(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    assert agent.max_output_bytes == 8192

    # Generate >12KB output with a fake secret + clear head & tail markers
    py_script = (
        "print('HEAD_MARKER_001'); "
        "print('TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz1234'); "
        "[print(f'line_{i:04d} ' + 'x'*80) for i in range(200)]; "
        "print('TAIL_ERROR_999')"
    )
    res = await agent.handle_exec_cli({"command": f'{sys.executable} -c "{py_script}"', "max_bytes": 2048})
    assert res["ok"] is True
    out = res["output"]
    assert "HEAD_MARKER_001" in out
    assert "TAIL_ERROR_999" in out
    assert "[REDACTED_GITHUB_TOKEN]" in out
    assert "ghp_1234567890" not in out
    assert "full output (" in out and "saved to " in out

    # Extract spill path and verify 0600 perms + redacted content on disk
    spill_str = out.split("saved to ")[1].split(";")[0].strip()
    spill_path = Path(spill_str)
    assert spill_path.exists()
    assert stat.S_IMODE(spill_path.stat().st_mode) == 0o600
    disk_text = spill_path.read_text(encoding="utf-8")
    assert "ghp_1234567890" not in disk_text
    assert "TAIL_ERROR_999" in disk_text

    # fs_read and fs_search are allowed on spilled files even though task_log_dir is outside allowed_roots
    r_read = await agent.handle_fs_read({"path": str(spill_path), "start_line": 1, "end_line": 5})
    assert r_read["ok"] is True
    assert "HEAD_MARKER_001" in r_read["output"]

    r_search = await agent.handle_fs_search({"path": str(spill_path), "query": "TAIL_ERROR_999"})
    assert r_search["ok"] is True
    assert "TAIL_ERROR_999" in r_search["output"]

    # fs_write must still reject spilled output directory (strictly read-only outside allowed_roots)
    with pytest.raises(PermissionError):
        await agent.handle_fs_write({"path": str(spill_path), "content": "hacked"})


@pytest.mark.asyncio
async def test_exec_cli_grep_tail_lines_and_presets(tmp_path: Path) -> None:
    agent = _make_agent(
        tmp_path,
        presets={
            "quick_err": f'{sys.executable} -c "print(\'INFO ok\\nERROR boom1\\nINFO ok2\\nERROR boom2\')"',
        },
    )

    # Preset + grep + tail_lines
    r = await agent.handle_exec_cli({"preset": "quick_err", "grep": "ERROR", "tail_lines": 1})
    assert r["ok"] is True
    assert "preset=quick_err" in r["output"]
    assert "grep=2/4" in r["output"]
    assert "tail=1/2" in r["output"]
    assert "ERROR boom2" in r["output"]
    assert "ERROR boom1" not in r["output"]

    # Unknown preset returns helpful error
    r_bad = await agent.handle_exec_cli({"preset": "nonexistent"})
    assert r_bad["ok"] is False
    assert "quick_err" in r_bad["error"]


def test_hub_schema_slimming_profiles_and_sqlite_migration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1) Create a legacy v1.5.0 SQLite DB WITHOUT response_chars column
    db_file = tmp_path / "legacy_hub.db"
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
        """
    )
    conn.commit()
    conn.close()

    os.environ["HUB_DB_PATH"] = str(db_file)
    import hub_server  # type: ignore

    # 2) Schema size budget: slimmed 12-tool schema must be < 10,000 chars (~47%+ smaller than v1.5.0's 17,745 chars)
    schema_chars = len(json.dumps(hub_server.MCP_TOOLS, ensure_ascii=False))
    assert len(hub_server.MCP_TOOLS) == 12
    assert schema_chars < 10000, f"Schema too large: {schema_chars} chars"

    # 3) MCP_TOOL_PROFILE & MCP_DISABLED_TOOLS filtering
    monkeypatch.setattr(hub_server, "MCP_TOOL_PROFILE", "lean")
    monkeypatch.setattr(hub_server, "MCP_DISABLED_TOOLS", {"cluster_doctor"})
    active_names = {t["name"] for t in hub_server._active_mcp_tools()}
    assert "iterm_send" not in active_names
    assert "iterm_read" not in active_names
    assert "get_audit_logs" not in active_names
    assert "cluster_doctor" not in active_names
    assert "exec_cli" in active_names
    assert "run_pipeline" in active_names

    # 4) HubStore auto-migrates legacy audit_logs and records response_chars + 24h token telemetry
    st = hub_server.HubStore(db_file)
    st.write_audit_log("mac-mini", "exec_cli", {"command": "echo hi"}, True, 42, "A" * 10000)
    st.write_audit_log("mac-mini", "fs_read", {"path": "/tmp/a"}, True, 12, "B" * 400)

    metrics = st.get_status_metrics()
    s24 = metrics["stats_24h"]
    assert s24["total"] == 2
    assert s24["chars_24h"] == 10400
    assert s24["est_tokens_24h"] == 2600
    assert s24["large_calls_24h"] == 1

    rows = st.query_audit_logs(limit=5)
    assert rows[0]["response_chars"] == 400
    assert rows[1]["response_chars"] == 10000
    assert rows[1]["est_tokens"] == 2500


@pytest.mark.asyncio
async def test_task_manage_forwards_max_bytes_and_fs_read_default_16kb(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)

    # 1) fs_read default max_bytes matches Hub schema (8192)
    big_file = tmp_path / "ws" / "big.txt"
    big_file.write_text(("A" * 99 + "\n") * 250, encoding="utf-8")  # 25,000 bytes
    r_fs = await agent.handle_fs_read({"path": str(big_file)})
    assert r_fs["ok"] is True
    assert "truncated" in r_fs["output"]
    assert "next_start_line=" in r_fs["output"]
    assert len(r_fs["output"].encode("utf-8")) < 9000

    # 2) task_manage read/wait honors caller-provided max_bytes
    py_cmd = f'{sys.executable} -c "[print(f\'row_{{i:04d}} \' + \'z\'*80) for i in range(150)]"'
    r_bg = await agent.handle_exec_cli({"command": py_cmd, "background": True})
    assert r_bg["ok"] is True
    task_id = r_bg["output"].split("task_id=")[1].split()[0].strip()

    r_wait = await agent.handle_task_manage(
        {"action": "wait", "task_id": task_id, "wait_sec": 10, "max_bytes": 1024}
    )
    assert r_wait["ok"] is True
    assert len(r_wait["output"].encode("utf-8")) < 2500

    r_read_small = await agent.handle_task_manage(
        {"action": "read", "task_id": task_id, "offset": 0, "max_bytes": 1024}
    )
    r_read_large = await agent.handle_task_manage(
        {"action": "read", "task_id": task_id, "offset": 0, "max_bytes": 16384}
    )
    assert r_read_small["ok"] is True and r_read_large["ok"] is True
    assert len(r_read_small["output"]) < len(r_read_large["output"])
    assert len(r_read_large["output"]) > 10000


def test_clean_cli_output_long_line_truncation_and_timestamp_dedup() -> None:
    huge_line = "NetworkAgentInfo{" + ("x" * 2000) + "}"
    logcat_burst = "\n".join(
        [
            f"12-14 22:19:4{i}.123 10805 27091 I Finsky  : retry downloading metadata"
            for i in range(6)
        ]
    )
    cleaned = mac_agent._clean_cli_output(f"{huge_line}\n{logcat_burst}\nEND\n", max_line_chars=200)
    assert "[line truncated, total 2018 chars]" in cleaned
    assert "... (4 similar lines omitted)" in cleaned
    assert "22:19:40.123" in cleaned
    assert "22:19:45.123" in cleaned
    assert cleaned.strip().endswith("END")


def test_adb_helper_parsers_offline() -> None:
    import adb_helper  # type: ignore

    # 1) parse_connectivity_dump compacts huge NetworkAgentInfo lines
    sample_conn = (
        "  NetworkAgentInfo{network{132} handle{57034} ni{VPN CONNECTED extra: VPN:io.nekohasekai.sfa} "
        "Score(Policies : IS_VPN&IS_VALIDATED) lp{{InterfaceName: tun0 "
        "LinkAddresses: [ 172.19.0.1/30 ] DnsAddresses: [ /172.19.0.2 ] MTU: 1500}}}\n"
    )
    parsed_conn = adb_helper.parse_connectivity_dump(sample_conn)
    assert len(parsed_conn) == 1
    assert "net=132 iface=tun0" in parsed_conn[0]
    assert "VALIDATED" in parsed_conn[0]
    assert "172.19.0.1/30" in parsed_conn[0]

    # 2) parse_ui_xml extracts actionable nodes with center coords
    sample_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<hierarchy rotation="0">'
        '<node text="" content-desc="" clickable="false" bounds="[0,0][1080,2400]">'
        '<node text="Save" content-desc="" resource-id="com.app:id/btn_save" '
        'clickable="true" checkable="false" bounds="[100,200][300,400]" />'
        "</node></hierarchy>"
    )
    nodes = adb_helper.parse_ui_xml(sample_xml)
    assert len(nodes) == 1
    assert "(200,300)" in nodes[0]
    assert "[click]" in nodes[0]
    assert "text='Save'" in nodes[0]
    assert "id=btn_save" in nodes[0]

    # 3) filter_and_fold_logcat drops adbd/SmartPower noise and folds bursts
    sample_lc = "\n".join(
        [
            "12-14 22:14:31.250 12420 12420 I adbd    : logcat -d",
            "12-14 22:14:31.251  2399  2693 I SmartPower: idle->background",
            "12-14 22:14:32.001 10805 10805 E Finsky  : err code 503",
            "12-14 22:14:33.001 10805 10805 E Finsky  : err code 503",
            "12-14 22:14:34.001 10805 10805 E Finsky  : err code 503",
            "12-14 22:14:35.001 10805 10805 E Finsky  : err code 503",
            "12-14 22:14:36.001 10805 10805 E Finsky  : err code 503",
        ]
    )
    lc_out = adb_helper.filter_and_fold_logcat(sample_lc, lines=20)
    joined = "\n".join(lc_out)
    assert "adbd" not in joined
    assert "SmartPower" not in joined
    assert "3 similar logcat lines omitted" in joined

