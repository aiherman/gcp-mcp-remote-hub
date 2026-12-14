from __future__ import annotations

import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent"))

import mac_agent  # type: ignore


def test_strip_ansi_and_clean_screen() -> None:
    raw = "\x1b[32mOK\x1b[0m\r\n\x1b]0;window title\x07line2   \r\n\n\n\n"
    assert mac_agent._strip_ansi(raw) == "OK\r\nline2   \r\n\n\n\n"
    cleaned = mac_agent._clean_screen(raw, 20, strip_ansi=True, trim=True)
    assert cleaned == "OK\nline2"


@pytest.mark.asyncio
@pytest.mark.skipif(shutil.which("tmux") is None, reason="tmux not installed")
async def test_tmux_bracketed_paste_wait_sec_until_regex_and_strip_ansi(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cfg = {
        "node_id": "tmux-test-node",
        "hub_ws_url": "ws://127.0.0.1:1/agent/ws",
        "agent_token": "tok",
        "terminal_backend": "tmux",
        "default_cwd": str(ws),
        "allowed_roots": [str(ws)],
        "task_log_dir": str(tmp_path / "tasks"),
    }
    agent = mac_agent.MacAgent(cfg)
    sess = f"mcp_t_{uuid.uuid4().hex[:8]}"

    try:
        # 1) Bracketed paste with special quotes + wait_sec + until_regex
        marker = f"M_{uuid.uuid4().hex[:6]}"
        r_regex = await agent.handle_iterm_send(
            {
                "session_name": sess,
                "command": f"printf '\\033[32m{marker}\\033[0m\\n'",
                "paste_mode": "bracketed",
                "wait_sec": 6,
                "until_regex": marker,
                "tail_lines": 20,
                "strip_ansi": True,
            }
        )
        assert r_regex["ok"] is True
        res_regex = r_regex["output"]
        assert "wait=regex_matched" in res_regex
        assert marker in res_regex
        assert "\x1b[" not in res_regex

        # 2) Settled wait without regex (command prints and shell settles)
        marker2 = f"S_{uuid.uuid4().hex[:6]}"
        r_settled = await agent.handle_iterm_send(
            {
                "session_name": sess,
                "command": f"echo '{marker2}'",
                "paste_mode": "auto",
                "wait_sec": 5,
                "tail_lines": 20,
            }
        )
        assert r_settled["ok"] is True
        res_settled = r_settled["output"]
        assert "wait=settled" in res_settled
        assert marker2 in res_settled

        # 3) Timeout wait when regex never appears
        r_timeout = await agent.handle_iterm_send(
            {
                "session_name": sess,
                "command": "echo 'still_here'",
                "wait_sec": 1,
                "until_regex": "NEVER_MATCH_99999",
                "tail_lines": 15,
            }
        )
        assert r_timeout["ok"] is True
        assert "wait=timeout" in r_timeout["output"]

        # 4) handle_iterm_read strips ANSI and trims trailing blank lines
        r_screen = await agent.handle_iterm_read(
            {"session_name": sess, "lines": 40, "strip_ansi": True, "trim": True}
        )
        assert r_screen["ok"] is True
        screen = r_screen["output"]
        assert marker in screen
        assert marker2 in screen
        assert "\x1b[" not in screen
    finally:
        subprocess.run(["tmux", "kill-session", "-t", sess], capture_output=True)
