from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent"))

import mac_agent  # noqa: E402


def _make_agent(tmp_path: Path) -> mac_agent.MacAgent:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    cfg = {
        "node_id": "test-node",
        "hub_ws_url": "ws://127.0.0.1:9999/agent/ws",
        "agent_token": "tok_test_123456",
        "terminal_backend": "none",
        "default_cwd": str(ws),
        "allowed_roots": [str(ws)],
        "task_log_dir": str(tmp_path / "tasks"),
        "task_stall_threshold_sec": 5,
        "max_output_bytes": 16384,
    }
    return mac_agent.MacAgent(cfg)


@pytest.mark.asyncio
async def test_disk_persistence_and_historical_reload(tmp_path: Path) -> None:
    tm = mac_agent.TaskManager(log_dir=tmp_path / "tasks")
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "for i in range(1, 21): print(f'line-{i}')",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    task = await tm.start(proc, "print 20 lines", "local", initial_wait=0.5)
    for _ in range(30):
        if not task.running:
            break
        await asyncio.sleep(0.1)
    assert not task.running
    assert task.exit_code == 0
    assert task.log_path.is_file()
    assert task.meta_path.is_file()

    # Recreate TaskManager to simulate agent restart
    tm2 = mac_agent.TaskManager(log_dir=tmp_path / "tasks")
    assert task.task_id in tm2.tasks
    out = await tm2.read_output(task.task_id, start_line=1, end_line=3)
    assert "L1: line-1" in out
    assert "L3: line-3" in out
    assert "L4:" not in out


@pytest.mark.asyncio
async def test_long_single_line_over_64kb_and_utf8_boundaries(tmp_path: Path) -> None:
    tm = mac_agent.TaskManager(log_dir=tmp_path / "tasks")
    # 90KB single line + Chinese multibyte chars spanning 8KB chunk boundaries
    script = (
        "import sys\n"
        "sys.stdout.write('A' * 90000 + '\\n')\n"
        "sys.stdout.write('中文测试边界' * 2000 + '\\n')\n"
        "sys.stdout.flush()\n"
    )
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        script,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    task = await tm.start(proc, "bigline", "local", initial_wait=0.2)
    res = await tm.wait_task(task.task_id, offset=0, wait_sec=10, max_bytes=8000)
    assert "phase=exited" in res
    assert "exit_code=0" in res
    # Head+Tail folding kicked in because delta > 8000
    assert "omitted" in res
    assert "中文测试边界" in res
    # Full log intact on disk
    full_txt = task.log_path.read_text(encoding="utf-8")
    assert "A" * 90000 in full_txt
    assert "中文测试边界" * 2000 in full_txt


@pytest.mark.asyncio
async def test_interactive_no_newline_prompt_and_stdin(tmp_path: Path) -> None:
    tm = mac_agent.TaskManager(log_dir=tmp_path / "tasks")
    script = (
        "import sys\n"
        "sys.stdout.write('Proceed? [y/N]: ')\n"
        "sys.stdout.flush()\n"
        "ans = sys.stdin.readline().strip()\n"
        "print(f'ANSWER={ans}')\n"
    )
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        script,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    task = await tm.start(proc, "prompt test", "local", initial_wait=0.2)
    # Wait for waiting_input_suspect (>2s idle on [y/N]: prompt)
    wait_res = await tm.wait_task(task.task_id, offset=0, wait_sec=6)
    assert "Proceed? [y/N]:" in wait_res
    # Wait until idle_sec >= 2.0 so compute_state classifies waiting_input_suspect
    while task.idle_sec < 2.1:
        await asyncio.sleep(0.1)
    state = await tm.compute_state(task, inspect_proc=False)
    assert state["phase"] == "waiting_input_suspect"
    assert "Proceed? [y/N]:" in state.get("partial_line", "")

    after_stdin = await tm.send_stdin(task.task_id, "y", press_enter=True)
    assert "ANSWER=y" in after_stdin
    for _ in range(20):
        if not task.running:
            break
        await asyncio.sleep(0.1)
    assert not task.running
    assert task.exit_code == 0


@pytest.mark.asyncio
async def test_drain_before_exit_zero_lost_lines(tmp_path: Path) -> None:
    tm = mac_agent.TaskManager(log_dir=tmp_path / "tasks")
    script = "for i in range(1, 501): print(f'row-{i:04d}')"
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        script,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    task = await tm.start(proc, "burst", "local", initial_wait=0.1)
    await tm.wait_task(task.task_id, offset=0, wait_sec=10)
    assert task.phase == "exited"
    assert task.total_lines == 500
    grep_first = await tm.read_output(task.task_id, grep="row-0001")
    grep_last = await tm.read_output(task.task_id, grep="row-0500")
    assert "L1: row-0001" in grep_first
    assert "L500: row-0500" in grep_last


@pytest.mark.asyncio
async def test_cursor_incremental_and_wait_until_regex(tmp_path: Path) -> None:
    tm = mac_agent.TaskManager(log_dir=tmp_path / "tasks")
    script = (
        "import time, sys\n"
        "print('STEP_1_INIT', flush=True)\n"
        "time.sleep(0.4)\n"
        "print('STEP_2_READY', flush=True)\n"
        "time.sleep(0.4)\n"
        "print('STEP_3_DONE', flush=True)\n"
    )
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        script,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    task = await tm.start(proc, "steps", "local", initial_wait=0.1)
    r1 = await tm.wait_task(task.task_id, offset=0, wait_sec=5, until_regex="STEP_2_READY")
    assert "wait=matched_regex" in r1
    assert "STEP_2_READY" in r1
    cur_off = task.total_bytes
    r2 = await tm.wait_task(task.task_id, offset=cur_off, wait_sec=5, until_regex="STEP_3_DONE")
    assert "STEP_3_DONE" in r2
    assert "STEP_1_INIT" not in r2


@pytest.mark.asyncio
async def test_kill_terminates_entire_process_group(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    pid_file = tmp_path / "workspace" / "child.pid"
    cmd = f"{sys.executable} -c \"import subprocess, time, pathlib; p = subprocess.Popen(['sleep', '60']); pathlib.Path('{pid_file}').write_text(str(p.pid)); time.sleep(60)\""
    proc = await agent._spawn_cli(cmd, "", "bash", None)
    task = await agent.tasks.start(proc, cmd, "local", initial_wait=0.5)
    for _ in range(30):
        if pid_file.is_file():
            break
        await asyncio.sleep(0.1)
    assert pid_file.is_file()
    child_pid = int(pid_file.read_text().strip())

    msg = await agent.tasks.kill(task.task_id)
    assert "Killed task" in msg
    await asyncio.sleep(0.3)
    # Child process in the same process group must be gone
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


@pytest.mark.asyncio
async def test_exec_cli_promote_on_timeout(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    cmd = f"{sys.executable} -c \"import time; print('EARLY_LINE', flush=True); time.sleep(2.5); print('LATE_LINE', flush=True)\""
    res = await agent.handle_exec_cli(
        {"command": cmd, "timeout": 1, "promote_on_timeout": True}
    )
    assert res["ok"] is True
    assert "promoted_to_background" in res["output"]
    assert "EARLY_LINE" in res["output"]
    # Extract task_id and wait from next_offset cursor until completion
    tasks = agent.tasks.list_tasks()
    assert len(tasks) == 1
    tid = tasks[0]["task_id"]
    cur_offset = tasks[0]["next_offset"]
    final = await agent.handle_task_manage(
        {"action": "wait", "task_id": tid, "offset": cur_offset, "wait_sec": 6, "until_regex": "LATE_LINE"}
    )
    assert final["ok"] is True
    assert "LATE_LINE" in final["output"]
    # Wait briefly for drain-to-exited
    done = await agent.handle_task_manage({"action": "wait", "task_id": tid, "offset": agent.tasks.get(tid).total_bytes, "wait_sec": 3})
    assert "phase=exited" in done["output"]
