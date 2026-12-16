from __future__ import annotations

import hashlib
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent"))

import mac_agent  # type: ignore


def _make_agent(tmp_path: Path) -> mac_agent.MacAgent:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    cfg = {
        "node_id": "test-node",
        "hub_ws_url": "ws://127.0.0.1:1/agent/ws",
        "agent_token": "tok",
        "terminal_backend": "none",
        "default_cwd": str(ws),
        "allowed_roots": [str(ws)],
        "task_log_dir": str(tmp_path / "tasks"),
    }
    return mac_agent.MacAgent(cfg)


@pytest.mark.asyncio
async def test_fs_read_batch_fair_budget_binary_and_large_skip(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    ws = tmp_path / "ws"

    small_a = ws / "a.txt"
    small_a.write_text("alpha\nbeta\n", encoding="utf-8")

    # Bigger file that benefits from unused budget rolled over from a.txt
    medium_b = ws / "b.txt"
    medium_b.write_text("B" * 2000 + "\n", encoding="utf-8")

    bin_file = ws / "bin.dat"
    bin_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")

    # Sparse >10MB file to test batch size guard without wasting disk space
    huge_file = ws / "huge.log"
    with open(huge_file, "wb") as f:
        f.seek(10 * 1024 * 1024 + 64)
        f.write(b"end\n")

    res = await agent.handle_fs_read(
        {
            "paths": [str(small_a), str(bin_file), str(huge_file), str(medium_b)],
            "max_bytes": 2400,
        }
    )
    assert res["ok"] is True
    out = res["output"]
    assert f"=== {small_a} ===" in out
    assert "alpha" in out
    assert "SKIPPED (binary_file)" in out
    assert "SKIPPED (file_too_large)" in out
    assert f"=== {medium_b} ===" in out
    # Because budget rolled over from a.txt + skipped files, most/all of b.txt should fit
    assert "B" * 1500 in out


@pytest.mark.asyncio
async def test_fs_read_outline_python_ast_fallback_and_multi_lang(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    ws = tmp_path / "ws"

    py_ok = ws / "sample.py"
    py_ok.write_text(
        "import os\n\n"
        "class Worker:\n"
        "    async def run(self, x: int) -> str:\n"
        "        return str(x)\n\n"
        "def helper(a, b=1):\n"
        "    return a + b\n",
        encoding="utf-8",
    )

    py_broken = ws / "broken.py"
    py_broken.write_text(
        "class Broken:\n"
        "    def ok_sig(self):\n"
        "        if True\n"  # syntax error
        "            pass\n",
        encoding="utf-8",
    )

    ts_file = ws / "app.ts"
    ts_file.write_text(
        "export interface Config { host: string }\n"
        "export async function startServer(cfg: Config) {\n"
        "  return cfg.host;\n"
        "}\n",
        encoding="utf-8",
    )

    go_file = ws / "main.go"
    go_file.write_text(
        "package main\n"
        "type Hub struct{}\n"
        "func (h *Hub) Serve() {}\n",
        encoding="utf-8",
    )

    md_file = ws / "doc.md"
    md_file.write_text("# Title\nIntro\n## Architecture\nDetails\n### Edge Cases\n", encoding="utf-8")

    r_py = await agent.handle_fs_read({"path": str(py_ok), "mode": "outline"})
    assert r_py["ok"] is True
    out_py = r_py["output"]
    assert "class Worker" in out_py
    assert "async def run(self, x)" in out_py
    assert "def helper(a, b)" in out_py

    r_broken = await agent.handle_fs_read({"path": str(py_broken), "mode": "outline"})
    assert r_broken["ok"] is True
    out_broken = r_broken["output"]
    assert "class Broken" in out_broken
    assert "def ok_sig" in out_broken

    r_batch = await agent.handle_fs_read(
        {"paths": [str(ts_file), str(go_file), str(md_file)], "mode": "outline"}
    )
    assert r_batch["ok"] is True
    out_batch = r_batch["output"]
    assert "export interface Config" in out_batch
    assert "export async function startServer" in out_batch
    assert "type Hub struct" in out_batch
    assert "func (h *Hub) Serve()" in out_batch
    assert "# Title" in out_batch
    assert "## Architecture" in out_batch


@pytest.mark.asyncio
async def test_fs_patch_2pc_atomic_multi_file_and_same_file_edits(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    ws = tmp_path / "ws"

    f1 = ws / "f1.txt"
    f2 = ws / "f2.txt"
    f1.write_text("line1\nline2\n", encoding="utf-8")
    f2.write_text("hello world\n", encoding="utf-8")

    # Failure in edit #2 must leave f1 untouched (2PC atomicity)
    r_fail = await agent.handle_fs_patch(
        {
            "edits": [
                {"path": str(f1), "old_text": "line1", "new_text": "LINE1"},
                {"path": str(f2), "old_text": "DOES_NOT_EXIST", "new_text": "X"},
            ]
        }
    )
    assert r_fail["ok"] is False
    assert "failed_edit_index=1" in r_fail["error"]
    assert f1.read_text(encoding="utf-8") == "line1\nline2\n"
    assert f2.read_text(encoding="utf-8") == "hello world\n"

    # Multiple sequential edits on the same file + another file succeed atomically
    res = await agent.handle_fs_patch(
        {
            "edits": [
                {"path": str(f1), "old_text": "line1", "new_text": "LINE1"},
                {"path": str(f1), "old_text": "line2", "new_text": "LINE2"},
                {"path": str(f2), "old_text": "world", "new_text": "v1.5"},
            ]
        }
    )
    assert res["ok"] is True
    assert "Patched 2 file(s) (3 replacement(s))" in res["output"]
    assert f1.read_text(encoding="utf-8") == "LINE1\nLINE2\n"
    assert f2.read_text(encoding="utf-8") == "hello v1.5\n"


@pytest.mark.asyncio
async def test_fs_patch_bom_crlf_mode_sha256_fuzzy_and_dry_run(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    ws = tmp_path / "ws"

    script = ws / "run.sh"
    raw = b"\xef\xbb\xbf#!/bin/sh\r\n    echo old\r\n    echo keep\r\n"
    script.write_bytes(raw)
    os.chmod(script, 0o755)

    good_sha = hashlib.sha256(raw).hexdigest()

    # Wrong expected_sha256 rejected before any write
    r_bad_sha = await agent.handle_fs_patch(
        {
            "path": str(script),
            "old_text": "echo old",
            "new_text": "echo new",
            "expected_sha256": "0" * 64,
        }
    )
    assert r_bad_sha["ok"] is False
    assert "SHA-256 mismatch" in r_bad_sha["error"]

    # dry_run returns unified diff without modifying disk
    r_dry = await agent.handle_fs_patch(
        {
            "path": str(script),
            "old_text": "  echo old  \n  echo keep",
            "new_text": "  echo updated\n  echo keep",
            "fuzzy_match": True,
            "dry_run": True,
            "expected_sha256": good_sha,
        }
    )
    assert r_dry["ok"] is True
    dry = r_dry["output"]
    assert "dry_run=true" in dry
    assert "-    echo old" in dry
    assert "+    echo updated" in dry
    assert script.read_bytes() == raw

    # Real fuzzy patch preserves BOM, CRLF, and +x executable bit
    r_applied = await agent.handle_fs_patch(
        {
            "path": str(script),
            "old_text": "  echo old  \n  echo keep",
            "new_text": "  echo updated\n  echo keep",
            "fuzzy_match": True,
            "expected_sha256": good_sha,
        }
    )
    assert r_applied["ok"] is True
    after = script.read_bytes()
    assert after == b"\xef\xbb\xbf#!/bin/sh\r\n    echo updated\r\n    echo keep\r\n"
    assert stat.S_IMODE(script.stat().st_mode) == 0o755


@pytest.mark.asyncio
async def test_fs_patch_checkpoint_and_verify_cmd_rollback(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    ws = tmp_path / "ws"

    # 1) Non-git checkpoint creates 0600 backup directory
    plain = ws / "plain.py"
    plain.write_text("VALUE = 1\n", encoding="utf-8")
    r_plain = await agent.handle_fs_patch(
        {
            "path": str(plain),
            "old_text": "VALUE = 1",
            "new_text": "VALUE = 2",
            "checkpoint": True,
            "verify_cmd": f"{sys.executable} -c \"import plain; assert plain.VALUE == 2\"",
            "verify_cwd": str(ws),
        }
    )
    assert r_plain["ok"] is True
    res_plain = r_plain["output"]
    assert "checkpoint=dir:" in res_plain
    assert "verify_exit_code=0" in res_plain
    assert plain.read_text(encoding="utf-8") == "VALUE = 2\n"

    # Verify backup file has 0600 permissions
    cp_dir = Path(res_plain.split("checkpoint=dir:")[1].split(")")[0].split()[0].strip())
    assert cp_dir.exists()
    backup_files = [p for p in cp_dir.iterdir() if p.is_file()]
    assert backup_files
    assert stat.S_IMODE(backup_files[0].stat().st_mode) == 0o600

    # 2) verify_cmd failure triggers automatic rollback
    r_fail = await agent.handle_fs_patch(
        {
            "path": str(plain),
            "old_text": "VALUE = 2",
            "new_text": "VALUE = 999",
            "verify_cmd": f"{sys.executable} -c \"import plain; assert plain.VALUE == 2\"",
            "verify_cwd": str(ws),
        }
    )
    assert r_fail["ok"] is False
    fail_msg = r_fail.get("error") or r_fail.get("output") or ""
    assert "rolled_back=true" in fail_msg
    assert "verify_exit_code=" in fail_msg
    assert plain.read_text(encoding="utf-8") == "VALUE = 2\n"

    # 3) verify_cmd timeout triggers automatic rollback
    r_to = await agent.handle_fs_patch(
        {
            "path": str(plain),
            "old_text": "VALUE = 2",
            "new_text": "VALUE = 3",
            "verify_cmd": f"{sys.executable} -c \"import time; time.sleep(5)\"",
            "verify_cwd": str(ws),
            "verify_timeout": 1,
        }
    )
    assert r_to["ok"] is False
    to_msg = r_to.get("error") or r_to.get("output") or ""
    assert "rolled_back=true" in to_msg
    assert "TIMEOUT" in to_msg or "timed out" in to_msg.lower()
    assert plain.read_text(encoding="utf-8") == "VALUE = 2\n"

    # 4) Git repo checkpoint uses git stash create / git-head
    repo = ws / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
    gfile = repo / "app.py"
    gfile.write_text("X = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    r_git = await agent.handle_fs_patch(
        {
            "path": str(gfile),
            "old_text": "X = 1",
            "new_text": "X = 2",
            "checkpoint": True,
        }
    )
    assert r_git["ok"] is True
    assert "checkpoint=git" in r_git["output"]
    assert gfile.read_text(encoding="utf-8") == "X = 2\n"


@pytest.mark.asyncio
async def test_fs_read_default_window_and_cursor_hints(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    ws = tmp_path / "ws"
    f = ws / "many_lines.txt"
    f.write_text("".join(f"row-{i}\n" for i in range(1, 201)), encoding="utf-8")

    # Single-file un-ranged read defaults to lines 1-120 with total_lines and next_start_line
    r1 = await agent.handle_fs_read({"path": str(f)})
    assert r1["ok"] is True
    assert "lines 1-120 of 200" in r1["output"]
    assert "1: row-1" in r1["output"]
    assert "120: row-120" in r1["output"]
    assert "121: row-121" not in r1["output"]
    assert "next_start_line=121" in r1["output"]

    # Batch un-ranged read defaults to lines 1-60
    r_batch = await agent.handle_fs_read({"paths": [str(f)]})
    assert r_batch["ok"] is True
    assert "lines 1-60 of 200" in r_batch["output"]
    assert "next_start_line=61" in r_batch["output"]


@pytest.mark.asyncio
async def test_fs_patch_start_end_line_anchoring(tmp_path: Path) -> None:
    agent = _make_agent(tmp_path)
    ws = tmp_path / "ws"
    dup = ws / "dup.py"
    dup.write_text(
        "def f1():\n    val = 1\n    return val\n\ndef f2():\n    val = 1\n    return val\n",
        encoding="utf-8",
    )

    # Without line anchoring, duplicate old_text fails
    r_ambig = await agent.handle_fs_patch({"path": str(dup), "old_text": "val = 1", "new_text": "val = 2"})
    assert r_ambig["ok"] is False
    assert "matched 2 times" in r_ambig["error"]

    # Invalid range rejected before modifying
    r_bad_rng = await agent.handle_fs_patch(
        {"path": str(dup), "old_text": "val = 1", "new_text": "val = 2", "start_line": 5, "end_line": 2}
    )
    assert r_bad_rng["ok"] is False
    assert "end_line (2) must be >= start_line (5)" in r_bad_rng["error"]

    # Anchor strictly to lines 5-7 (f2 only)
    r_f2 = await agent.handle_fs_patch(
        {"path": str(dup), "old_text": "val = 1", "new_text": "val = 2", "start_line": 5, "end_line": 7}
    )
    assert r_f2["ok"] is True
    txt = dup.read_text(encoding="utf-8")
    assert "def f1():\n    val = 1\n" in txt
    assert "def f2():\n    val = 2\n" in txt

    # Multi-edit with fuzzy_match + start_line/end_line
    r_multi = await agent.handle_fs_patch(
        {
            "edits": [
                {
                    "path": str(dup),
                    "old_text": "val = 1",
                    "new_text": "val = 10",
                    "start_line": 1,
                    "end_line": 3,
                }
            ],
            "fuzzy_match": True,
        }
    )
    assert r_multi["ok"] is True
    assert "def f1():\n    val = 10\n" in dup.read_text(encoding="utf-8")
