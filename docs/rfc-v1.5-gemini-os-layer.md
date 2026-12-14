# RFC: GCP MCP Remote Hub v1.5 升级设计 —— 面向 Gemini Web 的远程操作系统层

- **状态**: Draft / Proposed
- **目标版本**: Hub `v1.5.0` / Agent `v2.4.0`（当前基线：Hub `v1.4.0` / Agent `v2.3.0`）
- **日期**: 2026-12-13

## 1. 背景与核心愿景

`gcp-mcp-remote-hub` 已在 v1.4.0 / v2.3.0 阶段跑通了高可用出站 WSS 隧道、7 层全链路体检（`cluster_doctor`）、落盘流式后台任务（`TaskManager`）以及安全文件操作（`fs_read` / `fs_write` / `fs_search` / `fs_patch`）。

本轮升级的北极星目标（North Star）是：**把个人设备集群打造成对云端 Gemini Web 最友好的远程操作系统层，让远端 Gemini Web 如同在本地运行一样自然高效**。

在架构定位上，**Gemini Web 既当“总指挥”（跨节点并发调度与全局观测），也亲自下场当“一线工兵”（直接读代码、改多文件、跑构建、查日志、调试与验收）**，而非依赖外部本地 CLI Agent 作为强制中间层。

针对云端 Turn-based MCP 调用的物理约束（网络 RTT 轮次损耗、上下文 Token 预算、无状态 Shell 摩擦、多模态与局域网盲区），本设计吸收了现代客户端-服务端终端复用器（如 Superlogical Rex）在可编程原语、原子提交、状态协议与安全恢复上的精华，并针对 MCP 协议做了深度重构。

---

## 2. 工具演进原则：严格控制 MCP Tool 数量不膨胀

过多的 MCP 工具会持续占用上下文窗口并降低模型选工具的准确率。本升级遵循以下拆分边界：

- **同节点、同文本模态、仅提升吞吐或减少轮次** → **作为可选参数扩展进现有工具**（保证 100% 向后兼容）。
- **涉及跨双节点编排或引入全新数据模态（如浏览器截图）** → **才单开新工具**。

按此原则，**v1.5 保持 0 新增工具（维持 11 个）**，远期 v1.6/v1.7 最多收敛至 **13 个**：

| 工具 | 归属阶段 | 演进策略 | 核心能力变化 |
| :--- | :--- | :--- | :--- |
| `list_nodes` | **v1.5** | 扩展参数 | 新增 `detail="pulse"`，`node_id`、`include_git`、`include_ports`，实现开局 1 跳全局环境感知 |
| `fs_read` | **v1.5** | 扩展参数 | 新增 `paths` 批量读（共享字节预算）与 `mode="outline"` 零依赖代码骨架大纲 |
| `fs_patch` | **v1.5** | 扩展参数 | 新增 `edits` 多文件原子提交（全量校验/失败回滚）、`checkpoint` 变更前快照与 `dry_run` |
| `iterm_send` | **v1.5** | 扩展参数 | 新增 `paste_mode`（Bracketed Paste 原子提交）与 `wait_sec`/`until_regex` 1 跳发收闭环 |
| `iterm_read` | **v1.5** | 扩展参数 | 新增 `strip_ansi`、`trim` 去噪，为后续 OSC 7501 状态字段预留返回位 |
| `exec_cli` | **v1.5.x** | 扩展参数 | 规划增加可选 `session_id`（粘性工作会话）与 `strip_ansi`/`compact_output` 输出折叠 |
| `task_manage` | **v1.6** | 协议增强 | Agent 侧旁路解析 OSC 7501，将启发式 `waiting_input_suspect` 升级为确定性 `blocked` |
| `fs_search` / `fs_write` / `cluster_doctor` / `get_audit_logs` | 保持 | 维持克制 | 职责清晰，维持现状（`fs_write` 可按需对齐 `checkpoint`） |
| `web_preview` *(新)* | **v1.6** | 新增工具 #1 | 面向本地 Web 服务的轻量无头截图 + Console/Network 报错抓取，补齐多模态验收闭环 |
| `node_transfer` *(新)* | **v1.7** | 新增工具 #2 | 跨双节点原子文件/目录流式传输（借鉴 `rex cp`），补齐跨机产物搬运 |

> **MCP Schema 设计约定**：避免使用深层嵌套的 `oneOf`/`anyOf` 联合类型；互斥参数（如 `path` vs `paths`、`path` vs `edits`）统一采用扁平可选字段 + 清晰 `description` + 服务端强校验，确保云端大模型参数填充准确率。

---

## 3. v1.5 核心功能详细设计（Hub v1.5.0 / Agent v2.4.0）

### 3.1 `list_nodes`：1 跳环境脉冲（`detail="pulse"`）

**痛点**：远端 Gemini Web 每次开新对话都要连续执行 `list_nodes` → `exec_cli(ls / git status)` → `task_manage(list)` 探路，消耗 3~5 个 RTT 轮次。

#### MCP JSON Schema
```json
{
  "name": "list_nodes",
  "description": "List registered personal machines, status, version, RTT, and SSH targets. Set detail='pulse' for a 1-hop ambient workspace snapshot (active tasks, tmux sessions, git repo status, and optional listening ports).",
  "inputSchema": {
    "type": "object",
    "properties": {
      "detail": {
        "type": "string",
        "enum": ["basic", "pulse"],
        "default": "basic",
        "description": "'basic' returns registry/telemetry only; 'pulse' queries online nodes in parallel for live workspace state."
      },
      "node_id": {
        "type": "string",
        "description": "Optional single node_id to inspect (recommended with detail='pulse' to minimize latency and tokens)."
      },
      "include_git": {
        "type": "boolean",
        "default": true,
        "description": "When detail='pulse', include git branch and dirty file count for repos under allowed_roots."
      },
      "include_ports": {
        "type": "boolean",
        "default": false,
        "description": "When detail='pulse', include listening TCP ports (off by default to keep pulse fast)."
      }
    }
  }
}
```

#### 实现要点
- **Hub 侧（`hub/hub_server.py`）**：`detail="pulse"` 时通过 `asyncio.gather` 并发向目标在线节点下发新 RPC `node_pulse`（单节点超时 `3.0s`）。旧版 Agent（`< 2.4.0`）或超时节点自动降级为 `pulse: null` 并附带 `pulse_warning`，不阻塞其他节点返回。
- **Agent 侧（`agent/mac_agent.py`）**：新增 `MacAgent._handle_node_pulse`，各子采集器彼此独立捕获异常：
  - `tasks`：直接读取 `TaskManager` 内存摘要（`< 5ms`）。
  - `tmux_sessions`：调用 `tmux list-sessions -F "#{session_name}|#{session_windows}|#{session_attached}"`（未安装或无会话时返回 `[]`）。
  - `git_repos`（`include_git=true`）：仅扫描 `allowed_roots` 下深度 1~2 层的 `.git` 目录，并发执行 `git -C <repo> status --porcelain=v1 -b`（单仓库 `1.5s` 超时 + 5s 内存 TTL 缓存），输出 `{path, branch, dirty_count, ahead, behind}`。
  - `listening_ports`（`include_ports=true`）：Linux 走 `ss -tlnp`，macOS 走 `lsof -iTCP -sTCP:LISTEN -nP`，仅提取端口与进程名。

---

### 3.2 `fs_read`：批量读取（`paths`）与零依赖代码骨架大纲（`mode="outline"`）

**痛点**：跨多文件排查或修改时逐个 `fs_read` 轮次过多；阅读大文件时直接拉全文浪费大量上下文 Token。

#### MCP JSON Schema
```json
{
  "name": "fs_read",
  "description": "Read one or multiple UTF-8 files within allowed_roots (OOM-safe, secret-redacted). Pass either 'path' (single file) or 'paths' (batch up to 15 files). Use mode='outline' to return only class/function signatures and line numbers.",
  "inputSchema": {
    "type": "object",
    "required": ["node_id"],
    "properties": {
      "node_id": {
        "type": "string",
        "description": "Target device ID."
      },
      "path": {
        "type": "string",
        "description": "Single file path (absolute or ~-prefixed). Mutually exclusive with 'paths'."
      },
      "start_line": {
        "type": "integer",
        "minimum": 1,
        "description": "Optional 1-indexed inclusive start line (single-file mode)."
      },
      "end_line": {
        "type": "integer",
        "minimum": 1,
        "description": "Optional 1-indexed inclusive end line (single-file mode)."
      },
      "paths": {
        "type": "array",
        "maxItems": 15,
        "description": "Batch read specification. Mutually exclusive with 'path'.",
        "items": {
          "type": "object",
          "required": ["path"],
          "properties": {
            "path": { "type": "string" },
            "start_line": { "type": "integer", "minimum": 1 },
            "end_line": { "type": "integer", "minimum": 1 }
          }
        }
      },
      "mode": {
        "type": "string",
        "enum": ["content", "outline"],
        "default": "content",
        "description": "'content' returns raw text; 'outline' returns structural symbols (classes/functions/headings) with line ranges."
      },
      "max_bytes": {
        "type": "integer",
        "default": 32768,
        "minimum": 1,
        "maximum": 131072,
        "description": "Total UTF-8 byte budget across the entire response (shared across all files in batch mode)."
      }
    }
  }
}
```

#### 实现要点
- **参数互斥与逐项安全闸门**：校验 `bool(path) ^ bool(paths)`；批量模式下每一项独立执行 `allowed_roots` + `denied_file_patterns`（`.env*`、`*.key`、`*.pem` 等）校验；单文件越权或不存在仅在对应项返回 `error`，不中断同批合法文件。
- **共享字节预算**：在批量读取循环中扣减 `remaining_bytes`，每项均经过 `redact_secrets()` 脱敏；预算耗尽后，剩余项标记 `truncated: true, reason: "budget_exceeded"`。
- **零外部依赖 `outline` 提取器**：
  - Python (`.py`)：使用标准库 `ast.parse()` 提取 `ClassDef`、`FunctionDef`、`AsyncFunctionDef` 的 `name`、`lineno`、`end_lineno` 与签名（遇到 `SyntaxError` 自动降级到正则）。
  - JS/TS/Go/Rust/Shell/Markdown：使用预编译轻量正则提取顶层函数、类、结构体与标题行号，零第三方依赖，适配 Linux / macOS / Docker 全节点。

---

### 3.3 `fs_patch`：多文件原子修改（`edits`）与变更前快照（`checkpoint`）

**痛点**：一个特性往往横跨 3~5 个文件，逐文件 `fs_patch` 不仅轮次多，而且中途某个文件匹配失败会导致仓库处于“改了一半”的脏状态。

#### MCP JSON Schema
```json
{
  "name": "fs_patch",
  "description": "Apply atomic, permission-preserving search-and-replace patches within allowed_roots and return unified diffs. Pass either single-file (path/old_text/new_text) or multi-file 'edits' (all-or-nothing validation and rollback).",
  "inputSchema": {
    "type": "object",
    "required": ["node_id"],
    "properties": {
      "node_id": {
        "type": "string",
        "description": "Target device ID."
      },
      "path": {
        "type": "string",
        "description": "Single file path. Mutually exclusive with 'edits'."
      },
      "old_text": {
        "type": "string",
        "description": "Exact existing text block to replace (single-file mode)."
      },
      "new_text": {
        "type": "string",
        "description": "Replacement text block (single-file mode)."
      },
      "replace_all": {
        "type": "boolean",
        "default": false,
        "description": "Replace all occurrences (single-file mode)."
      },
      "edits": {
        "type": "array",
        "maxItems": 20,
        "description": "Multi-file atomic patch list. Applied sequentially in memory first; if any edit fails, zero files are modified.",
        "items": {
          "type": "object",
          "required": ["path", "old_text", "new_text"],
          "properties": {
            "path": { "type": "string" },
            "old_text": { "type": "string" },
            "new_text": { "type": "string" },
            "replace_all": { "type": "boolean", "default": false }
          }
        }
      },
      "checkpoint": {
        "type": "boolean",
        "default": false,
        "description": "If true, snapshot pre-edit state before writing and return a checkpoint_ref for instant rollback."
      },
      "dry_run": {
        "type": "boolean",
        "default": false,
        "description": "If true, validate all matches and return unified diffs without writing to disk."
      }
    }
  }
}
```

#### 实现要点
- **两阶段原子提交（2-Phase Commit）**：
  1. **Phase 1（内存预演）**：校验全部路径权限，按规范化文件路径归组（支持同文件多处顺序替换），校验每条 `old_text` 唯一匹配（除非 `replace_all=true`）。任一条失败立刻中止并返回 `failed_edit_index`，**磁盘零改动**。
  2. **Phase 2（Checkpoint + 原子落盘）**：
     - `dry_run=true` 时直接返回各文件 unified diff。
     - `checkpoint=true` 时：若目标文件位于 Git 仓库，调用 `git -C <repo> stash create` 生成悬空 commit SHA（**不改动工作区、不污染 stash 栈**），返回 `checkpoint_ref: "git:<sha>"`；非 Git 文件则复制原字节至 `<task_log_dir>/checkpoints/<uuid>/`（权限 `0600`）。
     - 落盘沿用 `tempfile` + `os.chmod`（保留原权限位）+ `os.replace`；若中途发生 `OSError`，立即用内存备份字节回滚已写入文件。

---

### 3.4 `iterm_send` & `iterm_read`：Bracketed Paste 原子提交 + 1 跳发收闭环

**痛点**：现有 `iterm_send` 仅发送不回读，常规流程需 `iterm_read` → `iterm_send` → `iterm_read` 走 3 跳；同时向 TUI / 交互式 CLI 发送多行文本时容易被拆行或吞掉回车。

#### MCP JSON Schema（`iterm_send`）
```json
{
  "name": "iterm_send",
  "description": "Send text or a control character to a persistent tmux/iTerm2 session. Supports Bracketed Paste for multi-line/TUI inputs and optional wait_sec to block and return the updated screen snapshot in a single round-trip.",
  "inputSchema": {
    "type": "object",
    "required": ["node_id"],
    "properties": {
      "node_id": {
        "type": "string",
        "description": "Target device ID."
      },
      "session_name": {
        "type": "string",
        "description": "Named session/tab (created if missing; defaults to 'mcp')."
      },
      "command": {
        "type": "string",
        "description": "Text or shell command to type. Do not pass together with control_char."
      },
      "control_char": {
        "type": "string",
        "description": "Optional single control letter (e.g. 'c' for Ctrl+C, 'd' for Ctrl+D, 'z' for Ctrl+Z)."
      },
      "press_enter": {
        "type": "boolean",
        "default": true,
        "description": "Append Enter after command."
      },
      "paste_mode": {
        "type": "string",
        "enum": ["auto", "bracketed", "raw"],
        "default": "auto",
        "description": "'auto' uses Bracketed Paste when command is multi-line or >200 chars; 'bracketed' forces it; 'raw' sends literal keys."
      },
      "wait_sec": {
        "type": "integer",
        "default": 0,
        "minimum": 0,
        "maximum": 45,
        "description": "If >0, wait up to N seconds for until_regex or output settle, then return trailing screen lines in the same call."
      },
      "until_regex": {
        "type": "string",
        "description": "Optional regex that wakes wait_sec immediately when matched in updated pane output."
      },
      "tail_lines": {
        "type": "integer",
        "default": 60,
        "minimum": 1,
        "maximum": 300,
        "description": "Number of trailing lines to return when wait_sec > 0."
      },
      "strip_ansi": {
        "type": "boolean",
        "default": true,
        "description": "Strip ANSI escape sequences and trim trailing blank lines from the returned snapshot."
      }
    }
  }
}
```

#### 实现要点
- **`TmuxController`（Linux / macOS tmux）**：
  - `bracketed` 模式：通过 stdin 将 UTF-8 文本写入独立缓冲 `tmux load-buffer -b mcp_paste -`（规避所有 Shell 引号转义问题），再执行 `tmux paste-buffer -p -d -b mcp_paste -t <session>`（`-p` 会按目标窗格是否启用 bracketed paste 自动包裹 `\e[200~...\e[201~`，`-d` 粘贴后自动清理缓冲）；若 `press_enter=true`，等待 `40ms` 后再发 `tmux send-keys -t <session> Enter`。
- **`ITermController`（macOS iTerm2）**：先发送文本（`newline NO`），延迟 `40ms` 后再单独发 `\r`，避免长粘贴吞回车。
- **1 跳等待循环（`wait_sec > 0`）**：
  - 发送前先采样屏幕 `baseline_hash`；发送后每 `300ms` 轮询 `capture-pane -p -S -<tail_lines>`（不带 `-e` 原生去 ANSI）。
  - 唤醒条件：`until_regex` 命中（`regex_matched`）、屏幕相对基线发生变化且静默 `1.2s`（`settled`）、或到达 `wait_sec` 上限（`timeout`）。
  - 返回前统一执行 `redact_secrets()` 与尾部空行裁剪。
- **`iterm_read` 同步扩展**：新增 `strip_ansi: bool = true` 与 `trim: bool = true`。

---

## 4. 代码改动清单与测试计划

### 4.1 文件改动映射
1. **`hub/hub_server.py`**
   - 升级 `HUB_VERSION = "1.5.0"`、`EXPECTED_AGENT_VERSION = "2.4.0"`。
   - 更新 `list_nodes`、`fs_read`、`fs_patch`、`iterm_send`、`iterm_read` 的 MCP Tool Schema 定义。
   - 实现 `list_nodes(detail="pulse")` 并发扇出与旧版 Agent 优雅降级逻辑。
   - 针对旧版 Agent（`< 2.4.0`）调用 v1.5 新增参数（`paths` / `edits` / `wait_sec > 0`）时，返回明确错误提示 `AGENT_UPGRADE_REQUIRED`。
2. **`agent/mac_agent.py`**
   - 升级 `AGENT_VERSION = "2.4.0"`。
   - `MacAgent` 新增 `node_pulse` RPC 处理及子采集器（含 5s Git 状态缓存）。
   - 重构 `fs_read` 支持批量读取、共享字节预算与 `outline` 符号提取。
   - 重构 `fs_patch` 实现 2-Phase Commit、多文件原子回滚、`dry_run` 与 `checkpoint`。
   - 增强 `TmuxController` / `ITermController` 支持 `paste_mode`、`wait_sec` / `until_regex` 及 `strip_ansi`。
3. **`tests/`**
   - 新增/扩展单测与集成测试：
     - `test_hub_integration.py`：`list_nodes(detail="pulse")` 并发收集与旧版本降级、`AGENT_UPGRADE_REQUIRED` 保护。
     - `test_fs_v15.py`：`fs_read` 批量读共享预算、越权单条隔离、Python AST & 正则 `outline`；`fs_patch` 2-Phase Commit 失败零落盘、`dry_run`、`git stash create` checkpoint。
     - `test_terminal_v15.py`：`TmuxController` Bracketed Paste、`wait_sec` settle / `until_regex` / timeout 三种唤醒路径与 ANSI 清理。

### 4.2 安全边界与非目标（Non-Goals）
- **保持超时余量**：Hub 侧 `WS_READ_TIMEOUT=90` 显著大于 `iterm_send` 的 `wait_sec` 上限（`45s`），不触发假超时断链。
- **不放弃 `TaskManager` 磁盘流式日志**：非交互式长任务继续走 `TaskManager` 落盘日志与 `promote_on_timeout`，保护低内存云节点（如 `MemoryMax=2.5G`）不发生 OOM；`iterm_send` 仅服务交互式/TUI 场景，两者互补。
- **不自建 Web 终端 UI**：保持 Hub 轻量单进程 + SQLite 定位。
- **滚动升级顺序**：先在测试环境与云端开发节点验证 `pytest` + `deploy/upgrade_verify.py --check-only`，再滚动升级 Hub 与各个人节点。

---

## 5. 后续路线图（v1.6 / v1.7 预览）

- **v1.6（状态协议 + 多模态闭环）**：
  - `mac_agent.py` 旁路解析开放协议 **OSC 7501**，将 `task_manage` 启发式阻塞升级为确定性 `blocked` 状态并聚合到 Hub。
  - 新增 `web_preview` 工具：面向本地 Web 服务的轻量无头截图 + Console/Network 报错抓取（需严格限制单次运行内存以适配低配云节点）。
  - `exec_cli` 补充可选 `session_id`（粘性工作会话）与 `compact_output` 进度条折叠。
- **v1.7（跨机传输 + 韧性自愈）**：
  - 新增 `node_transfer` 工具：跨双节点原子 tar 流传输。
  - `resume_trust` 白名单恢复机制（落盘前强制脱敏 + 防日志注入校验）。
  - Hub 暴露 `/llms.txt` 动态能力清单，减少外部 Agent 提示词漂移。
