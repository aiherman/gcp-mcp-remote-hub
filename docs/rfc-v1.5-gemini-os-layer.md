# RFC: GCP MCP Remote Hub v1.5 升级设计 —— 面向 Gemini Web 的远程操作系统层

- **状态**: Draft / Proposed（Rev 2 — 结合 `gemini-local-master-hub` 实战设计优化）
- **目标版本**: Hub `v1.5.0` / Agent `v2.4.0`（当前基线：Hub `v1.4.0` / Agent `v2.3.0`）
- **日期**: 2026-12-13

## 1. 背景与核心愿景

`gcp-mcp-remote-hub` 已在 v1.4.0 / v2.3.0 阶段跑通了高可用出站 WSS 隧道、7 层全链路体检（`cluster_doctor`）、落盘流式后台任务（`TaskManager`）以及安全文件操作（`fs_read` / `fs_write` / `fs_search` / `fs_patch`）。

本轮升级的北极星目标（North Star）是：**把个人设备集群打造成对云端 Gemini Web 最友好的远程操作系统层，让远端 Gemini Web 如同在本地运行一样自然高效**。

在架构定位上，**Gemini Web 既当“总指挥”（跨节点并发调度与全局观测），也亲自下场当“一线工兵”（直接读代码、改多文件、跑构建、查日志、调试与验收）**，而非依赖外部本地 CLI Agent 作为强制中间层。

### 外部标杆吸收与差异化取舍
本设计综合借鉴了两个优秀项目的高 ROI 思想，同时坚持我们**轻量多节点纯 Python 集群**的核心优势：
- **借鉴 Superlogical Rex**：客户端-服务端持久化终端原语（Bracketed Paste 原子提交、`wait` 条件等待、去 ANSI 抓屏）、开放进程状态协议（OSC 7501）与可信白名单恢复思想。
- **借鉴 `gemini-local-master-hub`**：面向云端 Turn-based AI 的声明式多步流水线（`run_pipeline`，零 `eval` 把多轮操作压成 1 跳）、改码“安全气囊”（`verify_cmd` 验证失败自动回滚 + 缩进容错 + 乐观锁）、批量读二进制/大文件防护、以及控制台一键写入熔断（Write Kill-Switch）。
- **明确不抄的部分**：不膨胀到 50+ 工具（避免上下文爆炸和按组裁剪负担）、不做重桌面 GUI/OCR 操控（专注 Linux/macOS/NAS 跨云开发与运维场景）、不放弃 `TaskManager` 磁盘流式日志（保护低内存云节点防 OOM）。

---

## 2. 工具演进原则：严控 MCP Tool 数量（11 → 12，远期 ≤ 14）

过多的 MCP 工具会持续占用上下文并降低模型选工具准确率。拆分硬标准：
- **同节点、同文本模态、仅提升吞吐或减少轮次** → **作为可选参数扩展进现有工具**（100% 向后兼容）。
- **高杠杆跨工具/跨节点编排，或引入全新数据模态（如浏览器截图）** → **才单开新工具**。

| 工具 | 归属阶段 | 演进策略 | 核心能力变化 |
| :--- | :--- | :--- | :--- |
| `list_nodes` | **v1.5** | 扩展参数 | 新增 `detail="pulse"`，`node_id`、`include_git`、`include_ports`，实现开局 1 跳全局环境感知 |
| `fs_read` | **v1.5** | 扩展参数 | 新增 `paths` 批量读（均分/共享字节预算 + 二进制/大文件跳过）与 `mode="outline"` 零依赖代码大纲 |
| `fs_patch` | **v1.5** | 扩展参数 | 新增 `edits` 多文件原子提交、`verify_cmd`（验证失败自动回滚）、`fuzzy_match`（缩进容错）、`expected_sha256`、`checkpoint` 与 `dry_run` |
| `iterm_send` | **v1.5** | 扩展参数 | 新增 `paste_mode`（Bracketed Paste 原子提交）与 `wait_sec`/`until_regex` 1 跳发收闭环 |
| `iterm_read` | **v1.5** | 扩展参数 | 新增 `strip_ansi`、`trim` 去噪，为后续 OSC 7501 状态字段预留返回位 |
| `run_pipeline` *(新)* | **v1.5** | **新增工具 #1** | Hub 侧声明式多步流水线（1~12 步，支持跨工具/跨节点与 `{{steps.<id>.json.field}}` 引用，零 `eval`） |
| `exec_cli` | **v1.5.x** | 扩展参数 | 规划增加可选 `session_id`（粘性工作会话）与 `strip_ansi`/`compact_output` 输出折叠 |
| `task_manage` | **v1.6** | 协议增强 | Agent 侧旁路解析 OSC 7501，将启发式 `waiting_input_suspect` 升级为确定性 `blocked` |
| `fs_search` / `fs_write` / `cluster_doctor` / `get_audit_logs` | 保持 | 维持克制 | 职责清晰，维持现状（`fs_write` 可按需对齐 `checkpoint`） |
| `web_preview` *(新)* | **v1.6** | 新增工具 #2 | 本地 Web 服务轻量无头截图 + Console/Network 报错抓取，补齐多模态验收闭环 |
| `node_transfer` *(新)* | **v1.7** | 新增工具 #3 | 跨双节点原子文件/目录流式传输（借鉴 `rex cp`） |

> **MCP Schema 设计约定**：避免使用深层嵌套的 `oneOf`/`anyOf` 联合类型；互斥参数（如 `path` vs `paths`、`path` vs `edits`）统一采用扁平可选字段 + 清晰 `description` + 服务端强校验。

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
- **Hub 侧（`hub/hub_server.py`）**：`detail="pulse"` 时通过 `asyncio.gather` 并发向在线节点下发新 RPC `node_pulse`（单节点超时 `3.0s`）。旧版 Agent（`< 2.4.0`）或超时节点自动降级为 `pulse: null` 并附带 `pulse_warning`，不阻塞其他节点返回。
- **Agent 侧（`agent/mac_agent.py`）**：新增 `MacAgent._handle_node_pulse`，各子采集器独立捕获异常：
  - `tasks`：直接读取 `TaskManager` 内存摘要（`< 5ms`）。
  - `tmux_sessions`：`tmux list-sessions -F "#{session_name}|#{session_windows}|#{session_attached}"`。
  - `git_repos`（`include_git=true`）：仅扫描 `allowed_roots` 下深度 1~2 层的 `.git` 目录，并发执行 `git -C <repo> status --porcelain=v1 -b`（单仓库 `1.5s` 超时 + 5s 内存 TTL 缓存），输出 `{path, branch, dirty_count, ahead, behind}`。
  - `listening_ports`（`include_ports=true`）：Linux 走 `ss -tlnp`，macOS 走 `lsof -iTCP -sTCP:LISTEN -nP`，仅提取端口与进程名。

---

### 3.2 `fs_read`：批量读取（`paths`）与零依赖代码大纲（`mode="outline"`）

**痛点**：跨多文件排查时逐个 `fs_read` 轮次过多；直接拉大文件全文浪费 Token；批量读容易被单个大文件或二进制文件吃光预算。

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
        "description": "Total UTF-8 byte budget across the entire response (fairly allocated across files in batch mode)."
      }
    }
  }
}
```

#### 实现要点
- **逐项安全闸门 + 二进制/大文件防护**（借鉴 `gemini-local-master-hub`）：
  - 校验 `bool(path) ^ bool(paths)`；每项独立过 `allowed_roots` + 敏感文件黑名单校验。
  - 批量模式下单文件体积 `> 10MB` 且未传行段时直接跳过并提示用 `start_line/end_line`；读取前检查前 8KB 是否含 `\x00` 字节，命中则标记 `skipped: "binary_file"`，不污染 UTF-8 输出。
- **公平字节预算分配**：批量模式下按剩余文件数动态分配每文件软上限（剩余额度可顺延给后续文件），避免第 1 个大文件瞬间吃光全部 `max_bytes`；每项输出均过 `redact_secrets()`。
- **零依赖 `outline` 提取器**：`.py` 用标准库 `ast.parse()` 提取 `ClassDef` / `FunctionDef` / `AsyncFunctionDef` 精确行号与签名（语法错误降级到正则）；JS/TS/Go/Rust/Shell/Markdown 用轻量预编译正则提取。

---

### 3.3 `fs_patch`：多文件原子修改 + 验证失败自动回滚（安全气囊）

**痛点**：跨多文件改代码时，逐文件调用轮次多；缩进差两格或行尾 CRLF/LF 不一致容易匹配失败；改完跑检查报错还要手动还原。

#### MCP JSON Schema
```json
{
  "name": "fs_patch",
  "description": "Apply atomic, permission/EOL-preserving search-and-replace patches within allowed_roots and return unified diffs. Supports multi-file 'edits' (all-or-nothing), optional 'verify_cmd' with automatic rollback on non-zero exit, indentation-tolerant matching, and pre-edit checkpoints.",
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
        "description": "Multi-file atomic patch list. Validated in memory first; if any edit fails, zero files are modified.",
        "items": {
          "type": "object",
          "required": ["path", "old_text", "new_text"],
          "properties": {
            "path": { "type": "string" },
            "old_text": { "type": "string" },
            "new_text": { "type": "string" },
            "replace_all": { "type": "boolean", "default": false },
            "expected_sha256": {
              "type": "string",
              "description": "Optional SHA-256 hex digest for optimistic concurrency check."
            }
          }
        }
      },
      "fuzzy_match": {
        "type": "boolean",
        "default": false,
        "description": "If exact match fails, retry with line-ending and leading-indentation normalization (still requires unique match)."
      },
      "verify_cmd": {
        "type": "string",
        "description": "Optional verification shell command run after writing (e.g. 'python3 -m py_compile ...' or 'pytest -q'). If exit_code != 0, all modified files are automatically rolled back."
      },
      "verify_cwd": {
        "type": "string",
        "description": "Optional working directory for verify_cmd (defaults to first edited file's parent directory)."
      },
      "verify_timeout": {
        "type": "integer",
        "default": 30,
        "minimum": 1,
        "maximum": 60,
        "description": "Timeout in seconds for verify_cmd."
      },
      "checkpoint": {
        "type": "boolean",
        "default": false,
        "description": "If true, snapshot pre-edit state before writing and return a checkpoint_ref."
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
- **两阶段原子提交 + 校验自动回滚（2PC + Auto-Rollback）**：
  1. **Phase 1（内存预演）**：逐项鉴权 + 校验 `expected_sha256`（如有）；按规范化路径归组并记录原文件字节、权限位、UTF-8 BOM 及行尾风格（CRLF/LF）；先做精确匹配，失败且 `fuzzy_match=true` 时尝试忽略行首缩进/行尾空白的唯一匹配并按原缩进还原。任一条失败立即中止并返回 `failed_edit_index`，**磁盘零改动**。
  2. **Phase 2（Checkpoint + 原子落盘 + `verify_cmd` 安全气囊）**：
     - `dry_run=true` 直接返回 unified diffs。
     - `checkpoint=true` 时：Git 仓库执行 `git -C <repo> stash create`（生成悬空 commit SHA，不改动工作区也不污染 stash 栈），非 Git 文件备份至 `<task_log_dir>/checkpoints/<uuid>/`（`0600`）。
     - 落盘走 `tempfile` + `os.chmod` + `os.replace`，保留原 BOM 与行尾符。
     - 若传入 `verify_cmd`：落盘后立即执行校验；**若退出码非 0 或超时，立刻用内存中的原文件字节全量还原所有被修改文件**，并在返回中明确标注 `rolled_back: true`、`verify_exit_code` 与去噪后的报错摘要。

---

### 3.4 `iterm_send` & `iterm_read`：Bracketed Paste 原子提交 + 1 跳发收闭环

**痛点**：现有 `iterm_send` 仅发送不回读，常规交互需 3 跳；向 TUI / 交互式 CLI 发多行文本易被拆行或吞回车。

#### MCP JSON Schema（`iterm_send`）
```json
{
  "name": "iterm_send",
  "description": "Send text or a control character to a persistent tmux/iTerm2 session. Supports Bracketed Paste for multi-line/TUI inputs and optional wait_sec to block and return the updated screen snapshot in a single round-trip.",
  "inputSchema": {
    "type": "object",
    "required": ["node_id"],
    "properties": {
      "node_id": { "type": "string", "description": "Target device ID." },
      "session_name": { "type": "string", "description": "Named session/tab (created if missing; defaults to 'mcp')." },
      "command": { "type": "string", "description": "Text or shell command to type. Do not pass together with control_char." },
      "control_char": { "type": "string", "description": "Optional single control letter (e.g. 'c', 'd', 'z')." },
      "press_enter": { "type": "boolean", "default": true, "description": "Append Enter after command." },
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
      "until_regex": { "type": "string", "description": "Optional regex that wakes wait_sec immediately when matched in updated pane output." },
      "tail_lines": { "type": "integer", "default": 60, "minimum": 1, "maximum": 300 },
      "strip_ansi": { "type": "boolean", "default": true }
    }
  }
}
```

#### 实现要点
- **`TmuxController`**：`bracketed` 模式通过 stdin 写命名缓冲 `tmux load-buffer -b mcp_paste -` → `tmux paste-buffer -p -d -b mcp_paste -t <session>`（`-p` 原生适配窗格的 Bracketed Paste 状态，零 Shell 转义风险）；`press_enter=true` 时延迟 `40ms` 补 `Enter`。
- **`ITermController`**：先 `write text ... newline NO`，延迟 `40ms` 后再单独发 `\r`。
- **1 跳等待循环（`wait_sec > 0`）**：发送前采 `baseline_hash`，发送后每 `300ms` 轮询 `capture-pane -p -S -<tail_lines>`；命中 `until_regex`（`regex_matched`）、相对基线变化且静默 `1.2s`（`settled`）或超时（`timeout`）立即返回，统一走 `redact_secrets()` 与去尾空行。
- **`iterm_read`**：同步增加 `strip_ansi: bool = true` 与 `trim: bool = true`。

---

### 3.5 `run_pipeline`（v1.5 唯一新增工具）：Hub 侧声明式多步流水线

**痛点**：`fs_read(paths)` 和 `fs_patch(edits)` 只能合并同类操作，但一线开发高频场景是**跨工具甚至跨节点连跑**（例如：`fs_search` 找符号 → `fs_read` 读实现 → `fs_patch` 改代码 → `exec_cli` 跑测试；或 `sg-dev` 打包 → `mac-mini` 校验）。借鉴 `gemini-local-master-hub` 的 `run_pipeline`，在 **Hub 侧** 实现零 `eval` 的声明式编排，1 跳完成多步闭环。

#### MCP JSON Schema
```json
{
  "name": "run_pipeline",
  "description": "Execute an ordered sequence of 1-12 Hub tool calls in a single MCP round-trip (declarative, zero eval/vm). Supports cross-tool and cross-node workflows with '{{steps.<idxOrId>.text}}' or '{{steps.<idxOrId>.json.path}}' references. Every step enforces full auth, write-freeze guard, secret redaction, and audit logging.",
  "inputSchema": {
    "type": "object",
    "required": ["steps"],
    "properties": {
      "steps": {
        "type": "array",
        "minItems": 1,
        "maxItems": 12,
        "description": "Ordered tool calls to execute sequentially.",
        "items": {
          "type": "object",
          "required": ["tool"],
          "properties": {
            "id": { "type": "string", "description": "Optional alias (e.g. 'search') for '{{steps.search.json...}}'." },
            "tool": { "type": "string", "description": "Registered Hub tool name (recursive 'run_pipeline' is forbidden)." },
            "arguments": { "type": "object", "default": {}, "description": "Tool arguments; supports '{{steps.<idxOrId>.text}}' or '{{steps.<idxOrId>.json.field}}'." },
            "continue_on_error": { "type": "boolean", "default": false }
          }
        }
      },
      "stop_on_error": {
        "type": "boolean",
        "default": true,
        "description": "Abort remaining steps on first failure unless the step sets continue_on_error=true."
      },
      "return_all_steps": {
        "type": "boolean",
        "default": false,
        "description": "If false (default), return compact status summaries for intermediate steps and full output only for the final step."
      },
      "max_output_chars": {
        "type": "integer",
        "default": 24000,
        "minimum": 1000,
        "maximum": 48000,
        "description": "Hard character cap for the combined pipeline response."
      }
    }
  }
}
```

#### 实现要点（纯 Hub 侧，无需改动 Agent）
- **安全模板插值**：仅允许正则 `^steps\.([a-zA-Z0-9_-]+)(?:\.(text|json(?:\.([a-zA-Z0-9_.-]+))?))?$`；拒绝任何 Python 魔术属性（`__*__`）与递归调用 `run_pipeline`；遇到未解析的 `steps.*` 引用直接返回校验错误，防止把字面量 `{{steps...}}` 误发给 Shell。
- **全链路中间件复用**：每一步均调用 Hub 内部的统一工具分发函数，完整经过权限校验、写操作熔断门禁、Secret Redaction 与 SQLite `audit_logs` 记录。
- **总耗时保护**：整条流水线共享总超时预算（如 `<= 75s`，小于 `WS_READ_TIMEOUT=90`），防止长流水线拖死单次 HTTP/MCP 请求。

---

### 3.6 `/status` 看板新增「一键写入熔断（Write Kill-Switch）」

借鉴 `gemini-local-master-hub` 的 Mission Control 熔断机制，在现有 `hub/status_ui.py` 与 `hub/hub_server.py` 增加极轻量的全局只读保护开关：
- **状态存储**：在 `HubStore`（SQLite）新增 `kv_settings` 键 `readonly_freeze`（默认 `false`），支持 `/status` 页面一键切换，重启 Hub 不丢失。
- **拦截范围**：开启后，所有写/执行类工具（`exec_cli`、`fs_write`、`fs_patch`、`iterm_send`、`task_manage(stdin/kill)`，以及 `run_pipeline` 内部触发的上述步骤）在 Hub 入口直接拦截并返回 `READONLY_FREEZE_ACTIVE`（HTTP/JSON-RPC 明确报错，提示需在 `/status` 解锁）；只读工具（`list_nodes`、`cluster_doctor`、`fs_read`、`fs_search`、`iterm_read`、`task_manage(list/status/read)`、`get_audit_logs`）照常放行。

---

## 4. 代码改动清单与测试计划

### 4.1 文件改动映射
1. **`hub/hub_server.py` & `hub/status_ui.py`**
   - 升级 `HUB_VERSION = "1.5.0"`、`EXPECTED_AGENT_VERSION = "2.4.0"`。
   - 更新 `list_nodes`、`fs_read`、`fs_patch`、`iterm_send`、`iterm_read` Schema，并注册第 12 个工具 `run_pipeline`。
   - 实现 `list_nodes(detail="pulse")` 并发扇出与旧版 Agent 降级、旧版 Agent 调用 v1.5 新字段时返回 `AGENT_UPGRADE_REQUIRED`。
   - 实现 `readonly_freeze` 写入熔断门禁与 `/status` 切换按钮。
2. **`agent/mac_agent.py`**
   - 升级 `AGENT_VERSION = "2.4.0"`。
   - 新增 `node_pulse` RPC 及子采集器（含 5s Git 状态缓存）。
   - 重构 `fs_read`（批量读、公平字节预算、二进制/10MB 防护、AST/正则 `outline`）。
   - 重构 `fs_patch`（2PC 多文件原子提交、`fuzzy_match`、BOM/EOL 保留、`expected_sha256`、`verify_cmd` 自动回滚、`checkpoint`、`dry_run`）。
   - 增强 `TmuxController` / `ITermController`（Bracketed Paste、`wait_sec` / `until_regex`、`strip_ansi`）。
3. **`tests/`**
   - `test_hub_integration.py`：`list_nodes(detail="pulse")` 并发与降级、`run_pipeline` 跨步插值/防递归/报错中断、`readonly_freeze` 熔断拦截。
   - `test_fs_v15.py`：`fs_read` 批量预算/二进制跳过/AST `outline`；`fs_patch` 2PC 失败零落盘、`fuzzy_match`、`verify_cmd` 失败自动还原、`git stash create` checkpoint。
   - `test_terminal_v15.py`：`TmuxController` Bracketed Paste、`wait_sec`（`regex_matched` / `settled` / `timeout`）与 ANSI 清理。

### 4.2 安全边界与滚动升级
- **超时余量**：保持 `WS_READ_TIMEOUT=90` > `iterm_send.wait_sec(45)` 与 `run_pipeline` 总预算（`75s`）。
- **灰度顺序**：先通过 `pytest` 与云端开发节点验收，再升级 Hub 并用 `deploy/upgrade_verify.py` 滚动升级其余节点。

---

## 5. 后续路线图（v1.6 / v1.7 预览）

- **v1.6（状态协议 + 多模态验收）**：
  - `mac_agent.py` 旁路解析 **OSC 7501**，将 `task_manage` 启发式阻塞升级为确定性 `blocked`。
  - 新增 `web_preview`（第 13 个工具）：面向本地 Web 服务的轻量无头截图 + Console/Network 报错抓取（严格限制单次内存，适配低内存节点）。
  - `exec_cli` 补充 `session_id`（粘性会话）与 `compact_output` 进度条折叠。
- **v1.7（跨机传输 + 韧性自愈）**：
  - 新增 `node_transfer`（第 14 个工具）：跨双节点原子 tar 流传输。
  - `resume_trust` 白名单恢复（落盘前强制脱敏 + 防日志注入 MAC）。
  - Hub 暴露 `/llms.txt` 动态能力清单，减少外部客户端提示词漂移。
