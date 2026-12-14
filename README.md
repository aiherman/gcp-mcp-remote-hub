# GCP MCP Remote Hub

自托管的 **MCP（Model Context Protocol）远程终端与云端开发网关**：通过一台轻量公网中转机（如 GCP 免费档 `e2-micro`）+ 出站 WSS 反向隧道，让云端 AI 客户端（如 Gemini Connected Apps）安全地控制多台个人设备（macOS、Linux 云主机、NAS 及内网 SSH 目标），实现 **24 小时远程运维与云端 Coding / PR 闭环**。

## 架构概览

```text
Cloud AI Client (HTTPS + OAuth 2.1 PKCE)
        │
        ▼
  MCP Remote Hub (FastAPI + Uvicorn + SQLite)
  └─ 公网端点 https://mcp.example.com/mcp
  └─ 南向 WSS /agent/ws（设备主动出站反向连接，无需内网公网 IP）
        │
   ┌────┼────────────┐
   ▼    ▼            ▼
cloud-dev   mac-mini      home-nas
(Linux)     (macOS)       (Docker/Linux)
直连 WSS    代理+直连容灾  代理+直连容灾
```

## 核心特性

- **12 个精简 MCP 工具（含标准 MCP `annotations`）**：
  - `list_nodes`：查看所有已注册节点在线状态、Agent 版本与漂移、运行宿主（`launchd`/`docker`/`systemd`）、WSS RTT/重连统计、健康摘要与 SSH 目标；支持 `detail="pulse"` 一跳聚合各节点后台任务、`tmux` 会话、Git 仓库脏状态与监听端口。
  - `run_pipeline`：在 Hub 侧以单次 MCP 往返串行编排 1–12 步工具调用，支持 `{{steps.<id>.text}}` / `{{steps.<id>.json.<path>}}` 模板插值、`stop_on_error` / `continue_on_error` 与总超时护栏，大幅降低长链路任务往返耗时。
  - `cluster_doctor`：一键并发执行 Hub（Origin CA 证书余期、版本漂移）与全节点 7 层全链路体检（运行态、DNS/FakeIP、代理 vs 直连 `/healthz` RTT、TLS、WSS、SSH 免密预检并附精确修复建议如 `ssh-copy-id`）。
  - `exec_cli`：同步/后台异步命令执行、显式 `bash`/`zsh` 切换、SSH 跳板目标调用、支持 `promote_on_timeout=true`（超时自动转后台不杀进程）、进程组级干净回收，以及边端过滤（`grep`/`tail_lines`/`max_bytes`）、节点快捷预设（`preset`）与智能输出清洗（自动去 ANSI、折叠 `\r` 进度条与重复行、默认 8KB 上限且超限自动脱敏落盘并回传头 25% + 尾 75%）。
  - `task_manage`：落盘持久化后台长任务管理（`list` / `status` / `read` / `wait` / `stdin` / `kill`）：
    - 按块 UTF-8 落盘，彻底解决 64KB 单行截断与无换行交互提示不可见问题；
    - 5 态活性诊断（`running_active` / `running_quiet_busy` / `waiting_input_suspect` / `stalled_suspect` / `exited`）与退出前 drain 屏障；
    - 字节游标增量读取（`offset` + Head/Tail 折叠）、历史回溯（`start_line`/`end_line`/`grep`）与事件驱动阻塞等待（`action='wait'` + `until_regex`）。
  - `fs_read` / `fs_write` / `fs_search` / `fs_patch`：白名单目录内流式 OOM-safe 文件读取（支持 `paths` 最多 15 文件批量读取、`mode="outline"` 代码大纲抽取及只读查看 `exec_cli` 超限落盘日志）、`ripgrep` 检索（自动同步 `denied_file_patterns`）、支持多文件 2PC 原子修改（`edits`）、`fuzzy_match`、`dry_run`、`checkpoint` 与 `verify_cmd` 验证失败自动回滚的 `fs_patch`。
  - `iterm_send` / `iterm_read`：持久化 `tmux` / `iTerm2` / `Terminal.app` 会话控制；支持 Bracketed Paste（多行代码/引号免转义）、一跳 `wait_sec` + `until_regex` 等待回显与 `strip_ansi` 净屏读取。
  - `get_audit_logs`：查询 SQLite 审计日志，内置扩展密钥脱敏（含 GitHub/Google/AWS/API Key/JWT）与单次响应体量（`response_chars`/`est_tokens`）记录。
- **高可用连接、全链路容灾与额度治理（Hub v1.5.1 / Agent v2.4.1）**：
  - 主动出站 WSS 连接，支持 HTTP 代理与失败自动切换直连（`proxy_fallback_direct`）+ 自定义 DNS 兜底；回切前需通过真实端到端 `/healthz` 连续探活（防 sing-box 假活震荡）。
  - Hub 侧支持 WSS 心跳读超时（快速清理半开连接）、非破坏性 `X-Probe-Only` 探针、`SIGHUP` 热重载即时同步 `hello_update`、低版本 Agent 能力防呆（`AGENT_UPGRADE_REQUIRED`）、以及 **Token 降耗治理**（Schema 瘦身 ~47%、紧凑 JSON、可选 `MCP_TOOL_PROFILE`/`MCP_DISABLED_TOOLS`、配套 [Gemini Web 省额度指南](docs/gemini-web-prompt-guide.md)）。
  - `/status` 看板展示 Origin CA 证书余期、版本漂移、双链路 RTT、SSH 红绿灯、一键全链路体检、**紧急只读冻结开关（`readonly_freeze`）** 以及 **近 24h 回传估算 Token 与大响应高亮**。
- **安全边界**：
  - 北向 OAuth 2.1（PKCE S256）+ 客户端级 `redirect_uri` 校验 + 动态客户端注册上限 + 登录限流。
  - 南向按设备独立 Bearer Token 鉴权（`AGENT_TOKENS_JSON` / `AGENT_TOKENS_FILE`）。
  - 文件操作严格限制在 `allowed_roots`，默认拒绝读取 `.env*`、`*.key`、`*.pem` 等敏感文件；日志与返回输出自动脱敏。
  - 建议在 Linux Agent 的 `systemd` 中使用非 root 账号并配置 `MemoryMax` / `NoNewPrivileges` 隔离资源。

## 目录结构

```text
.
├── hub/
│   ├── hub_server.py               # MCP Hub 服务端 v1.5.1（FastAPI + OAuth 2.1 + WSS + SQLite + Pipeline + Doctor）
│   ├── status_ui.py                # /status Web 状态、只读冻结、Token 消耗统计、全链路体检与审计看板
│   ├── requirements.txt
│   └── .env.example                # 环境变量模板（切勿提交真实 .env）
├── agent/
│   ├── mac_agent.py                # 跨平台单文件 Agent v2.4.1（macOS / Linux / Docker）
│   ├── requirements.txt
│   └── agent_config.example.yaml   # 设备配置模板（切勿提交真实 token）
├── deploy/
│   ├── mcp-hub.service.example
│   ├── mcp-agent.service.example
│   ├── com.example.mcp-agent.plist.example
│   ├── Dockerfile.agent
│   ├── docker-compose.agent.example.yml
│   ├── nodes.example.yaml          # 异构节点清单模板（mac-mini / mbp / nas-q4）
│   └── upgrade_verify.py           # 异构节点一键升级 + 预检 + Hub 验收脚本
└── tests/                          # pytest 单元与端到端集成测试
```

## 快速部署

### 1. 部署 Hub（公网轻量机，如 GCP `e2-micro`）

```bash
mkdir -p /opt/mcp-hub /var/lib/mcp-hub /opt/mcp-hub/certs
cp hub/* /opt/mcp-hub/
cd /opt/mcp-hub
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

cp .env.example .env
chmod 600 .env
# 编辑 .env：填写 PUBLIC_BASE_URL、ADMIN_PASSWORD、TLS_CERT_PATH、并为每个节点生成独立随机 Token：
# openssl rand -hex 24
```

将 TLS 证书（例如 Cloudflare Origin CA 证书）放到 `/opt/mcp-hub/certs/origin.pem` 与 `origin.key`（`chmod 600`），参考 `deploy/mcp-hub.service.example` 配置 `systemd` 并启动：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now mcp-hub
```

### 2. 部署 Agent（Linux / macOS / Docker）

```bash
mkdir -p /opt/mcp-agent/logs ~/workspace
cp agent/mac_agent.py agent/requirements.txt agent/agent_config.example.yaml /opt/mcp-agent/
cd /opt/mcp-agent
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

cp agent_config.example.yaml agent_config.yaml
chmod 600 agent_config.yaml
# 编辑 agent_config.yaml：填入 node_id、hub_ws_url、agent_token 与 allowed_roots
```

- **Linux（systemd）**：参考 `deploy/mcp-agent.service.example`，使用非 root 账号并按需调整 `MemoryMax` 后 `systemctl enable --now mcp-agent`。
- **macOS（launchd）**：参考 `deploy/com.example.mcp-agent.plist.example`，放到 `~/Library/LaunchAgents/` 并用 `launchctl bootstrap` 加载。
- **NAS / Docker**：参考 `deploy/Dockerfile.agent` 与 `deploy/docker-compose.agent.example.yml`。
- **本机 7 层体检（不踢掉运行中的守护进程）**：
  ```bash
  .venv/bin/python3 mac_agent.py agent_config.yaml --doctor
  ```
- **多异构节点统一升级与验收**：
  ```bash
  cp deploy/nodes.example.yaml deploy/nodes.yaml
  # 仅体检（默认安全模式）：
  python3 deploy/upgrade_verify.py --inventory deploy/nodes.yaml --check-only
  # 同步代码 + 离线预检 + 重启 + Hub 验收：
  HUB_ADMIN_PASSWORD=... python3 deploy/upgrade_verify.py --inventory deploy/nodes.yaml --upgrade
  ```

## 安全提醒

- **切勿**将 `.env`、`agent_config.yaml`、`nodes.yaml`、`certs/`、`*.db` 或任何真实 Token 提交到仓库。
- 给开发节点配置 GitHub / 云厂商 CLI 时，务必遵循**最小权限原则**（如细粒度 PAT、按需授权的 Scoped API Token）。

## License

MIT
