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

- **10 个精简 MCP 工具（总 Schema ~8 KB，无冗余嵌套）**：
  - `list_nodes`：查看所有已注册节点在线状态、能力标签与 SSH 目标。
  - `exec_cli`：同步/后台异步命令执行、显式 `bash`/`zsh` 切换、SSH 跳板目标调用。
  - `task_manage`：后台长任务管理（`list` / `status` / `read` / `stdin` / `kill`）。
  - `fs_read` / `fs_write` / `fs_search` / `fs_patch`：白名单目录内安全文件读写、按行区间读取、`ripgrep` 代码检索、原子局部替换并返回 Unified Diff。
  - `iterm_send` / `iterm_read`：持久化 `tmux` / `iTerm2` / `Terminal.app` 会话控制（适合 TUI 或人工接管）。
  - `get_audit_logs`：查询 SQLite 审计日志，内置自动密钥脱敏。
- **高可用连接与容灾（Agent v2.2.0）**：
  - 主动出站 WSS 连接，支持 HTTP 代理与失败自动切换直连（`proxy_fallback_direct`）+ 自定义 DNS 兜底 + 代理恢复自动回切。
  - 支持 `SIGHUP` 热重载配置，修改 `allowed_roots` / `ssh_targets` 不断链。
- **安全边界**：
  - 北向 OAuth 2.1（PKCE S256）+ 动态客户端注册 + `/status` 监控页登录限流。
  - 南向按设备独立 Bearer Token 鉴权（`AGENT_TOKENS_JSON`）。
  - 文件操作严格限制在 `allowed_roots`，默认拒绝读取 `.env*`、`*.key`、`*.pem` 等敏感文件；日志与返回输出自动脱敏。
  - 建议在 Linux Agent 的 `systemd` 中配置 `MemoryMax` 隔离开发任务资源。

## 目录结构

```text
.
├── hub/
│   ├── hub_server.py               # MCP Hub 服务端（FastAPI + OAuth 2.1 + WSS + SQLite）
│   ├── status_ui.py                # /status Web 状态与审计看板
│   ├── requirements.txt
│   └── .env.example                # 环境变量模板（切勿提交真实 .env）
├── agent/
│   ├── mac_agent.py                # 跨平台设备端 Agent（macOS / Linux）
│   ├── requirements.txt
│   └── agent_config.example.yaml   # 设备配置模板（切勿提交真实 token）
└── deploy/
    ├── mcp-hub.service.example
    ├── mcp-agent.service.example
    └── com.example.mcp-agent.plist.example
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
# 编辑 .env：填写 PUBLIC_BASE_URL、ADMIN_PASSWORD、并为每个节点生成独立随机 Token：
# openssl rand -hex 24
```

将 TLS 证书（例如 Cloudflare Origin CA 证书）放到 `/opt/mcp-hub/certs/origin.pem` 与 `origin.key`（`chmod 600`），参考 `deploy/mcp-hub.service.example` 配置 `systemd` 并启动：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now mcp-hub
```

### 2. 部署 Agent（Linux 云开发机或 macOS 本机）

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

- **Linux（systemd）**：参考 `deploy/mcp-agent.service.example`，按需调整 `MemoryMax` 后 `systemctl enable --now mcp-agent`。
- **macOS（launchd）**：参考 `deploy/com.example.mcp-agent.plist.example`，放到 `~/Library/LaunchAgents/` 并用 `launchctl bootstrap` 加载。
- **可选 Coding 工具链**：在开发节点安装 `git`、`ripgrep`、`tmux`、`gh`（GitHub CLI），即可由云端 AI 直接完成拉代码、检索、局部 Patch、跑测试与提 PR 闭环。

## 安全提醒

- **切勿**将 `.env`、`agent_config.yaml`、`certs/`、`*.db` 或任何真实 Token 提交到仓库。
- 给开发节点配置 GitHub / 云厂商 CLI 时，务必遵循**最小权限原则**（如细粒度 PAT、按需授权的 Scoped API Token）。

## License

MIT
