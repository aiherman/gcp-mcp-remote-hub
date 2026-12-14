# Gemini Web 省额度使用与 Gem 指令指南（Hub v1.5.1 / Agent v2.4.1）

在使用 Gemini Web 挂载 `@GCP MCP Remote Hub` 进行多节点运维与排障时，额度消耗主要来自 **3 个叠加放大器**：
1. **单轮提问触发多次 Tool Loop**（1 条消息 → 3–6 次工具调用循环，每次都会重算完整上下文 + MCP Schema）。
2. **高噪命令输出撑大上下文**（如 `adb logcat`、镜像分层下载进度条），后续每一轮追问都会重复携带这些历史日志。
3. **长会话滚雪球**（跨阶段排障不换新会话）。

Hub v1.5.1 / Agent v2.4.1 已在底层自动完成 **Schema 瘦身 ~47%、默认 8KB 输出上限、去 ANSI/折叠 `\r` 进度条/折叠重复行、超限脱敏落盘（头 25% + 尾 75%）、紧凑 JSON 响应**。配合下面的 **Gemini Web Gem 指令模板** 和 **节点 `presets` 配方**，可进一步把长排障会话的总消耗压低 60–80%。

---

## 1. Gemini Web Gem / System Prompt 省额度守则（可直接复制）

```markdown
你通过 GCP MCP Remote Hub 控制我的多台个人设备（mac-mini / mbp / nas-q4 等）。为严格节省上下文与额度，每次调用工具必须遵守以下纪律：

1. **合并往返（1-Hop 优先）**：
   - 能用一条组合命令完成的检查（`cmd1 && cmd2` 或带简短分隔符的脚本），禁止拆成多次 `exec_cli`。
   - 跨工具或跨节点串联步骤时，优先使用 `run_pipeline`（保持 `return_all_steps=false`），把 3–6 轮往返压成 1 次调用。
2. **日志必须边端过滤，严禁裸倒全文**：
   - 查 `logcat`、`docker logs`、构建/安装日志时，**必须**使用 `exec_cli` 的 `grep` 和 `tail_lines` 参数（如 `tail_lines=60`），或在命令内只输出错误行与最终摘要。
   - 若输出触发了 Agent 自动落盘（返回 `[full output (...) saved to ...]`），只用 `fs_search` 或 `fs_read(start_line, end_line)` 精准查阅目标片段，绝不整文件读取。
3. **优先使用节点预设（`presets`）与大纲读取（`outline`）**：
   - 若 `list_nodes` 中节点已配置对应 `presets`（如 `adb_err`、`proxy_check`），直接调用 `exec_cli(preset="...")`。
   - 浏览陌生代码库先用 `fs_read(paths=[...], mode="outline")`，定位行号后再局部 `fs_read`。
4. **长任务与简洁汇报**：
   - 预计耗时 >20s 的编译/拉取任务直接用 `exec_cli(background=true)` 或 `promote_on_timeout=true`，配合 `task_manage(action="wait", offset=...)` 增量等待，不要短间隔轮询。
   - 回复尽量精炼：直接给结论、关键报错行和下一步建议，避免复述大段原始日志。
```

---

## 2. 推荐的节点 `presets` 配方（写入 `agent_config.yaml`，支持 `SIGHUP` 热重载）

### mac-mini（ADB / 代理 / agy CLI 排障）
```yaml
presets:
  adb_devices: "adb devices -l"
  adb_err: "adb logcat -d -v time *:E | tail -n 60"
  adb_install_err: "adb logcat -d -v time | grep -iE 'PackageManager|Install|Finsky|Vending|ERROR|Exception' | tail -n 60"
  proxy_check: "curl -sS --max-time 5 -x http://127.0.0.1:2080 -o /dev/null -w 'proxy_http=%{http_code} time=%{time_total}s\n' https://www.google.com/generate_204"
```

### nas-q4（Docker / crane / 镜像层校验）
```yaml
presets:
  docker_unhealthy: "docker ps -a --format 'table {{.Names}}\t{{.Status}}' | grep -Ev 'Up .*\\(healthy\\)|^NAMES' || true"
  disk_usage: "df -h / /volume1 2>/dev/null || df -h /"
```

---

## 3. 日常防滚雪球习惯

- **按阶段新开会话**：如「解决安装报错」完成后，再排查「为什么下载慢」时新开一个会话，避免把前一段的排障上下文拖入新问题。
- **监控 `/status` 看板**：Hub v1.5.1 在 `/status` 看板新增了「近 24h 回传估算 Token」与单次大响应（`>8KB` 标黄、`>20KB` 标红）告警，可随时发现哪条命令在偷吃额度。
- **按需精简工具集**：若某台 Hub 长期不需要交互终端或审计查询，可在 `hub/.env` 中配置 `MCP_TOOL_PROFILE=lean`（自动隐藏 `iterm_send` / `iterm_read` / `get_audit_logs`）或自定义 `MCP_DISABLED_TOOLS`，进一步压缩每次推理的 Schema 基线。
