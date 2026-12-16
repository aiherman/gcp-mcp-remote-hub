"""
Lightweight zero-dependency HTML templates for GCP MCP Hub read-only /status dashboard.
"""

LOGIN_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>MCP Hub 状态看板 · 登录</title>
  <style>
    :root { --bg:#0b0f19; --card:#111827; --border:rgba(148,163,184,0.18); --text:#f1f5f9; --muted:#94a3b8; --accent:#3b82f6; --rose:#fb7185; }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Segoe UI",sans-serif; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px; }
    .card { width:100%; max-width:380px; background:var(--card); border:1px solid var(--border); border-radius:14px; padding:28px 24px; box-shadow:0 12px 32px rgba(0,0,0,0.4); }
    h1 { font-size:19px; margin-bottom:6px; }
    p { font-size:13px; color:var(--muted); margin-bottom:20px; line-height:1.5; }
    label { display:block; font-size:12px; font-weight:600; color:var(--muted); margin-bottom:6px; }
    input[type=password] { width:100%; padding:10px 12px; border-radius:8px; border:1px solid rgba(148,163,184,0.3); background:var(--bg); color:#fff; font-size:15px; outline:none; margin-bottom:16px; }
    input[type=password]:focus { border-color:var(--accent); }
    button { width:100%; padding:10px; border:0; border-radius:8px; background:var(--accent); color:#fff; font-size:14px; font-weight:600; cursor:pointer; }
    .err { background:rgba(244,63,94,0.14); border:1px solid rgba(244,63,94,0.35); color:var(--rose); font-size:12.5px; padding:8px 10px; border-radius:8px; margin-bottom:14px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>GCP MCP Hub 状态看板</h1>
    <p>只读运行监控与命令审计视图，请输入管理员密码。</p>
    __ERROR_BLOCK__
    <form method="post" action="/status/login">
      <label for="password">ADMIN_PASSWORD</label>
      <input id="password" name="password" type="password" required autofocus />
      <button type="submit">登录查看</button>
    </form>
  </div>
</body>
</html>
"""

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>GCP MCP Hub · 运行状态与审计</title>
  <style>
    :root {
      --bg:#0b0f19; --card:#111827; --elev:#162033; --border:rgba(148,163,184,0.16);
      --border-s:rgba(148,163,184,0.28); --text:#f1f5f9; --sec:#cbd5e1; --muted:#94a3b8;
      --green:#10b981; --green-bg:rgba(16,185,129,0.14); --green-bd:rgba(16,185,129,0.35);
      --sky:#38bdf8; --sky-bg:rgba(56,189,248,0.14); --sky-bd:rgba(56,189,248,0.35);
      --amber:#f59e0b; --amber-bg:rgba(245,158,11,0.16); --amber-bd:rgba(245,158,11,0.42);
      --rose:#fb7185; --rose-bg:rgba(244,63,94,0.14); --rose-bd:rgba(244,63,94,0.35);
      --indigo:#818cf8;
      --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
    }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Segoe UI",sans-serif; font-size:13.5px; line-height:1.55; }
    .wrap { max-width:1280px; margin:0 auto; padding:20px 16px 56px; }
    .mono { font-family:var(--mono); font-variant-numeric:tabular-nums; }

    .topbar { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:16px 20px; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; margin-bottom:18px; }
    .brand h1 { font-size:18px; font-weight:700; display:flex; align-items:center; gap:8px; }
    .brand-sub { font-size:12px; color:var(--muted); margin-top:2px; }
    .actions { display:flex; flex-wrap:wrap; align-items:center; gap:8px; }
    .btn { background:var(--elev); color:var(--sec); border:1px solid var(--border-s); border-radius:8px; padding:6px 12px; font-size:12.5px; font-weight:600; cursor:pointer; font-family:inherit; }
    .btn:hover { color:#fff; border-color:var(--sky); }
    .btn-active { background:var(--sky-bg); color:var(--sky); border-color:var(--sky-bd); }
    .btn-danger:hover { color:var(--rose); border-color:var(--rose-bd); }

    .kpi-grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin-bottom:18px; }
    .kpi { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:14px 16px; display:flex; flex-direction:column; gap:6px; }
    .kpi-lbl { font-size:11.5px; color:var(--muted); font-weight:600; display:flex; justify-content:space-between; }
    .kpi-val { font-size:22px; font-weight:800; font-family:var(--mono); line-height:1.15; }
    .kpi-sub { font-size:12px; color:var(--muted); }
    .bar { width:100%; height:5px; background:rgba(148,163,184,0.16); border-radius:99px; overflow:hidden; display:flex; margin-top:2px; }
    .bar-ok { background:var(--green); }
    .bar-fail { background:var(--rose); }

    .sec { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:18px 20px; margin-bottom:18px; }
    .sec-head { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; margin-bottom:14px; }
    .sec-title { font-size:15px; font-weight:700; }

    .node-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:12px; }
    .node-card { background:var(--elev); border:1px solid var(--border); border-radius:12px; padding:15px 16px; display:flex; flex-direction:column; gap:10px; }
    .node-card.warn { border-color:var(--amber-bd); box-shadow:0 0 0 1px rgba(245,158,11,0.2); }
    .node-card.err { border-color:var(--rose-bd); box-shadow:0 0 0 1px rgba(244,63,94,0.2); }
    .node-top { display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; }
    .node-name { font-size:15px; font-weight:700; font-family:var(--mono); display:flex; align-items:center; gap:8px; }
    .dot { width:9px; height:9px; border-radius:50%; display:inline-block; }
    .dot-on { background:var(--green); box-shadow:0 0 8px var(--green); }
    .dot-off { background:#64748b; }
    .node-meta { font-size:12px; color:var(--muted); display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:6px 10px; }
    .node-meta strong { color:var(--sec); font-weight:600; }
    .node-net { font-size:11.5px; color:var(--muted); background:rgba(11,15,25,0.55); border:1px solid var(--border); border-radius:8px; padding:7px 10px; display:flex; flex-wrap:wrap; gap:8px 14px; font-family:var(--mono); }
    .node-net b { color:var(--text); font-weight:600; }
    .node-issues { background:rgba(244,63,94,0.08); border:1px solid var(--rose-bd); border-radius:8px; padding:8px 10px; font-size:11.5px; display:flex; flex-direction:column; gap:5px; }
    .node-issues.warn-only { background:rgba(245,158,11,0.08); border-color:var(--amber-bd); }
    .issue-line { color:var(--sec); line-height:1.4; }
    .issue-fix { font-family:var(--mono); font-size:11px; color:var(--sky); background:rgba(11,15,25,0.7); padding:3px 6px; border-radius:5px; margin-top:2px; display:inline-block; word-break:break-all; user-select:all; }
    .tags { display:flex; flex-wrap:wrap; gap:6px; }

    .badge { display:inline-flex; align-items:center; gap:4px; padding:2px 8px; border-radius:999px; font-size:11.5px; font-weight:600; font-family:var(--mono); border:1px solid transparent; white-space:nowrap; }
    .b-green { background:var(--green-bg); color:var(--green); border-color:var(--green-bd); }
    .b-sky { background:var(--sky-bg); color:var(--sky); border-color:var(--sky-bd); }
    .b-amber { background:var(--amber-bg); color:var(--amber); border-color:var(--amber-bd); }
    .b-rose { background:var(--rose-bg); color:var(--rose); border-color:var(--rose-bd); }
    .b-muted { background:rgba(148,163,184,0.1); color:var(--muted); border-color:var(--border); }

    .filters { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; align-items:center; }
    .ctrl { background:var(--bg); border:1px solid var(--border-s); color:var(--text); border-radius:8px; padding:7px 10px; font-size:12.5px; font-family:inherit; outline:none; }
    .ctrl:focus { border-color:var(--sky); }
    .ctrl-grow { flex:1 1 220px; min-width:180px; }
    .tbl-wrap { overflow-x:auto; border:1px solid var(--border); border-radius:10px; background:var(--bg); }
    table { width:100%; border-collapse:collapse; font-size:12.5px; min-width:700px; }
    th { background:var(--elev); color:var(--muted); font-size:11.5px; font-weight:700; text-align:left; padding:10px 10px; border-bottom:1px solid var(--border); white-space:nowrap; }
    tr.row { border-bottom:1px solid var(--border); cursor:pointer; }
    tr.row:hover { background:rgba(56,189,248,0.06); }
    tr.row.fail { background:rgba(244,63,94,0.05); }
    td { padding:9px 10px; vertical-align:middle; }
    td.cmd { max-width:440px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:var(--sec); }
    tr.detail { display:none; background:#0d1424; border-bottom:1px solid var(--border-s); }
    tr.detail.open { display:table-row; }
    .detail-grid { padding:12px 14px; display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; }
    .pane { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:10px 12px; }
    .pane-t { font-size:11px; color:var(--muted); font-weight:700; margin-bottom:6px; text-transform:uppercase; }
    pre { font-family:var(--mono); font-size:12px; color:#e2e8f0; white-space:pre-wrap; word-break:break-word; max-height:220px; overflow:auto; }
    .dur-med { color:var(--amber); }
    .dur-slow { color:var(--rose); font-weight:700; }
    .dur-sub { font-size:10.5px; color:var(--muted); font-weight:400; line-height:1.2; margin-top:1px; }
    .t-bar { height:7px; border-radius:999px; background:rgba(148,163,184,0.14); overflow:hidden; display:flex; margin-bottom:8px; }
    .t-seg { height:100%; min-width:2px; }
    .t-pills { display:flex; flex-wrap:wrap; gap:6px; font-family:var(--mono); font-size:11.5px; }
    .t-pill { background:var(--bg); border:1px solid var(--border); border-radius:6px; padding:2px 7px; color:var(--sec); display:inline-flex; align-items:center; gap:5px; }
    .t-dot { width:7px; height:7px; border-radius:50%; display:inline-block; }
    .empty { padding:28px; text-align:center; color:var(--muted); }
    .freeze-banner { display:none; align-items:center; justify-content:space-between; gap:12px; padding:11px 16px; margin-bottom:18px; border-radius:10px; background:rgba(244,63,94,.16); border:1px solid rgba(244,63,94,.48); color:#fecdd3; font-size:13px; }
    .freeze-banner.active { display:flex; }
    .btn-freeze-on { background:rgba(244,63,94,.22); border-color:rgba(244,63,94,.6); color:#fecdd3; font-weight:600; }

    @media (max-width:900px) { .kpi-grid { grid-template-columns:repeat(2,minmax(0,1fr)); } .detail-grid { grid-template-columns:1fr; } }
    @media (max-width:560px) { .kpi-grid { grid-template-columns:1fr; } }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        <h1>GCP MCP Hub 状态看板 <span id="hubVer" class="badge b-sky">v1.5.1</span></h1>
        <div class="brand-sub">运行监控与全链路体检 · 上次同步：<span id="lastSync" class="mono">-</span></div>
      </div>
      <div class="actions">
        <button id="freezeBtn" class="btn" type="button">紧急只读冻结</button>
        <button id="doctorBtn" class="btn" type="button">全链路体检</button>
        <button id="autoBtn" class="btn btn-active" type="button">自动刷新: 开 (15s)</button>
        <button id="refreshBtn" class="btn" type="button">立即刷新</button>
        <form method="post" action="/status/logout" style="display:inline;">
          <button class="btn btn-danger" type="submit">退出</button>
        </form>
      </div>
    </header>

    <div id="freezeBanner" class="freeze-banner">
      <div><strong>⚠ 紧急只读冻结已启用（readonly_freeze）</strong>：Hub 当前已拦截所有写入与执行类工具（exec_cli / fs_write / fs_patch / iterm_send / task_manage 写操作），仅放行只读观测。</div>
      <button id="unfreezeBannerBtn" class="btn btn-freeze-on" type="button">解除冻结</button>
    </div>

    <section class="kpi-grid">
      <div class="kpi">
        <div class="kpi-lbl"><span>服务端运行时长</span><span id="hubCertBadge" class="badge b-muted">TLS -</span></div>
        <div id="hubUptime" class="kpi-val">-</div>
        <div id="hubDbInfo" class="kpi-sub mono">-</div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl"><span>在线节点</span><span id="hubStatus" class="badge b-green">健康</span></div>
        <div id="onlineVal" class="kpi-val" style="color:var(--green);">-</div>
        <div id="onlineSub" class="kpi-sub">-</div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl"><span>近 24h 调用成功率</span><span id="rateBadge" class="badge b-green">-</span></div>
        <div id="calls24h" class="kpi-val">-</div>
        <div class="bar"><div id="barOk" class="bar-ok" style="width:100%"></div><div id="barFail" class="bar-fail" style="width:0%"></div></div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl"><span>近 24h 回传估算 Token</span><span id="largeBadge" class="badge b-muted">-</span></div>
        <div id="tok24h" class="kpi-val" style="color:var(--sky);">-</div>
        <div id="totalLogsSub" class="kpi-sub mono">累计审计 - 条（自动脱敏）</div>
      </div>
    </section>

    <section class="sec">
      <div class="sec-head">
        <div class="sec-title">客户端节点全链路状态</div>
        <div id="expectedVerHint" class="mono" style="font-size:12px;color:var(--muted);">版本漂移、降级 fallback 或 SSH 异常将自动高亮并给出修复建议</div>
      </div>
      <div id="nodeGrid" class="node-grid"></div>
    </section>

    <section class="sec">
      <div class="sec-head">
        <div class="sec-title">近期命令执行审计（点击行展开参数与输出）</div>
        <div class="mono" style="font-size:12px;color:var(--muted);">显示 <strong id="logCount" style="color:#fff;">0</strong> 条</div>
      </div>
      <div class="filters">
        <input id="qInput" class="ctrl ctrl-grow" type="text" placeholder="搜索命令、路径、输出关键字..." />
        <select id="nodeSel" class="ctrl"><option value="">全部节点</option></select>
        <select id="toolSel" class="ctrl">
          <option value="">全部工具</option>
          <option value="run_pipeline">run_pipeline</option>
          <option value="exec_cli">exec_cli</option>
          <option value="task_manage">task_manage</option>
          <option value="cluster_doctor">cluster_doctor</option>
          <option value="fs_read">fs_read</option>
          <option value="fs_write">fs_write</option>
          <option value="fs_search">fs_search</option>
          <option value="fs_patch">fs_patch</option>
          <option value="iterm_send">iterm_send</option>
          <option value="iterm_read">iterm_read</option>
        </select>
        <label style="display:inline-flex;align-items:center;gap:5px;font-size:12.5px;color:var(--sec);cursor:pointer;">
          <input id="errOnly" type="checkbox" /> 仅看失败
        </label>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:58px;">ID</th>
              <th style="width:138px;">时间 (本地)</th>
              <th style="width:96px;">节点</th>
              <th style="width:112px;">工具</th>
              <th style="width:62px;">状态</th>
              <th style="width:76px;text-align:right;">耗时</th>
              <th style="width:86px;text-align:right;">体量</th>
              <th>执行摘要</th>
            </tr>
          </thead>
          <tbody id="logBody"></tbody>
        </table>
        <div id="logEmpty" class="empty" style="display:none;">暂无匹配的审计记录</div>
      </div>
    </section>
  </div>

  <script>
    let autoRefresh = true;
    let timer = null;
    let cachedData = null;
    const expanded = new Set();

    const esc = s => String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
    const fmtDur = sec => {
      if (sec == null) return "-";
      if (sec < 60) return sec + "s";
      const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
      return (d ? d + "d " : "") + (h ? h + "h " : "") + m + "m";
    };
    const fmtMs = v => (v == null ? "-" : `${Math.round(v)}ms`);
    const fmtTime = iso => {
      try {
        const dt = new Date(iso);
        const pad = n => String(n).padStart(2, "0");
        return `${pad(dt.getMonth()+1)}-${pad(dt.getDate())} ${pad(dt.getHours())}:${pad(dt.getMinutes())}:${pad(dt.getSeconds())}`;
      } catch { return iso; }
    };
    const summarizeArgs = (tool, args) => {
      if (!args || typeof args !== "object") return String(args || "");
      if (tool === "run_pipeline") {
        const n = Array.isArray(args.steps) ? args.steps.length : 0;
        const names = Array.isArray(args.steps) ? args.steps.map(s => s?.tool || "?").slice(0, 4).join(" -> ") : "";
        return `${n} steps${names ? ": " + names : ""}${n > 4 ? " ..." : ""}`;
      }
      if (tool === "exec_cli") {
        const pfx = (args.ssh_target ? `[ssh:${args.ssh_target}] ` : "") + (args.preset ? `[preset:${args.preset}] ` : "");
        const flt = [];
        if (args.grep) flt.push(`grep=${args.grep}`);
        if (args.tail_lines) flt.push(`tail=${args.tail_lines}`);
        return `${pfx}${args.command || ""}${flt.length ? " (" + flt.join(", ") + ")" : ""}`.trim();
      }
      if (tool === "task_manage") {
        const extra = [];
        if (args.offset != null) extra.push(`offset=${args.offset}`);
        if (args.grep) extra.push(`grep=${args.grep}`);
        if (args.wait_sec) extra.push(`wait=${args.wait_sec}s`);
        if (args.input_text) extra.push(`in=${args.input_text}`);
        return `${args.action || ""} ${args.task_id || ""} ${extra.join(" ")}`.trim();
      }
      if (tool === "fs_read") {
        const mode = args.mode === "outline" ? "[outline] " : "";
        if (Array.isArray(args.paths) && args.paths.length) return `${mode}batch(${args.paths.length}): ${args.paths.slice(0, 2).join(", ")}${args.paths.length > 2 ? " ..." : ""}`;
        return `${mode}${args.path || ""}`;
      }
      if (tool === "fs_write") return args.path || "";
      if (tool === "fs_patch") {
        const flags = [];
        if (args.dry_run) flags.push("dry_run");
        if (args.verify_cmd) flags.push("verify");
        const prefix = flags.length ? `[${flags.join(",")}] ` : "";
        if (Array.isArray(args.edits) && args.edits.length) return `${prefix}edits(${args.edits.length})`;
        return `${prefix}${args.path || ""}`;
      }
      if (tool === "fs_search") return `/${args.query || ""}/ in ${args.path || "."}`;
      if (tool === "cluster_doctor") return args.node_id ? `node=${args.node_id}` : "all nodes";
      if (tool === "iterm_send") {
        const wait = args.wait_sec ? ` (wait=${args.wait_sec}s)` : "";
        return `[${args.session_name || "mcp"}] ${args.control_char ? "Ctrl+"+args.control_char : (args.command || "")}${wait}`;
      }
      if (tool === "iterm_read") return `[${args.session_name || "mcp"}] lines=${args.lines || 60}`;
      return JSON.stringify(args);
    };

    function renderCertBadge(cert) {
      const el = document.getElementById("hubCertBadge");
      if (!cert || !cert.exists) {
        el.textContent = "未配置本地证书";
        el.className = "badge b-muted";
        el.title = cert?.path || "";
        return;
      }
      const d = cert.days_left;
      el.title = `${cert.path} · 到期: ${cert.not_after || "-"}`;
      if (cert.status === "expired" || cert.status === "critical") {
        el.textContent = d != null && d <= 0 ? "Origin CA 已过期" : `Origin CA ${d}天`;
        el.className = "badge b-rose";
      } else if (cert.status === "warn") {
        el.textContent = `Origin CA ${d}天`;
        el.className = "badge b-amber";
      } else {
        el.textContent = d != null ? `Origin CA 剩余 ${d}天` : "Origin CA OK";
        el.className = "badge b-green";
      }
    }

    function renderAll() {
      if (!cachedData) return;
      const { hub, nodes, stats_24h, audit_logs } = cachedData;
      document.getElementById("hubVer").textContent = "v" + hub.version;
      document.getElementById("hubUptime").textContent = fmtDur(hub.uptime_sec);
      document.getElementById("hubDbInfo").textContent = `hub.db ${hub.db_size_kb} KB · ${hub.rss_mb} MB RSS`;
      document.getElementById("hubStatus").textContent = hub.readonly_freeze ? "只读冻结" : "健康";
      document.getElementById("hubStatus").className = "badge " + (hub.readonly_freeze ? "b-rose" : "b-green");
      const frozen = Boolean(hub.readonly_freeze);
      document.getElementById("freezeBanner").classList.toggle("active", frozen);
      const fBtn = document.getElementById("freezeBtn");
      fBtn.textContent = frozen ? "解除只读冻结" : "紧急只读冻结";
      fBtn.classList.toggle("btn-freeze-on", frozen);
      renderCertBadge(hub.tls_cert);
      if (hub.expected_agent_version) {
        document.getElementById("expectedVerHint").textContent = `期望 Agent 版本 v${hub.expected_agent_version} · 漂移 / fallback / SSH 异常将自动高亮`;
      }

      document.getElementById("onlineVal").textContent = `${hub.online_count} / ${hub.total_nodes}`;
      document.getElementById("onlineSub").textContent = hub.online_nodes.length ? hub.online_nodes.join(", ") : "当前无在线节点";

      const total24 = stats_24h.total || 0, ok24 = stats_24h.ok || 0, fail24 = total24 - ok24;
      const pct = total24 ? Math.round((ok24 / total24) * 1000) / 10 : 100;
      document.getElementById("calls24h").innerHTML = `<span style="color:var(--green)">${ok24}</span> <span style="color:var(--muted);font-size:14px;">/ ${total24}</span>`;
      document.getElementById("rateBadge").textContent = pct + "%";
      document.getElementById("rateBadge").className = "badge " + (fail24 === 0 ? "b-green" : "b-amber");
      document.getElementById("barOk").style.width = (total24 ? (ok24 / total24 * 100) : 100) + "%";
      document.getElementById("barFail").style.width = (total24 ? (fail24 / total24 * 100) : 0) + "%";
      const estTok = stats_24h.est_tokens_24h || 0;
      const large24 = stats_24h.large_calls_24h || 0;
      document.getElementById("tok24h").textContent = estTok >= 1000 ? `~${(estTok / 1000).toFixed(1)}k` : `~${estTok}`;
      const lb = document.getElementById("largeBadge");
      lb.textContent = large24 ? `大响应 ${large24} 次` : "体量正常";
      lb.className = "badge " + (large24 >= 5 ? "b-rose" : large24 > 0 ? "b-amber" : "b-green");
      document.getElementById("totalLogsSub").textContent = `累计审计 ${hub.total_audit_rows.toLocaleString()} 条 · 均 ${(stats_24h.avg_chars_24h || 0).toLocaleString()} chars`;

      const sel = document.getElementById("nodeSel");
      const curSel = sel.value;
      sel.innerHTML = '<option value="">全部节点</option>' + nodes.map(n => `<option value="${esc(n.node_id)}">${esc(n.node_id)}</option>`).join("");
      sel.value = curSel;

      document.getElementById("nodeGrid").innerHTML = nodes.map(n => {
        const online = n.status === "online";
        const caps = n.capabilities || [];
        const via = caps.find(c => c.startsWith("via:")) || "";
        const term = caps.find(c => c.startsWith("terminal:")) || "";
        const isFallback = via === "via:direct-fallback";
        const health = n.health || {};
        const issues = Array.isArray(health.issues) ? health.issues : [];
        const hasErr = !online || health.overall === "error" || issues.some(i => i.level === "error");
        const hasWarn = isFallback || n.version_drift || health.overall === "warn" || issues.length > 0;
        const cardCls = hasErr ? "err" : (hasWarn ? "warn" : "");

        const viaBadge = !online ? '<span class="badge b-muted">offline</span>' :
          isFallback ? '<span class="badge b-amber">⚠ via:direct-fallback</span>' :
          via === "via:proxy" ? '<span class="badge b-green">via:proxy</span>' :
          via === "via:direct" ? '<span class="badge b-sky">via:direct</span>' :
          '<span class="badge b-green">online</span>';

        const verBadge = n.agent_version
          ? (n.version_drift
              ? `<span class="badge b-amber" title="期望 v${esc(hub.expected_agent_version)}">⚠ v${esc(n.agent_version)}</span>`
              : `<span class="badge b-sky">v${esc(n.agent_version)}</span>`)
          : "";
        const supBadge = n.supervisor ? `<span class="badge b-muted">${esc(n.supervisor)}</span>` : "";

        const sshHealth = health.ssh || {};
        const sshTags = (n.ssh_targets || []).map(t => {
          const st = sshHealth[t];
          if (!st) return `<span class="badge b-muted">ssh:${esc(t)}</span>`;
          if (st.ok) return `<span class="badge b-green" title="SSH 免密正常">✓ ssh:${esc(t)} ${fmtMs(st.rtt_ms)}</span>`;
          return `<span class="badge b-rose" title="${esc(st.fix_hint || st.error || st.status)}">✗ ssh:${esc(t)} ${esc(st.status)}</span>`;
        }).join("");
        const termTag = term ? `<span class="badge b-muted">${esc(term)}</span>` : "";

        const taskSum = health.task_summary || {};
        const taskWarn = (taskSum.waiting_input || 0) + (taskSum.stalled_suspect || 0);
        const netBar = `
          <div class="node-net">
            <span>proxy: <b>${fmtMs(health.proxy_rtt_ms)}</b></span>
            <span>direct: <b>${fmtMs(health.direct_rtt_ms)}</b></span>
            <span>wss: <b>${fmtMs(n.ws_rtt_ms)}</b></span>
            <span>重连: <b>${n.reconnect_count ?? 0}</b></span>
            <span>任务: <b style="color:${taskWarn ? "var(--amber)" : "var(--text)"}">${n.active_tasks ?? 0}${taskWarn ? " ⚠" : ""}</b></span>
          </div>`;

        const issuesHtml = issues.length ? `
          <div class="node-issues ${issues.some(i => i.level === "error") ? "" : "warn-only"}">
            ${issues.slice(0, 4).map(i => `
              <div class="issue-line">
                <strong>[${esc(i.layer || "")}]</strong> ${esc(i.message || "")}
                ${i.fix_hint ? `<div><span class="issue-fix">${esc(i.fix_hint)}</span></div>` : ""}
              </div>`).join("")}
          </div>` : "";

        return `
          <div class="node-card ${cardCls}">
            <div class="node-top">
              <div class="node-name"><span class="dot ${online ? "dot-on" : "dot-off"}"></span>${esc(n.node_id)} ${verBadge} ${supBadge}</div>
              ${viaBadge}
            </div>
            <div class="node-meta">
              <div>主机: <strong class="mono">${esc(n.hostname || "-")}</strong></div>
              <div>系统: <strong class="mono">${esc(n.platform || "-")}</strong></div>
              <div>在线时长: <strong class="mono">${online ? fmtDur(n.uptime_sec) : "-"}</strong></div>
              <div>最近心跳: <strong class="mono">${n.last_seen_sec_ago != null ? n.last_seen_sec_ago + "s 前" : "-"}</strong></div>
            </div>
            ${netBar}
            <div class="tags">${termTag}${sshTags || '<span class="badge b-muted">无 SSH 托管</span>'}</div>
            ${issuesHtml}
          </div>`;
      }).join("");

      renderLogs(audit_logs);
    }

    function renderLogs(logs) {
      const q = document.getElementById("qInput").value.trim().toLowerCase();
      const nf = document.getElementById("nodeSel").value;
      const tf = document.getElementById("toolSel").value;
      const ef = document.getElementById("errOnly").checked;

      const list = logs.filter(r => {
        if (nf && r.node_id !== nf) return false;
        if (tf && r.tool_name !== tf) return false;
        if (ef && r.ok) return false;
        if (q) {
          const hay = `${r.id} ${r.node_id} ${r.tool_name} ${JSON.stringify(r.args)} ${r.output_preview}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      document.getElementById("logCount").textContent = list.length;
      document.getElementById("logEmpty").style.display = list.length ? "none" : "block";

      const TIMING_META = [
        ["hub_queue_ms", "hub", "#818cf8"],
        ["ws_rtt_ms", "ws_rtt", "#38bdf8"],
        ["agent_exec_ms", "exec", "#10b981"],
        ["ssh_hop_ms", "ssh_hop", "#f59e0b"],
        ["sanitize_ms", "sanitize", "#a78bfa"],
      ];
      const fmtTimings = (tm, totalMs) => {
        if (!tm || typeof tm !== "object") return { title: "", sub: "", pane: "" };
        const items = TIMING_META.filter(([k]) => tm[k] != null);
        if (!items.length) return { title: "", sub: "", pane: "" };
        const title = items.map(([k, lbl]) => `${lbl}=${tm[k]}ms`).join(" | ");
        const subParts = [];
        if (tm.ws_rtt_ms != null) subParts.push(`ws ${tm.ws_rtt_ms}`);
        if (tm.agent_exec_ms != null) subParts.push(`exec ${tm.agent_exec_ms}`);
        if (tm.ssh_hop_ms != null) subParts.push(`ssh ${tm.ssh_hop_ms}`);
        const sub = subParts.length ? `<div class="dur-sub">${subParts.slice(0, 2).join(" · ")}</div>` : "";
        const denom = Math.max(1, totalMs || items.reduce((s, [k]) => s + Number(tm[k] || 0), 0));
        const segs = items.map(([k, lbl, col]) => {
          const v = Number(tm[k] || 0);
          const w = v > 0 ? Math.max(1.5, (v / denom) * 100) : 0;
          return w > 0 ? `<div class="t-seg" style="width:${w.toFixed(1)}%;background:${col};" title="${lbl}: ${v}ms"></div>` : "";
        }).join("");
        const pills = items.map(([k, lbl, col]) =>
          `<span class="t-pill"><span class="t-dot" style="background:${col};"></span>${lbl}: <b>${tm[k]}ms</b></span>`
        ).join("");
        const pane = `
          <div class="pane" style="grid-column:1/-1;">
            <div class="pane-t">分段耗时 (timings_ms · 总计 ${totalMs}ms)</div>
            <div class="t-bar">${segs}</div>
            <div class="t-pills">${pills}</div>
          </div>`;
        return { title, sub, pane };
      };

      document.getElementById("logBody").innerHTML = list.map(r => {
        const open = expanded.has(r.id);
        const durCls = r.duration_ms >= 10000 ? "dur-slow" : r.duration_ms >= 3000 ? "dur-med" : "";
        const rc = r.response_chars || 0;
        const tok = r.est_tokens != null ? r.est_tokens : Math.ceil(rc / 4);
        const sizeCls = rc > 20000 ? "dur-slow" : rc > 8192 ? "dur-med" : "";
        const sizeLbl = rc >= 1000 ? `~${(tok / 1000).toFixed(1)}k` : `~${tok}`;
        const tmInfo = fmtTimings(r.timings_ms, r.duration_ms);
        return `
          <tr class="row ${r.ok ? "" : "fail"}" data-id="${r.id}">
            <td class="mono" style="color:var(--muted);">#${r.id}</td>
            <td class="mono" style="color:var(--muted);white-space:nowrap;">${esc(fmtTime(r.ts_utc))}</td>
            <td><span class="badge b-sky">${esc(r.node_id)}</span></td>
            <td><span class="badge b-muted">${esc(r.tool_name)}</span></td>
            <td><span class="badge ${r.ok ? "b-green" : "b-rose"}">${r.ok ? "成功" : "失败"}</span></td>
            <td class="mono ${durCls}" style="text-align:right;white-space:nowrap;" title="${esc(tmInfo.title)}">${r.duration_ms} ms${tmInfo.sub}</td>
            <td class="mono ${sizeCls}" style="text-align:right;white-space:nowrap;" title="${rc.toLocaleString()} chars">${sizeLbl} tok</td>
            <td class="cmd mono">${esc(summarizeArgs(r.tool_name, r.args))}</td>
          </tr>
          <tr class="detail ${open ? "open" : ""}">
            <td colspan="8">
              <div class="detail-grid">
                ${tmInfo.pane}
                <div class="pane"><div class="pane-t">调用参数 (已脱敏)</div><pre>${esc(JSON.stringify(r.args, null, 2))}</pre></div>
                <div class="pane"><div class="pane-t">输出预览</div><pre style="color:${r.ok ? "#a7f3d0" : "#fda4af"}">${esc(r.output_preview)}</pre></div>
              </div>
            </td>
          </tr>`;
      }).join("");
    }

    async function fetchStatus() {
      try {
        const res = await fetch("/api/status?limit=80", { credentials: "same-origin" });
        if (res.status === 401) { window.location.reload(); return; }
        cachedData = await res.json();
        document.getElementById("lastSync").textContent = new Date().toLocaleTimeString();
        renderAll();
      } catch (e) {
        document.getElementById("hubStatus").textContent = "拉取失败";
        document.getElementById("hubStatus").className = "badge b-rose";
      }
    }

    async function runDoctor() {
      const btn = document.getElementById("doctorBtn");
      btn.disabled = true;
      btn.textContent = "体检中...";
      try {
        const res = await fetch("/api/doctor", { method: "POST", credentials: "same-origin" });
        if (res.status === 401) { window.location.reload(); return; }
        await fetchStatus();
      } finally {
        btn.disabled = false;
        btn.textContent = "全链路体检";
      }
    }

    async function toggleFreeze(targetFrozen) {
      const current = Boolean(cachedData?.hub?.readonly_freeze);
      const next = typeof targetFrozen === "boolean" ? targetFrozen : !current;
      const btn = document.getElementById("freezeBtn");
      btn.disabled = true;
      try {
        const res = await fetch("/api/freeze", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ frozen: next }),
        });
        if (res.status === 401) { window.location.reload(); return; }
        await fetchStatus();
      } finally {
        btn.disabled = false;
      }
    }

    function resetTimer() {
      clearInterval(timer);
      if (autoRefresh) {
        timer = setInterval(() => { if (document.visibilityState === "visible") fetchStatus(); }, 15000);
      }
    }

    document.getElementById("freezeBtn").addEventListener("click", () => toggleFreeze());
    document.getElementById("unfreezeBannerBtn").addEventListener("click", () => toggleFreeze(false));
    document.getElementById("doctorBtn").addEventListener("click", runDoctor);
    document.getElementById("refreshBtn").addEventListener("click", fetchStatus);
    document.getElementById("autoBtn").addEventListener("click", () => {
      autoRefresh = !autoRefresh;
      const b = document.getElementById("autoBtn");
      b.textContent = autoRefresh ? "自动刷新: 开 (15s)" : "自动刷新: 关";
      b.classList.toggle("btn-active", autoRefresh);
      resetTimer();
    });
    ["qInput", "nodeSel", "toolSel", "errOnly"].forEach(id => {
      document.getElementById(id).addEventListener(id === "qInput" ? "input" : "change", () => {
        if (cachedData) renderLogs(cachedData.audit_logs);
      });
    });
    document.getElementById("logBody").addEventListener("click", e => {
      const tr = e.target.closest("tr.row");
      if (!tr) return;
      const id = Number(tr.dataset.id);
      expanded.has(id) ? expanded.delete(id) : expanded.add(id);
      if (cachedData) renderLogs(cachedData.audit_logs);
    });

    fetchStatus();
    resetTimer();
  </script>
</body>
</html>
"""
