const State = {
  theme: localStorage.getItem("relay_theme") || "dark",
  me: null,
  tab: "dashboard", // dashboard | routes | certs | logs | settings
  dashboard: null,
  routes: [],
  healthMap: {},
  certs: [],
  logs: [],
  logSubTab: "access", // access | online | bans
  logFilter: { status: "all", method: "ALL", since: "0", route_id: "", q: "" },
  onlineIPs: [],
  onlineCount: 0,
  onlineFilter: { window: "60", sort: "recent", q: "" },
  bans: [],
  autoRefresh: true,
  settings: null,
  sysInfo: null,
  timer: null,
  searchTimer: null,
};

const BASE_PATH = window.location.pathname.replace(/\/+$/, "");

const API = {
  url(path) {
    return `${BASE_PATH}${path}`;
  },
  async req(url, opts = {}) {
    const init = {
      method: opts.method || "GET",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      credentials: "same-origin",
    };
    if (opts.body !== undefined) {
      init.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(this.url(url), init);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const err = new Error(data.error || `请求失败 (HTTP ${resp.status})`);
      err.status = resp.status;
      throw err;
    }
    return data;
  },
  me() { return this.req("/api/auth/me"); },
  login(username, password) { return this.req("/api/auth/login", { method: "POST", body: { username, password } }); },
  logout() { return this.req("/api/auth/logout", { method: "POST" }); },
  changePassword(old_password, new_password) { return this.req("/api/auth/password", { method: "PUT", body: { old_password, new_password } }); },
  dashboard() { return this.req("/api/dashboard"); },
  listRoutes() { return this.req("/api/routes"); },
  createRoute(route) { return this.req("/api/routes", { method: "POST", body: route }); },
  updateRoute(id, route) { return this.req(`/api/routes/${id}`, { method: "PUT", body: route }); },
  toggleRoute(id, enabled) { return this.req(`/api/routes/${id}/toggle`, { method: "PATCH", body: { enabled } }); },
  deleteRoute(id) { return this.req(`/api/routes/${id}`, { method: "DELETE" }); },
  probeRoute(id) { return this.req(`/api/routes/${id}/probe`, { method: "POST" }); },
  probeAdHoc(upstream, health_check_path) { return this.req("/api/probe", { method: "POST", body: { upstream, health_check_path } }); },
  purgeCache(route_id = 0) { return this.req("/api/cache/purge", { method: "POST", body: { route_id } }); },
  listLogs(params) {
    const qs = new URLSearchParams();
    if (params.status && params.status !== "all") qs.set("status", params.status);
    if (params.method && params.method !== "ALL") qs.set("method", params.method);
    if (params.since && params.since !== "0") qs.set("since", params.since);
    if (params.q) qs.set("q", params.q);
    if (params.route_id) qs.set("route_id", params.route_id);
    qs.set("limit", "200");
    return this.req(`/api/logs?${qs.toString()}`);
  },
  clearLogs() { return this.req("/api/logs", { method: "DELETE" }); },
  listOnlineIPs(params) {
    const qs = new URLSearchParams();
    if (params.window) qs.set("window", params.window);
    if (params.sort) qs.set("sort", params.sort);
    if (params.q) qs.set("q", params.q);
    return this.req(`/api/online-ips?${qs.toString()}`);
  },
  listBans() { return this.req("/api/bans"); },
  banIP(ip, reason = "后台手动封禁", ttl_minutes = 0) {
    return this.req("/api/bans", { method: "POST", body: { ip, reason, ttl_minutes } });
  },
  unbanIP(ip) { return this.req(`/api/bans?ip=${encodeURIComponent(ip)}`, { method: "DELETE" }); },
  listCerts() { return this.req("/api/certs"); },
  createCert(body) { return this.req("/api/certs", { method: "POST", body }); },
  updateCert(id, body) { return this.req(`/api/certs/${id}`, { method: "PUT", body }); },
  deleteCert(id) { return this.req(`/api/certs/${id}`, { method: "DELETE" }); },
  getSettings() { return this.req("/api/settings"); },
  saveSettings(body) { return this.req("/api/settings", { method: "PUT", body }); },
  importConfig(bundle) { return this.req("/api/import", { method: "POST", body: bundle }); },
  systemInfo() { return this.req("/api/system/info"); },
  setProxySwitch(paused) { return this.req("/api/system/proxy-switch", { method: "POST", body: { paused } }); },
  setAutostart(enabled) { return this.req("/api/system/autostart", { method: "POST", body: { enabled } }); },
  restartService() { return this.req("/api/system/restart", { method: "POST" }); },
  uninstallService(confirm, purge_data) { return this.req("/api/system/uninstall", { method: "POST", body: { confirm, purge_data } }); },
  // Uses XHR (not fetch) so the browser reports real upload progress via xhr.upload.onprogress.
  uploadUpdate(file, onProgress) {
    return new Promise((resolve, reject) => {
      const fd = new FormData();
      fd.append("file", file);
      const xhr = new XMLHttpRequest();
      xhr.open("POST", this.url("/api/system/upload-update"));
      xhr.withCredentials = true;
      xhr.responseType = "text";
      if (onProgress) {
        xhr.upload.onprogress = (e) => onProgress({ phase: "upload", loaded: e.loaded, total: e.lengthComputable ? e.total : file.size });
        xhr.upload.onload = () => onProgress({ phase: "verify", loaded: file.size, total: file.size });
      }
      xhr.onload = () => {
        let data = {};
        try { data = JSON.parse(xhr.responseText || "{}"); } catch { data = {}; }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data);
          return;
        }
        const err = new Error(data.error || `上传更新失败 (HTTP ${xhr.status})`);
        err.status = xhr.status;
        err.steps = data.steps || [];
        reject(err);
      };
      xhr.onerror = () => reject(Object.assign(new Error("网络错误，上传中断"), { steps: [] }));
      xhr.ontimeout = () => reject(Object.assign(new Error("上传超时"), { steps: [] }));
      xhr.onabort = () => reject(Object.assign(new Error("上传已取消"), { steps: [] }));
      xhr.send(fd);
    });
  },
};

const UI = {
  // Offline IP geolocation label (filled by backend via ip2region).
  geo(g, block = false) {
    if (!g) return "";
    return `<${block ? "div" : "span"} class="ip-geo" title="IP 归属地">📍 ${UI.esc(g)}</${block ? "div" : "span"}>`;
  },
  esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  },
  shortErr(msg, max = 36) {
    const s = String(msg || "").trim();
    if (!s) return "";
    if (/actively refused|connection refused/i.test(s)) return "连接被拒绝 (目标未监听)";
    if (/timeout|deadline exceeded/i.test(s)) return "连接/回源超时";
    if (/no such host/i.test(s)) return "域名 DNS 解析失败";
    return s.length > max ? `${s.slice(0, max)}…` : s;
  },
  fmtBytes(b) {
    b = Number(b || 0);
    if (b < 1024) return `${b} B`;
    if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1073741824) return `${(b / 1048576).toFixed(2)} MB`;
    return `${(b / 1073741824).toFixed(2)} GB`;
  },
  fmtUptime(sec) {
    sec = Number(sec || 0);
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}天 ${h}时`;
    if (h > 0) return `${h}时 ${m}分`;
    return `${m}分 ${sec % 60}秒`;
  },
  fmtTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString("zh-CN", { hour12: false });
  },
  fmtDate(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleDateString("zh-CN");
  },
  statusBadge(code) {
    if (code >= 200 && code < 300) return `<span class="badge badge-ok">${code}</span>`;
    if (code >= 300 && code < 400) return `<span class="badge badge-info">${code}</span>`;
    if (code >= 400 && code < 500) return `<span class="badge badge-warn">${code}</span>`;
    return `<span class="badge badge-err">${code}</span>`;
  },
  cacheBadge(cs) {
    if (cs === "HIT") return `<span class="badge badge-ok">HIT</span>`;
    if (cs === "MISS") return `<span class="badge badge-info">MISS</span>`;
    if (cs === "BLOCKED" || cs === "RATELIMIT") return `<span class="badge badge-err">${this.esc(cs)}</span>`;
    if (cs === "WS") return `<span class="badge badge-info">WS</span>`;
    return `<span class="badge">${this.esc(cs || "BYPASS")}</span>`;
  },
  toast(msg, type = "ok") {
    const root = document.getElementById("toast-root");
    if (!root) return;
    const el = document.createElement("div");
    el.className = `toast ${type === "error" ? "toast-err" : "toast-ok"}`;
    el.textContent = (type === "error" ? "⚠️ " : "✅ ") + msg;
    root.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  },
  openModal(html) {
    const root = document.getElementById("modal-root");
    root.innerHTML = `<div class="modal-backdrop" id="modal-backdrop">${html}</div>`;
    document.getElementById("modal-backdrop").onclick = (e) => {
      if (e.target.id === "modal-backdrop") this.closeModal();
    };
  },
  closeModal() {
    const root = document.getElementById("modal-root");
    if (root) root.innerHTML = "";
  },
  confirmDialog(title, message, onConfirm, danger = false) {
    this.openModal(`
      <div class="modal-panel" style="max-width:420px;">
        <div class="modal-header"><h3>${this.esc(title)}</h3><button class="btn btn-sm" id="m-x">✕</button></div>
        <div class="modal-body"><p style="margin:0;color:var(--text-2);">${this.esc(message)}</p></div>
        <div class="modal-footer">
          <button class="btn" id="m-cancel">取消</button>
          <button class="btn ${danger ? "btn-danger" : "btn-primary"}" id="m-ok">确认</button>
        </div>
      </div>
    `);
    document.getElementById("m-x").onclick = () => this.closeModal();
    document.getElementById("m-cancel").onclick = () => this.closeModal();
    document.getElementById("m-ok").onclick = async () => {
      this.closeModal();
      await onConfirm();
    };
  },
};

const App = {
  async init() {
    document.documentElement.setAttribute("data-theme", State.theme);
    try {
      State.me = await API.me();
      if (State.me.site_title) document.title = State.me.site_title;
    } catch (e) {
      UI.toast("无法连接控制台接口：" + e.message, "error");
    }
    if (State.me && State.me.authenticated) {
      await this.loadTab(State.tab);
      this.startAutoRefresh();
    } else {
      this.render();
    }
  },

  startAutoRefresh() {
    clearInterval(State.timer);
    State.timer = setInterval(() => {
      if (!State.autoRefresh || !State.me?.authenticated) return;
      if (document.getElementById("modal-backdrop")) return;
      const activeEl = document.activeElement;
      if (activeEl && (activeEl.id === "log-q" || activeEl.id === "online-q")) return;
      if (State.tab === "dashboard") this.loadDashboard(true);
      if (State.tab === "logs" || State.tab === "online") this.loadLogs(true);
    }, 3500);
  },

  toggleTheme() {
    State.theme = State.theme === "dark" ? "light" : "dark";
    localStorage.setItem("relay_theme", State.theme);
    document.documentElement.setAttribute("data-theme", State.theme);
    this.render();
  },

  async switchTab(tab) {
    State.tab = tab;
    if (tab === "online") {
      if (State.logSubTab !== "bans") State.logSubTab = "online";
    } else if (tab === "logs") {
      State.logSubTab = "access";
    }
    await this.loadTab(tab);
  },

  async loadTab(tab) {
    try {
      if (tab === "dashboard") await this.loadDashboard(false);
      else if (tab === "routes") await this.loadRoutes();
      else if (tab === "certs") await this.loadCerts();
      else if (tab === "online" || tab === "logs") await this.loadLogs(false);
      else if (tab === "settings") await this.loadSettings();
    } catch (err) {
      if (err.status === 401) {
        State.me = { authenticated: false };
        this.render();
        return;
      }
      UI.toast(err.message, "error");
    }
  },

  async loadDashboard(silent) {
    State.dashboard = await API.dashboard();
    State.onlineCount = State.dashboard?.metrics?.online_ip_count || 0;
    if (!silent || State.tab === "dashboard") this.render();
  },

  async loadRoutes() {
    const res = await API.listRoutes();
    State.routes = res.items || [];
    State.healthMap = {};
    (res.health || []).forEach((h) => {
      State.healthMap[`${h.route_id}|${h.upstream_url}`] = h;
    });
    this.render();
  },

  async loadCerts() {
    const res = await API.listCerts();
    State.certs = res.items || [];
    this.render();
  },

  async loadLogs(silent) {
    if (State.routes.length === 0) {
      const rRes = await API.listRoutes().catch(() => ({ items: [] }));
      State.routes = rRes.items || [];
    }
    if (State.logSubTab === "online") {
      const res = await API.listOnlineIPs(State.onlineFilter);
      State.onlineIPs = res.items || [];
      State.onlineCount = res.online_count || 0;
    } else if (State.logSubTab === "bans") {
      const res = await API.listBans();
      State.bans = res.items || [];
    } else {
      const res = await API.listLogs(State.logFilter);
      State.logs = res.items || [];
    }
    if (!silent || State.tab === "logs" || State.tab === "online") this.render();
  },

  async loadSettings() {
    const [gs, sys] = await Promise.all([
      API.getSettings(),
      API.systemInfo().catch(() => null),
    ]);
    State.settings = gs;
    State.sysInfo = sys;
    this.render();
  },

  loadLastUpdateRecord() {
    try { return JSON.parse(localStorage.getItem("accUploadUpdateRecord") || "null"); } catch { return null; }
  },

  saveLastUpdateRecord(rec) {
    try { localStorage.setItem("accUploadUpdateRecord", JSON.stringify(rec)); } catch { /* ignore */ }
  },

  // Execution record of the last online update (kept in localStorage so it survives the restart reload).
  renderUpdateLog(rec, runningVersion) {
    if (!rec || !Array.isArray(rec.steps) || !rec.steps.length) return "";
    const icon = { ok: "✅", error: "❌", info: "ℹ️" };
    const rows = rec.steps.map((st) => `
      <div class="update-log-row ${st.status === "error" ? "is-error" : ""}">
        <span class="mono update-log-time">${UI.esc(st.time || "")}</span>
        <span>${icon[st.status] || "•"}</span>
        <span class="update-log-msg">${UI.esc(st.msg || "")}</span>
        ${st.ms ? `<span class="mono update-log-ms">${UI.esc(st.ms)}ms</span>` : ""}
      </div>`).join("");
    let verdict = "";
    if (rec.ok && rec.new_version && runningVersion) {
      const matched = String(rec.new_version).trim().split(/\s+/).pop() === String(runningVersion).trim();
      verdict = matched
        ? `<div class="update-log-row"><span class="mono update-log-time"></span><span>✅</span><span class="update-log-msg">重启后当前运行版本 ${UI.esc(runningVersion)}，与上传版本一致</span></div>`
        : `<div class="update-log-row is-error"><span class="mono update-log-time"></span><span>⚠️</span><span class="update-log-msg">当前运行版本 ${UI.esc(runningVersion)}，与上传版本 (${UI.esc(rec.new_version)}) 不一致，请检查服务是否已重启</span></div>`;
    }
    return `
      <div class="update-log">
        <div class="update-log-head">📋 执行记录 · ${UI.esc(rec.filename || "")} · ${UI.esc(rec.at || "")} · ${rec.ok ? "成功" : "失败"}</div>
        ${rows}${verdict}
      </div>`;
  },

  waitAndReloadAfterRestart(msg) {
    UI.openModal(`
      <div class="modal-panel" style="max-width:420px;">
        <div class="modal-header"><h3>🔄 服务正在重启</h3></div>
        <div class="modal-body">
          <p style="margin:0 0 8px;">${UI.esc(msg || "正在重启服务，请稍候...")}</p>
          <p id="reconnect-status" style="margin:0;font-size:12.5px;color:var(--text-muted);">正在等待服务重新上线...</p>
        </div>
      </div>
    `);
    let tries = 0;
    const poll = setInterval(async () => {
      tries++;
      try {
        const resp = await fetch(API.url("/api/health"), { cache: "no-store" });
        if (resp.ok && tries >= 2) {
          clearInterval(poll);
          UI.closeModal();
          UI.toast("服务已重启上线，正在刷新界面...");
          setTimeout(() => location.reload(), 400);
        }
      } catch {
        const el = document.getElementById("reconnect-status");
        if (el) el.textContent = `服务重启中，正在重试连接 (${tries})...`;
      }
      if (tries >= 25) {
        clearInterval(poll);
        const el = document.getElementById("reconnect-status");
        if (el) el.textContent = "等待超时，请手动刷新页面检查服务状态。";
      }
    }, 1200);
  },

  render() {
    const root = document.getElementById("app");
    if (!State.me || !State.me.authenticated) {
      root.innerHTML = this.renderLogin();
      this.bindLogin();
      return;
    }

    const onlineNum = State.onlineCount || State.dashboard?.metrics?.online_ip_count || 0;
    const tabs = [
      { id: "dashboard", icon: "📊", label: "总览" },
      { id: "routes", icon: "🔀", label: "路由" },
      { id: "online", icon: "🟢", label: "在线IP", count: onlineNum },
      { id: "logs", icon: "📜", label: "日志" },
      { id: "certs", icon: "🔒", label: "证书" },
      { id: "settings", icon: "⚙️", label: "设置" },
    ];

    let body = "";
    if (State.tab === "dashboard") body = this.renderDashboard();
    else if (State.tab === "routes") body = this.renderRoutes();
    else if (State.tab === "certs") body = this.renderCerts();
    else if (State.tab === "online" || State.tab === "logs") body = this.renderLogs();
    else if (State.tab === "settings") body = this.renderSettings();

    const title = (State.dashboard?.settings?.site_title) || State.me.site_title || "acc-pro 边缘反代控制台";
    const ver = State.dashboard?.metrics?.config_version || 1;

    root.innerHTML = `
      <header class="topbar">
        <div class="brand">
          <div class="brand-icon">⚡</div>
          <div style="min-width:0;">
            <div class="brand-title">${UI.esc(title)}</div>
            <div class="brand-sub"><span class="live-dot"></span>热生效引擎 v${ver} · ${UI.esc(State.me.http_addr || "仅HTTPS")}</div>
          </div>
        </div>
        <nav class="desktop-nav">
          ${tabs.map((t) => `<button class="nav-btn ${State.tab === t.id ? "active" : ""}" data-tab="${t.id}">${t.icon} ${t.label}${t.count > 0 ? `<span class="nav-pill-count">${t.count}</span>` : ""}</button>`).join("")}
        </nav>
        <div class="topbar-actions">
          <button class="btn btn-icon" id="btn-theme" title="切换深浅主题">${State.theme === "dark" ? "☀️" : "🌙"}</button>
          <button class="btn btn-sm" id="btn-logout">退出</button>
        </div>
      </header>
      <main class="container">${body}</main>
      <nav class="mobile-nav">
        ${tabs.map((t) => `<button class="mobile-nav-btn ${State.tab === t.id ? "active" : ""}" data-tab="${t.id}"><span style="font-size:16px;">${t.icon}</span><span>${t.label}${t.count > 0 ? `(${t.count})` : ""}</span></button>`).join("")}
      </nav>
    `;
    this.bindEvents();
  },

  renderLogin() {
    return `
      <div class="login-wrap">
        <div class="card login-card">
          <div style="display:flex;align-items:center;gap:10px;margin-bottom:18px;">
            <div class="brand-icon" style="width:40px;height:40px;font-size:20px;">⚡</div>
            <div>
              <h2 style="margin:0;font-size:18px;">${UI.esc(State.me?.site_title || "acc-pro 边缘反代控制台")}</h2>
              <div style="font-size:12px;color:var(--text-muted);">在线热更新反代 · 移动端自适应</div>
            </div>
          </div>
          <form id="login-form">
            <div class="form-group">
              <label class="form-label">管理员账号</label>
              <input class="input" name="username" value="admin" autocomplete="username" required>
            </div>
            <div class="form-group">
              <label class="form-label">密码</label>
              <input class="input" type="password" name="password" placeholder="请输入密码" autocomplete="current-password" required>
            </div>
            <button type="submit" class="btn btn-primary" style="width:100%;min-height:42px;margin-top:6px;">登录控制台</button>
          </form>
        </div>
      </div>
    `;
  },

  bindLogin() {
    const form = document.getElementById("login-form");
    if (!form) return;
    form.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(form);
      try {
        await API.login(fd.get("username"), fd.get("password"));
        State.me = await API.me();
        UI.toast("登录成功");
        await this.loadTab("dashboard");
        this.startAutoRefresh();
      } catch (err) {
        UI.toast(err.message, "error");
      }
    };
  },

  renderDashboard() {
    const d = State.dashboard;
    if (!d) return `<div class="card card-pad">加载中...</div>`;
    const m = d.metrics;
    const paused = !!d.settings?.proxy_paused;
    return `
      ${paused ? `
        <div class="pause-banner">
          <div><strong>⏸ 反代总开关当前已关闭</strong>：所有对外反代请求暂时返回 503 维护状态（后台管理面板不受影响）。</div>
          <button class="btn btn-primary btn-sm" id="btn-resume-proxy">▶️ 立即恢复反代</button>
        </div>
      ` : ""}
      <div class="page-header">
        <div>
          <h1 class="page-title">实时运行总览</h1>
          <p class="page-desc">
            运行时间 ${UI.fmtUptime(m.uptime_sec)} · HTTP 监听 <span class="mono">${UI.esc(d.http_addr || "未启用")}</span> · HTTPS 监听 <span class="mono">${UI.esc(d.https_addr || "未启用")}</span>
          </p>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
          <label class="btn btn-sm" style="gap:8px;cursor:pointer;" title="一键开启或暂停全站反代转发">
            <span>${paused ? "⏸ 反代已暂停" : "🟢 反代运行中"}</span>
            <span class="switch"><input type="checkbox" id="dash-proxy-switch" ${paused ? "" : "checked"}><span class="switch-track"></span></span>
          </label>
          <button class="btn btn-sm" id="btn-toggle-auto">${State.autoRefresh ? "⏸ 暂停自动刷新" : "▶️ 开启自动刷新"}</button>
          <button class="btn btn-sm" id="btn-purge-all">🧹 清空全部缓存 (${m.cache_entries})</button>
          <button class="btn btn-primary btn-sm" id="btn-quick-new-route">＋ 新建反代路由</button>
        </div>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label"><span>总请求 / QPS (1m)</span><span>📈</span></div>
          <div class="kpi-val">${m.total_requests}</div>
          <div class="kpi-sub">当前 ${m.qps_1m.toFixed(2)} req/s · 活跃连接 ${m.active_conns}</div>
          ${(() => {
            const hist = m.qps_history || [];
            if (!hist.length) return "";
            const max = Math.max(1, ...hist);
            return `<div class="qps-bars" title="最近 30 秒每秒请求趋势">${hist.map((v) => `<div class="qps-bar ${v > 0 ? "hot" : ""}" style="height:${Math.max(10, Math.round((v / max) * 100))}%"></div>`).join("")}</div>`;
          })()}
        </div>
        <div class="kpi-card">
          <div class="kpi-label"><span>边缘缓存命中率</span><span>⚡</span></div>
          <div class="kpi-val" style="color:var(--accent-2);">${m.cache_hit_rate.toFixed(1)}%</div>
          <div class="kpi-sub">HIT ${m.cache_hits} / MISS ${m.cache_misses} · ${UI.fmtBytes(m.cache_bytes)}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label"><span>平均耗时 / 5xx 错误</span><span>⏱️</span></div>
          <div class="kpi-val">${m.avg_latency_ms.toFixed(0)} ms</div>
          <div class="kpi-sub">2xx: ${m.status_2xx} · 4xx: ${m.status_4xx} · <span style="color:${m.status_5xx > 0 ? "var(--danger)" : "inherit"};">5xx: ${m.status_5xx}</span></div>
        </div>
        <div class="kpi-card clickable" style="cursor:pointer;" id="kpi-online-ips" title="点击查看实时在线 IP 排行">
          <div class="kpi-label"><span>在线 IP (5分钟) / 封禁</span><span>🟢</span></div>
          <div class="kpi-val" style="color:var(--accent-2);">${m.online_ip_count || 0} <span style="font-size:14px;color:var(--text-muted);font-weight:500;">/ 封 ${m.banned_ip_count || 0}</span></div>
          <div class="kpi-sub">点击查看在线 IP · 活跃路由 ${m.active_routes}/${m.total_routes} · 拦截 ${m.blocked_count}</div>
        </div>
      </div>

      <div class="grid-2" style="margin-bottom:14px;">
        <div class="card card-pad">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
            <strong style="font-size:14.5px;">路由流量统计</strong>
            <span class="badge">证书 ${m.loaded_certs} 张</span>
          </div>
          ${(m.route_stats || []).length === 0 ? `<div style="color:var(--text-muted);font-size:13px;">尚未添加反代路由，点击右上角「新建反代路由」即可生效。</div>` : `
            <div class="table-wrap">
              <table>
                <thead><tr><th>路由</th><th>请求</th><th>缓存命中</th><th>5xx</th><th>均耗</th></tr></thead>
                <tbody>
                  ${m.route_stats.map((r) => `
                    <tr>
                      <td><strong>${UI.esc(r.route_name)}</strong></td>
                      <td>${r.requests}</td>
                      <td><span class="badge badge-ok">${r.cache_hits}</span></td>
                      <td>${r.errors_5xx > 0 ? `<span class="badge badge-err">${r.errors_5xx}</span>` : "0"}</td>
                      <td class="mono">${r.avg_ms.toFixed(0)} ms</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          `}
        </div>

        <div class="card card-pad">
          <strong style="display:block;font-size:14.5px;margin-bottom:10px;">上游源站健康状态</strong>
          ${(m.upstream_health || []).length === 0 ? `<div style="color:var(--text-muted);font-size:13px;">暂无上游探活记录。</div>` : `
            <div style="display:flex;flex-direction:column;gap:8px;">
              ${m.upstream_health.map((h) => `
                <div class="upstream-row" style="margin-top:0;">
                  <div class="mono" style="word-break:break-all;flex:1;min-width:120px;">${UI.esc(h.upstream_url)}</div>
                  <div style="display:flex;align-items:center;gap:6px;max-width:100%;min-width:0;">
                    ${h.circuit_open
                      ? `<span class="badge badge-err" title="${UI.esc(h.last_error || "熔断冷却中")}">熔断中</span>`
                      : (!h.checked_at || String(h.checked_at).startsWith("0001-"))
                        ? `<span class="badge">就绪（待流量）</span>`
                        : (h.healthy
                          ? `<span class="badge badge-ok">健康 ${h.latency_ms}ms</span>`
                          : `<span class="badge badge-err badge-clip" title="${UI.esc(h.last_error || "异常")}">异常 ${UI.esc(UI.shortErr(h.last_error || ""))}</span>`)}
                  </div>
                </div>
              `).join("")}
            </div>
          `}
        </div>
      </div>

      <div class="grid-2">
        <div class="card card-pad">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap;">
            <strong style="font-size:14.5px;">🟢 实时在线 IP (最近活跃)</strong>
            <button class="btn btn-sm" id="btn-dash-all-ips">查看全部 (${m.online_ip_count || 0}) →</button>
          </div>
          ${(m.recent_online_ips || []).length === 0 ? `<div style="color:var(--text-muted);font-size:13px;">暂无近期客户端访问 IP。</div>` : `
            <div class="table-wrap">
              <table>
                <thead><tr><th>状态</th><th>客户端 IP</th><th>请求</th><th>最近活跃</th><th>操作</th></tr></thead>
                <tbody>
                  ${m.recent_online_ips.map((ip) => `
                    <tr>
                      <td>${ip.online ? `<span class="badge badge-ok">在线</span>` : `<span class="badge">近期</span>`}</td>
                      <td class="mono" style="white-space:nowrap;"><strong>${UI.esc(ip.client_ip)}</strong>${UI.geo(ip.geo, true)}</td>
                      <td>${ip.requests}</td>
                      <td class="mono" style="white-space:nowrap;">${UI.fmtTime(ip.last_seen)}</td>
                      <td style="white-space:nowrap;">
                        ${ip.banned
                          ? `<button class="btn btn-sm" data-unban-ip="${UI.esc(ip.client_ip)}">解封</button>`
                          : `<button class="btn btn-danger btn-sm" data-ban-ip="${UI.esc(ip.client_ip)}">封IP</button>`}
                      </td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          `}
        </div>

        <div class="card card-pad">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap;">
            <strong style="font-size:14.5px;">🔥 热门接口 URL 排行 (Top 10)</strong>
            <span class="badge">总出站流量 ${UI.fmtBytes(m.bytes_out)}</span>
          </div>
          ${(m.top_paths || []).length === 0 ? `<div style="color:var(--text-muted);font-size:13px;">暂无接口访问统计。</div>` : `
            <div class="table-wrap">
              <table>
                <thead><tr><th>请求路径</th><th>次数</th><th>命中</th><th>5xx</th><th>均耗</th></tr></thead>
                <tbody>
                  ${m.top_paths.map((p) => `
                    <tr>
                      <td class="mono" style="max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${UI.esc(p.path)}">${UI.esc(p.path)}</td>
                      <td><strong>${p.requests}</strong></td>
                      <td>${p.cache_hits > 0 ? `<span class="badge badge-ok">${p.cache_hits}</span>` : "0"}</td>
                      <td>${p.errors_5xx > 0 ? `<span class="badge badge-err">${p.errors_5xx}</span>` : "0"}</td>
                      <td class="mono" style="white-space:nowrap;">${p.avg_ms.toFixed(0)} ms</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          `}
        </div>
      </div>
    `;
  },

  renderRoutes() {
    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">反代路由管理</h1>
          <p class="page-desc">在线增删改规则、多源站故障切换、微缓存与路径防护，保存后 <strong>&lt;1ms 热生效</strong> 无需重启。</p>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn btn-sm" id="btn-preset-accpro">⚡ 一键创建 acc-pro 反代模板</button>
          <button class="btn btn-primary btn-sm" id="btn-new-route">＋ 新建路由</button>
        </div>
      </div>

      ${State.routes.length === 0 ? `
        <div class="card card-pad" style="text-align:center;padding:40px 20px;">
          <div style="font-size:32px;margin-bottom:8px;">🔀</div>
          <h3 style="margin:0 0 6px;">还没有配置反代路由</h3>
          <p style="color:var(--text-muted);margin:0 0 18px;">支持中国中转机反代海外源站（含 SNI/Host 覆盖、多源站容灾、g0c 防击穿微缓存与路径白名单）。</p>
          <button class="btn btn-primary" id="btn-preset-accpro-empty">⚡ 套用 acc-pro 面板反代模板</button>
        </div>
      ` : `
        <div class="route-list">
          ${State.routes.map((r) => this.renderRouteCard(r)).join("")}
        </div>
      `}
    `;
  },

  renderRouteCard(r) {
    const domains = (r.domains && r.domains.length) ? r.domains.join(", ") : "* (全部域名)";
    const portTag = r.listen_port > 0 ? `<span class="badge badge-info">独立端口 :${r.listen_port}</span>` : `<span class="badge">全局 HTTP/HTTPS</span>`;
    const lbMap = { failover: "主备故障切换", round_robin: "轮询均衡", lowest_latency: "最低延迟优先" };
    return `
      <article class="route-card ${r.enabled ? "" : "disabled"}">
        <div class="route-head">
          <div class="route-title-group">
            <label class="switch" title="启用/停用此路由">
              <input type="checkbox" data-toggle-route="${r.id}" ${r.enabled ? "checked" : ""}>
              <span class="switch-track"></span>
            </label>
            <h3 class="route-name">${UI.esc(r.name)}</h3>
            ${portTag}
            <span class="badge">${UI.esc(lbMap[r.load_balance] || r.load_balance)}</span>
          </div>
          <div class="route-actions">
            <button class="btn btn-sm" data-probe-route="${r.id}">📡 测速探活</button>
            <button class="btn btn-sm" data-purge-route="${r.id}">🧹 清缓存</button>
            <button class="btn btn-sm" data-edit-route="${r.id}">✏️ 编辑</button>
            <button class="btn btn-danger btn-sm" data-del-route="${r.id}">删除</button>
          </div>
        </div>

        <div style="margin-top:8px;font-size:12.5px;color:var(--text-2);">
          入口域名：<span class="mono" style="color:var(--accent-2);">${UI.esc(domains)}</span>
          ${r.path_prefix && r.path_prefix !== "/" ? ` · 路径前缀 <span class="mono">${UI.esc(r.path_prefix)}</span>` : ""}
        </div>

        ${(r.upstreams || []).map((u) => {
          const h = State.healthMap[`${r.id}|${u.url}`];
          const unchecked = !h || !h.checked_at || String(h.checked_at).startsWith("0001-");
          const badge = !u.enabled
            ? `<span class="badge">已禁用</span>`
            : unchecked
              ? `<span class="badge">待探测</span>`
              : (h.healthy ? `<span class="badge badge-ok">● ${h.latency_ms}ms</span>` : `<span class="badge badge-err">● 异常</span>`);
          return `
            <div class="upstream-row">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0;">
                ${u.backup ? `<span class="badge badge-warn">备</span>` : `<span class="badge badge-info">主</span>`}
                <span class="mono" style="word-break:break-all;">${UI.esc(u.url)}</span>
                ${u.host_header ? `<span class="badge">Host: ${UI.esc(u.host_header)}</span>` : ""}
                ${u.sni ? `<span class="badge">SNI: ${UI.esc(u.sni)}</span>` : ""}
                ${u.upstream_proxy ? `<span class="badge badge-info">跳板: ${UI.esc(u.upstream_proxy)}</span>` : ""}
              </div>
              <div>${badge}</div>
            </div>
          `;
        }).join("")}

        <div class="tags-row">
          ${(r.cache_rules || []).length ? `<span class="badge badge-ok">⚡ 缓存规则 ${r.cache_rules.length} 条</span>` : ""}
          ${(r.allowed_paths || []).length ? `<span class="badge badge-info">🛡️ 路径白名单: ${UI.esc(r.allowed_paths.join(", "))}</span>` : ""}
          ${r.rate_limit_rpm > 0 ? `<span class="badge badge-warn">🚦 限流 ${r.rate_limit_rpm}/分</span>` : ""}
          ${r.retry_count > 0 ? `<span class="badge">🔁 重试 ${r.retry_count} 次</span>` : ""}
          ${r.websocket_enabled ? `<span class="badge">🔌 WS</span>` : ""}
          ${r.note ? `<span style="font-size:12px;color:var(--text-muted);">${UI.esc(r.note)}</span>` : ""}
        </div>
      </article>
    `;
  },

  renderCerts() {
    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">HTTPS 证书管理 (动态 SNI)</h1>
          <p class="page-desc">支持多域名与泛域名证书（如 <span class="mono">*.ai-jd.vip</span>），上传后立即热加载，无需重启。</p>
        </div>
        <button class="btn btn-primary btn-sm" id="btn-new-cert">＋ 上传 / 粘贴证书</button>
      </div>

      ${State.certs.length === 0 ? `
        <div class="card card-pad" style="text-align:center;padding:36px 20px;color:var(--text-muted);">
          尚未上传 HTTPS 证书。如果你直接用本程序监听 <span class="mono">:443</span>，请在此粘贴 Fullchain PEM 与私钥；如果放在宝塔 Nginx 后面走 HTTP 反代则无需上传。
        </div>
      ` : `
        <div class="route-list">
          ${State.certs.map((c) => {
            const daysLeft = c.not_after ? Math.floor((new Date(c.not_after) - Date.now()) / 86400000) : 0;
            const expBadge = daysLeft > 15
              ? `<span class="badge badge-ok">剩余 ${daysLeft} 天 (${UI.fmtDate(c.not_after)})</span>`
              : `<span class="badge badge-err">即将过期 (${daysLeft} 天)</span>`;
            return `
              <div class="route-card">
                <div class="route-head">
                  <div class="route-title-group">
                    <h3 class="route-name">🔒 ${UI.esc(c.name)}</h3>
                    ${expBadge}
                    <span class="badge">${UI.esc(c.issuer || "Custom")}</span>
                  </div>
                  <div class="route-actions">
                    <button class="btn btn-sm" data-edit-cert="${c.id}">编辑 / 更新</button>
                    <button class="btn btn-danger btn-sm" data-del-cert="${c.id}">删除</button>
                  </div>
                </div>
                <div class="tags-row">
                  ${(c.domains || []).map((d) => `<span class="badge badge-info mono">${UI.esc(d)}</span>`).join("")}
                </div>
              </div>
            `;
          }).join("")}
        </div>
      `}
    `;
  },

  renderLogs() {
    const sub = State.logSubTab;
    const f = State.logFilter;
    const of = State.onlineFilter;
    const exportQs = new URLSearchParams();
    if (f.status && f.status !== "all") exportQs.set("status", f.status);
    if (f.method && f.method !== "ALL") exportQs.set("method", f.method);
    if (f.since && f.since !== "0") exportQs.set("since", f.since);
    if (f.route_id) exportQs.set("route_id", f.route_id);
    if (f.q) exportQs.set("q", f.q);

    let content = "";
    if (sub === "online") {
      content = `
        <div class="filter-bar">
          <input class="input" id="online-q" style="max-width:240px;" placeholder="搜索 IP / 归属地 / 路径 / UA..." value="${UI.esc(of.q)}">
          <select class="select" id="online-window" style="max-width:150px;">
            <option value="5" ${of.window === "5" ? "selected" : ""}>最近 5 分钟 (在线)</option>
            <option value="15" ${of.window === "15" ? "selected" : ""}>最近 15 分钟</option>
            <option value="60" ${of.window === "60" ? "selected" : ""}>最近 1 小时</option>
          </select>
          <select class="select" id="online-sort" style="max-width:150px;">
            <option value="recent" ${of.sort === "recent" ? "selected" : ""}>按最近活跃排序</option>
            <option value="requests" ${of.sort === "requests" ? "selected" : ""}>按请求次数排行</option>
          </select>
          <span class="badge badge-ok">🟢 5分钟在线 ${State.onlineCount} 个 IP</span>
        </div>

        ${State.onlineIPs.length === 0 ? `<div class="card card-pad" style="color:var(--text-muted);text-align:center;">当前时间窗口内暂无活跃客户端 IP</div>` : `
          <div class="card desktop-log-table">
            <div class="table-wrap">
              <table>
                <thead>
                  <tr><th>状态</th><th>客户端 IP</th><th>归属地</th><th>请求数</th><th>缓存命中</th><th>4xx / 5xx</th><th>出站流量</th><th>最近访问路径</th><th>最后活跃</th><th>操作</th></tr>
                </thead>
                <tbody>
                  ${State.onlineIPs.map((item) => `
                    <tr>
                      <td>${item.online ? `<span class="badge badge-ok">● 在线</span>` : `<span class="badge">近期</span>`}</td>
                      <td class="mono"><strong>${UI.esc(item.client_ip)}</strong></td>
                      <td class="ip-geo-cell">${item.geo ? UI.esc(item.geo) : `<span style="color:var(--text-muted);">-</span>`}</td>
                      <td><strong>${item.requests}</strong></td>
                      <td>${item.cache_hits}</td>
                      <td>${item.err_4xx} / <span style="color:${item.err_5xx > 0 ? "var(--danger)" : "inherit"};">${item.err_5xx}</span></td>
                      <td class="mono">${UI.fmtBytes(item.bytes_out)}</td>
                      <td class="mono" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${UI.esc(item.last_path)}">${UI.esc(item.last_path)}</td>
                      <td class="mono" style="white-space:nowrap;">${UI.fmtTime(item.last_seen)}</td>
                      <td style="white-space:nowrap;">
                        <button class="btn btn-sm" data-filter-ip="${UI.esc(item.client_ip)}">查日志</button>
                        ${item.banned
                          ? `<button class="btn btn-sm" data-unban-ip="${UI.esc(item.client_ip)}">解封</button>`
                          : `<button class="btn btn-danger btn-sm" data-ban-ip="${UI.esc(item.client_ip)}">封IP</button>`}
                      </td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          </div>

          <div class="mobile-log-cards">
            ${State.onlineIPs.map((item) => `
              <div class="log-card">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;">
                  <div style="display:flex;align-items:center;gap:6px;">
                    ${item.online ? `<span class="badge badge-ok">● 在线</span>` : `<span class="badge">近期</span>`}
                    <strong class="mono">${UI.esc(item.client_ip)}</strong>
                    ${UI.geo(item.geo)}
                  </div>
                  <span class="mono" style="color:var(--text-muted);">${UI.fmtTime(item.last_seen)}</span>
                </div>
                <div style="font-size:12px;color:var(--text-2);margin-bottom:6px;">
                  请求 <strong>${item.requests}</strong> · HIT ${item.cache_hits} · 4xx/5xx: ${item.err_4xx}/${item.err_5xx} · ${UI.fmtBytes(item.bytes_out)}
                </div>
                <div class="mono" style="font-size:11.5px;color:var(--text-muted);word-break:break-all;margin-bottom:8px;">${UI.esc(item.last_path)}</div>
                <div style="display:flex;gap:6px;">
                  <button class="btn btn-sm" data-filter-ip="${UI.esc(item.client_ip)}">查日志</button>
                  ${item.banned
                    ? `<button class="btn btn-sm" data-unban-ip="${UI.esc(item.client_ip)}">解封</button>`
                    : `<button class="btn btn-danger btn-sm" data-ban-ip="${UI.esc(item.client_ip)}">封IP</button>`}
                </div>
              </div>
            `).join("")}
          </div>
        `}
      `;
    } else if (sub === "bans") {
      content = `
        <div class="card card-pad" style="margin-bottom:14px;">
          <form id="ban-form" class="filter-bar" style="margin-bottom:0;">
            <input class="input mono" name="ip" style="flex:1;min-width:210px;max-width:280px;" placeholder="IP 或网段，如 1.2.3.4" required>
            <input class="input" name="reason" style="flex:1;min-width:170px;max-width:240px;" placeholder="封禁备注（可选）" value="异常刷接口">
            <select class="select" name="ttl_minutes" style="max-width:140px;">
              <option value="0">永久封禁</option>
              <option value="60">封禁 1 小时</option>
              <option value="1440">封禁 24 小时</option>
              <option value="10080">封禁 7 天</option>
            </select>
            <button type="submit" class="btn btn-danger btn-sm">🚫 立即全站封禁</button>
          </form>
        </div>

        ${State.bans.length === 0 ? `<div class="card card-pad" style="color:var(--text-muted);text-align:center;">当前无全站封禁 IP</div>` : `
          <div class="route-list">
            ${State.bans.map((b) => `
              <div class="route-card" style="padding:12px 14px;">
                <div class="route-head">
                  <div class="route-title-group">
                    <span class="badge badge-err">已封禁</span>
                    <strong class="mono">${UI.esc(b.ip)}</strong>
                    ${UI.geo(b.geo)}
                    <span style="font-size:12.5px;color:var(--text-muted);">${UI.esc(b.reason || "手动封禁")}</span>
                  </div>
                  <div class="route-actions">
                    <span class="badge">${b.expires_at ? `到期 ${UI.fmtDate(b.expires_at)} ${UI.fmtTime(b.expires_at)}` : "永久"}</span>
                    <button class="btn btn-sm" data-unban-ip="${UI.esc(b.ip)}">解封</button>
                  </div>
                </div>
              </div>
            `).join("")}
          </div>
        `}
      `;
    } else {
      content = `
        <div class="filter-bar">
          <input class="input" id="log-q" style="max-width:240px;" placeholder="搜索 IP / 归属地 / 域名 / 路径..." value="${UI.esc(f.q)}">
          <select class="select" id="log-route" style="max-width:160px;">
            <option value="">全部路由</option>
            ${State.routes.map((r) => `<option value="${r.id}" ${String(f.route_id) === String(r.id) ? "selected" : ""}>${UI.esc(r.name)}</option>`).join("")}
          </select>
          <select class="select" id="log-method" style="max-width:120px;">
            <option value="ALL" ${f.method === "ALL" ? "selected" : ""}>全部方法</option>
            <option value="GET" ${f.method === "GET" ? "selected" : ""}>GET</option>
            <option value="POST" ${f.method === "POST" ? "selected" : ""}>POST</option>
            <option value="PUT" ${f.method === "PUT" ? "selected" : ""}>PUT</option>
            <option value="DELETE" ${f.method === "DELETE" ? "selected" : ""}>DELETE</option>
          </select>
          <select class="select" id="log-status" style="max-width:140px;">
            <option value="all" ${f.status === "all" ? "selected" : ""}>全部状态</option>
            <option value="2xx" ${f.status === "2xx" ? "selected" : ""}>2xx 成功</option>
            <option value="3xx" ${f.status === "3xx" ? "selected" : ""}>3xx 跳转</option>
            <option value="4xx" ${f.status === "4xx" ? "selected" : ""}>4xx 客户端错</option>
            <option value="5xx" ${f.status === "5xx" ? "selected" : ""}>5xx 回源异常</option>
            <option value="hit" ${f.status === "hit" ? "selected" : ""}>缓存 HIT</option>
            <option value="blocked" ${f.status === "blocked" ? "selected" : ""}>拦截 / 限流</option>
          </select>
          <select class="select" id="log-since" style="max-width:130px;">
            <option value="0" ${f.since === "0" ? "selected" : ""}>全部时间</option>
            <option value="5" ${f.since === "5" ? "selected" : ""}>最近 5 分钟</option>
            <option value="15" ${f.since === "15" ? "selected" : ""}>最近 15 分钟</option>
            <option value="60" ${f.since === "60" ? "selected" : ""}>最近 1 小时</option>
          </select>
          <a class="btn btn-sm" href="${API.url(`/api/logs/export?${exportQs.toString()}`)}" download="relay-access-logs.csv">⬇️ 导出 CSV</a>
          <button class="btn btn-sm" id="btn-clear-logs">🧹 清空</button>
        </div>

        ${State.logs.length === 0 ? `<div class="card card-pad" style="color:var(--text-muted);text-align:center;">暂无匹配的访问日志</div>` : `
          <div class="card desktop-log-table">
            <div class="table-wrap">
              <table>
                <thead>
                  <tr><th>时间</th><th>访问 IP</th><th>耗时</th><th>URL</th><th>状态 / 缓存</th><th>操作</th></tr>
                </thead>
                <tbody>
                  ${State.logs.map((l, idx) => `
                    <tr>
                      <td class="mono" style="white-space:nowrap;">${UI.fmtTime(l.time)}</td>
                      <td class="mono" style="white-space:nowrap;">${UI.esc(l.client_ip)}${UI.geo(l.geo, true)}</td>
                      <td class="mono" style="white-space:nowrap;">${l.latency_ms}ms</td>
                      <td class="mono" style="word-break:break-all;">
                        <span style="color:var(--text-muted);">${UI.esc(l.host)}</span> <strong>${UI.esc(l.method)}</strong> ${UI.esc(l.path)}
                        ${l.error ? `<div style="color:var(--danger);font-size:11px;">${UI.esc(l.error)}</div>` : ""}
                      </td>
                      <td style="white-space:nowrap;">${UI.statusBadge(l.status)} ${UI.cacheBadge(l.cache_status)}</td>
                      <td style="white-space:nowrap;">
                        <button class="btn btn-danger btn-sm" data-ban-ip="${UI.esc(l.client_ip)}">封IP</button>
                        <button class="btn btn-sm" data-log-detail="${idx}">详情</button>
                      </td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          </div>

          <div class="mobile-log-cards">
            ${State.logs.map((l, idx) => `
              <div class="log-card">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;">
                  <div style="display:flex;gap:5px;align-items:center;">
                    ${UI.statusBadge(l.status)} ${UI.cacheBadge(l.cache_status)}
                    <span class="mono">${l.latency_ms}ms</span>
                  </div>
                  <span class="mono" style="color:var(--text-muted);">${UI.fmtTime(l.time)}</span>
                </div>
                <div class="mono" style="word-break:break-all;font-weight:600;">${UI.esc(l.method)} ${UI.esc(l.path)}</div>
                <div style="margin-top:4px;color:var(--text-muted);display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;">
                  <span class="mono">IP: ${UI.esc(l.client_ip)} ${UI.geo(l.geo)}</span>
                  <span class="mono">${UI.esc(l.host)}</span>
                </div>
                ${l.error ? `<div style="margin-top:4px;color:var(--danger);">${UI.esc(l.error)}</div>` : ""}
                <div style="margin-top:8px;display:flex;gap:6px;">
                  <button class="btn btn-danger btn-sm" data-ban-ip="${UI.esc(l.client_ip)}">封IP</button>
                  <button class="btn btn-sm" data-log-detail="${idx}">详情</button>
                </div>
              </div>
            `).join("")}
          </div>
        `}
      `;
    }

    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">访问日志 & 在线 IP 监控</h1>
          <p class="page-desc">类似宝塔网站监控报表：实时查询日志、查看在线 IP 排行、一键封 IP 全站秒生效。</p>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn btn-sm" id="btn-toggle-auto">${State.autoRefresh ? "⏸ 暂停刷新" : "▶️ 自动刷新"}</button>
          <button class="btn btn-sm" id="btn-reload-logs">🔄 立即刷新</button>
        </div>
      </div>

      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px;">
        <button class="btn btn-sm ${sub === "access" ? "btn-primary" : ""}" data-log-sub="access">📜 实时访问日志</button>
        <button class="btn btn-sm ${sub === "online" ? "btn-primary" : ""}" data-log-sub="online">🟢 在线 IP 排行</button>
        <button class="btn btn-sm ${sub === "bans" ? "btn-primary" : ""}" data-log-sub="bans">🚫 封禁黑名单</button>
      </div>

      ${content}
    `;
  },

  renderSettings() {
    const s = State.settings || {};
    const sys = State.sysInfo || {};
    const paused = !!s.proxy_paused;
    const expectedAsset = sys.expected_asset || "acc-pro-relay-linux-amd64";
    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">系统设置 · 服务运维 · 在线更新</h1>
          <p class="page-desc">反代总开关、开机自启、国内机离线上传二进制在线更新、一键卸载及全局参数配置。</p>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <span class="badge badge-info">版本 ${UI.esc(sys.version || "dev")}</span>
          <span class="badge">${UI.esc(sys.goos || "-")}/${UI.esc(sys.goarch || "-")}</span>
          ${sys.pid ? `<span class="badge mono">PID ${sys.pid}</span>` : ""}
        </div>
      </div>

      <div class="card card-pad" style="margin-bottom:14px;">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:12px;">
          <h3 style="margin:0;font-size:15.5px;">🖥️ 服务开关 · 开机自启 · 国内上传更新 · 一键卸载</h3>
          <span class="mono" style="font-size:11.5px;color:var(--text-muted);word-break:break-all;">${UI.esc(sys.exec_path || "")}</span>
        </div>

        <div class="grid-3" style="margin-bottom:14px;">
          <div class="sys-box">
            <div style="min-width:0;">
              <div style="font-weight:600;font-size:13.5px;">🔌 反代总开关</div>
              <div style="font-size:12px;color:var(--text-muted);margin-top:2px;">${paused ? "已暂停（对外返回 503，后台仍可用）" : "运行中（正常对外转发流量）"}</div>
            </div>
            <label class="switch" title="开启或暂停全部反代转发">
              <input type="checkbox" id="sys-proxy-switch" ${paused ? "" : "checked"}>
              <span class="switch-track"></span>
            </label>
          </div>

          <div class="sys-box">
            <div style="min-width:0;">
              <div style="font-weight:600;font-size:13.5px;">🚀 开机自启</div>
              <div style="font-size:12px;color:var(--text-muted);margin-top:2px;">
                ${sys.can_manage_service
                  ? (sys.autostart_enabled
                    ? (sys.goos === "windows" ? "已开启 Windows 开机自启" : "已开启 systemd 开机自启")
                    : "未开启开机自启（点击右侧开关开启）")
                  : `需 Linux root + systemd（当前 ${UI.esc(sys.goos || "-")}）`}
              </div>
            </div>
            <label class="switch" title="切换系统开机自启">
              <input type="checkbox" id="sys-autostart-switch" ${sys.autostart_enabled ? "checked" : ""} ${sys.can_manage_service ? "" : "disabled"}>
              <span class="switch-track"></span>
            </label>
          </div>

          <div class="sys-box">
            <div style="min-width:0;">
              <div style="font-weight:600;font-size:13.5px;">🔄 进程控制</div>
              <div style="font-size:12px;color:var(--text-muted);margin-top:2px;">平滑重启反代面板进程</div>
            </div>
            <button type="button" class="btn btn-sm" id="btn-sys-restart">🔄 重启服务</button>
          </div>
        </div>

        <div class="sub-box" style="margin-bottom:0;">
          <div style="font-weight:600;font-size:13.5px;margin-bottom:4px;">📦 国内机离线上传在线更新（无需服务器访问 GitHub）</div>
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:10px;">
            国内中转机直连 GitHub 较慢或不通时，直接在本地电脑下载新版 <span class="mono">${UI.esc(expectedAsset)}</span> 在此上传。后台会自动校验文件格式与 CPU 架构、备份旧版为 <span class="mono">.bak</span>、原子替换并平滑重启。
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
            <input type="file" id="update-bin-input" class="input" style="flex:1;min-width:220px;max-width:420px;padding:6px 10px;">
            <button type="button" class="btn btn-primary btn-sm" id="btn-upload-update" ${sys.can_self_update === false ? "disabled" : ""}>⬆️ 上传并在线更新</button>
          </div>
          <div id="upload-update-status" style="font-size:12px;color:var(--text-muted);margin-top:6px;"></div>
          <div id="upload-update-progress" class="upload-progress" hidden>
            <div class="upload-progress-track"><div class="upload-progress-bar" id="upload-update-bar"></div></div>
            <div class="upload-progress-text mono" id="upload-update-progress-text"></div>
          </div>
          <div id="upload-update-log">${this.renderUpdateLog(this.loadLastUpdateRecord(), sys.version)}</div>
        </div>

        <div class="danger-zone">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
            <div>
              <div style="font-weight:600;font-size:13.5px;color:var(--danger);">🗑️ 一键卸载反代服务</div>
              <div style="font-size:12px;color:var(--text-muted);margin-top:2px;">停止并移除 systemd 开机自启服务与程序文件；Linux SSH 下也可执行 <span class="mono">sudo bash deploy.sh --uninstall</span></div>
            </div>
            <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
              <label class="checkbox-line" style="font-size:12.5px;">
                <input type="checkbox" id="chk-uninstall-purge">
                <span>同时清空数据库与配置</span>
              </label>
              <button type="button" class="btn btn-danger btn-sm" id="btn-sys-uninstall">🗑️ 卸载服务</button>
            </div>
          </div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card card-pad">
          <h3 style="margin:0 0 14px;font-size:15.5px;">全局性能与安全参数</h3>
          <form id="settings-form">
            <div class="form-group">
              <label class="form-label">面板标题</label>
              <input class="input" name="site_title" value="${UI.esc(s.site_title || "")}">
            </div>
            <div class="grid-2">
              <div class="form-group">
                <label class="form-label">每上游最大空闲长连接</label>
                <input class="input" type="number" name="max_idle_conns_per_host" value="${s.max_idle_conns_per_host || 256}">
              </div>
              <div class="form-group">
                <label class="form-label">长连接空闲超时 (秒)</label>
                <input class="input" type="number" name="idle_conn_timeout_sec" value="${s.idle_conn_timeout_sec || 90}">
              </div>
            </div>
            <div class="grid-2">
              <div class="form-group">
                <label class="form-label">缓存最大条目数</label>
                <input class="input" type="number" name="cache_max_entries" value="${s.cache_max_entries || 2000}">
              </div>
              <div class="form-group">
                <label class="form-label">缓存最大内存 (MB)</label>
                <input class="input" type="number" name="cache_max_memory_mb" value="${s.cache_max_memory_mb || 64}">
              </div>
            </div>
            <div class="grid-2">
              <div class="form-group">
                <label class="form-label">实时日志保留条数</label>
                <input class="input" type="number" name="log_ring_size" value="${s.log_ring_size || 500}">
              </div>
              <div class="form-group">
                <label class="form-label">未匹配路由/拦截返回码</label>
                <select class="select" name="default_block_status">
                  <option value="404" ${(s.default_block_status || 404) === 404 ? "selected" : ""}>404 Not Found（隐蔽推荐）</option>
                  <option value="403" ${s.default_block_status === 403 ? "selected" : ""}>403 Forbidden</option>
                </select>
              </div>
            </div>
            <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:16px;">
              <label class="checkbox-line">
                <input type="checkbox" name="enable_http2_upstream" ${s.enable_http2_upstream !== false ? "checked" : ""}>
                <span>开启上游回源 HTTP/2（推荐，减少跨境 TLS 握手）</span>
              </label>
              <label class="checkbox-line">
                <input type="checkbox" name="hide_server_banner" ${s.hide_server_banner !== false ? "checked" : ""}>
                <span>隐藏上游 Server / X-Powered-By 响应头</span>
              </label>
            </div>
            <h4 style="margin:4px 0 10px;font-size:14px;">客户端 API gzip 压缩</h4>
            <label class="checkbox-line" style="margin-bottom:10px;">
              <input type="checkbox" name="gzip_enabled" ${s.gzip_enabled !== false ? "checked" : ""}>
              <span>开启 gzip（源站未压缩的响应由中转压缩后下发，自动带 Vary: Accept-Encoding）</span>
            </label>
            <div class="grid-2">
              <div class="form-group">
                <label class="form-label">最小压缩长度 (字节)</label>
                <input class="input" type="number" min="0" name="gzip_min_length" value="${s.gzip_min_length ?? 1024}">
              </div>
              <div class="form-group">
                <label class="form-label">压缩级别 (1-9)</label>
                <input class="input" type="number" min="1" max="9" name="gzip_comp_level" value="${s.gzip_comp_level || 5}">
              </div>
            </div>
            <div class="form-group">
              <label class="form-label">压缩类型 gzip_types（空格或逗号分隔）</label>
              <input class="input mono" name="gzip_types" value="${UI.esc((s.gzip_types || []).join(" "))}">
            </div>
            <button type="submit" class="btn btn-primary">保存并立即生效</button>
          </form>
        </div>

        <div style="display:flex;flex-direction:column;gap:14px;">
          <div class="card card-pad">
            <h3 style="margin:0 0 10px;font-size:15.5px;">配置一键导出 / 导入</h3>
            <p style="font-size:12.5px;color:var(--text-muted);margin:0 0 12px;">换新中转机时，一键导出全部路由和全局参数 JSON，在新机器导入立即热生效。</p>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <a class="btn btn-sm" href="${API.url("/api/export")}" download="acc-pro-relay-backup.json">⬇️ 导出配置 JSON</a>
              <button class="btn btn-sm" id="btn-import-json">⬆️ 导入 JSON 恢复</button>
              <input type="file" id="import-file-input" accept=".json,application/json" style="display:none;">
            </div>
          </div>

          <div class="card card-pad">
            <h3 style="margin:0 0 12px;font-size:15.5px;">修改管理员密码</h3>
            <form id="pwd-form">
              <div class="form-group">
                <label class="form-label">当前密码</label>
                <input class="input" type="password" name="old_password" required>
              </div>
              <div class="form-group">
                <label class="form-label">新密码（至少 6 位）</label>
                <input class="input" type="password" name="new_password" minlength="6" required>
              </div>
              <button type="submit" class="btn btn-primary btn-sm">更新密码</button>
            </form>
          </div>
        </div>
      </div>
    `;
  },

  bindEvents() {
    document.querySelectorAll("[data-tab]").forEach((btn) => {
      btn.onclick = () => this.switchTab(btn.dataset.tab);
    });
    const themeBtn = document.getElementById("btn-theme");
    if (themeBtn) themeBtn.onclick = () => this.toggleTheme();
    const logoutBtn = document.getElementById("btn-logout");
    if (logoutBtn) {
      logoutBtn.onclick = async () => {
        await API.logout();
        State.me = { authenticated: false };
        this.render();
      };
    }

    const autoBtn = document.getElementById("btn-toggle-auto");
    if (autoBtn) {
      autoBtn.onclick = () => {
        State.autoRefresh = !State.autoRefresh;
        this.render();
      };
    }

    const purgeAll = document.getElementById("btn-purge-all");
    if (purgeAll) {
      purgeAll.onclick = async () => {
        const res = await API.purgeCache(0);
        UI.toast(res.message);
        await this.loadDashboard(false);
      };
    }

    const quickNew = document.getElementById("btn-quick-new-route");
    if (quickNew) quickNew.onclick = () => { State.tab = "routes"; this.openRouteModal(null); };

    const handleMasterProxyToggle = async (paused) => {
      try {
        const res = await API.setProxySwitch(paused);
        UI.toast(res.message);
        if (State.tab === "dashboard") await this.loadDashboard(false);
        else await this.loadSettings();
      } catch (err) {
        UI.toast(err.message, "error");
        this.render();
      }
    };
    const dashSwitch = document.getElementById("dash-proxy-switch");
    if (dashSwitch) dashSwitch.onchange = () => handleMasterProxyToggle(!dashSwitch.checked);
    const resumeBtn = document.getElementById("btn-resume-proxy");
    if (resumeBtn) resumeBtn.onclick = () => handleMasterProxyToggle(false);
    const sysSwitch = document.getElementById("sys-proxy-switch");
    if (sysSwitch) sysSwitch.onchange = () => handleMasterProxyToggle(!sysSwitch.checked);

    const autoStartSwitch = document.getElementById("sys-autostart-switch");
    if (autoStartSwitch) {
      autoStartSwitch.onchange = async () => {
        try {
          const res = await API.setAutostart(autoStartSwitch.checked);
          if (res.system) State.sysInfo = res.system;
          UI.toast(res.message);
          this.render();
        } catch (err) {
          UI.toast(err.message, "error");
          autoStartSwitch.checked = !autoStartSwitch.checked;
        }
      };
    }

    const restartBtn = document.getElementById("btn-sys-restart");
    if (restartBtn) {
      restartBtn.onclick = () => {
        UI.confirmDialog("重启反代服务", "确定重启 acc-pro-relay 进程吗？重启耗时约 2~3 秒。", async () => {
          try {
            const res = await API.restartService();
            this.waitAndReloadAfterRestart(res.message);
          } catch (err) {
            UI.toast(err.message, "error");
          }
        }, false);
      };
    }

    const uploadBtn = document.getElementById("btn-upload-update");
    const uploadInput = document.getElementById("update-bin-input");
    if (uploadBtn && uploadInput) {
      uploadBtn.onclick = async () => {
        const file = uploadInput.files?.[0];
        if (!file) {
          UI.toast("请先选择要上传的新版本二进制文件", "error");
          return;
        }
        const statusEl = document.getElementById("upload-update-status");
        const progEl = document.getElementById("upload-update-progress");
        const barEl = document.getElementById("upload-update-bar");
        const progText = document.getElementById("upload-update-progress-text");
        const logEl = document.getElementById("upload-update-log");
        const startedAt = Date.now();
        const clientSteps = [];
        const stamp = () => new Date().toTimeString().slice(0, 8);
        clientSteps.push({ time: stamp(), status: "info", msg: `开始上传 ${file.name} (${UI.fmtBytes(file.size)})` });
        uploadBtn.disabled = true;
        uploadInput.disabled = true;
        uploadBtn.textContent = "上传中 0%";
        if (statusEl) statusEl.textContent = `正在上传 ${file.name} (${UI.fmtBytes(file.size)})...`;
        if (logEl) logEl.innerHTML = "";
        if (progEl) progEl.hidden = false;
        if (barEl) { barEl.style.width = "0%"; barEl.classList.remove("is-verify", "is-error"); }
        let uploadDone = false;
        const onProgress = ({ phase, loaded, total }) => {
          const pct = total ? Math.min(100, Math.floor((loaded / total) * 100)) : 0;
          const secs = Math.max(0.001, (Date.now() - startedAt) / 1000);
          if (barEl) barEl.style.width = `${pct}%`;
          if (phase === "upload" && !uploadDone) {
            const speed = loaded / secs;
            const eta = speed > 0 && total > loaded ? Math.ceil((total - loaded) / speed) : 0;
            uploadBtn.textContent = `上传中 ${pct}%`;
            if (progText) progText.textContent = `${pct}% · ${UI.fmtBytes(loaded)} / ${UI.fmtBytes(total)} · ${UI.fmtBytes(speed)}/s${eta ? ` · 剩余约 ${eta}s` : ""}`;
          } else if (phase === "verify" && !uploadDone) {
            uploadDone = true;
            clientSteps.push({ time: stamp(), status: "ok", msg: `上传完成，用时 ${secs.toFixed(1)}s，平均 ${UI.fmtBytes(file.size / secs)}/s` });
            uploadBtn.textContent = "服务器校验中...";
            if (barEl) barEl.classList.add("is-verify");
            if (progText) progText.textContent = `100% · 上传完成，服务器正在校验格式 / 架构 / 版本并替换...`;
            if (statusEl) statusEl.textContent = "上传完成，服务器正在执行校验与替换...";
          }
        };
        const finish = (ok, res, steps) => {
          const rec = {
            ok,
            filename: file.name,
            at: new Date().toLocaleString(),
            new_version: res?.new_version || "",
            steps: [...clientSteps, ...(steps || [])],
          };
          this.saveLastUpdateRecord(rec);
          if (logEl) logEl.innerHTML = this.renderUpdateLog(rec);
          return rec;
        };
        try {
          const res = await API.uploadUpdate(file, onProgress);
          finish(true, res, res.steps);
          if (statusEl) statusEl.textContent = res.message;
          if (progText) progText.textContent = "✅ 更新成功，正在重启服务...";
          UI.toast(res.message);
          setTimeout(() => this.waitAndReloadAfterRestart(res.message), 1200);
        } catch (err) {
          if (!uploadDone) clientSteps.push({ time: stamp(), status: "error", msg: `上传失败: ${err.message}` });
          finish(false, null, err.steps);
          UI.toast(err.message, "error");
          if (barEl) { barEl.classList.remove("is-verify"); barEl.classList.add("is-error"); }
          if (statusEl) statusEl.innerHTML = `<span style="color:var(--danger);">${UI.esc(err.message)}</span>`;
          uploadBtn.disabled = false;
          uploadInput.disabled = false;
          uploadBtn.textContent = "⬆️ 上传并在线更新";
        }
      };
    }

    const uninstallBtn = document.getElementById("btn-sys-uninstall");
    if (uninstallBtn) {
      uninstallBtn.onclick = () => {
        const purge = !!document.getElementById("chk-uninstall-purge")?.checked;
        UI.openModal(`
          <div class="modal-panel" style="max-width:440px;">
            <div class="modal-header"><h3 style="color:var(--danger);">⚠️ 确认卸载反代服务</h3><button class="btn btn-sm" id="un-x">✕</button></div>
            <div class="modal-body">
              <p style="margin:0 0 10px;color:var(--text-2);">
                即将停止服务并移除 systemd 自启项与可执行文件${purge ? "，并<strong>清空所有数据库与配置</strong>" : "（保留数据目录）"}。
              </p>
              <div class="form-group" style="margin-bottom:0;">
                <label class="form-label">请输入大写 <span class="mono">UNINSTALL</span> 确认：</label>
                <input class="input mono" id="un-confirm-input" placeholder="UNINSTALL" autocomplete="off">
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn btn-sm" id="un-cancel">取消</button>
              <button class="btn btn-danger btn-sm" id="un-ok">确认卸载</button>
            </div>
          </div>
        `);
        document.getElementById("un-x").onclick = () => UI.closeModal();
        document.getElementById("un-cancel").onclick = () => UI.closeModal();
        document.getElementById("un-ok").onclick = async () => {
          const val = document.getElementById("un-confirm-input")?.value?.trim() || "";
          if (val !== "UNINSTALL") {
            UI.toast("请准确输入大写的 UNINSTALL", "error");
            return;
          }
          try {
            const res = await API.uninstallService(val, purge);
            UI.closeModal();
            UI.toast(res.message);
          } catch (err) {
            UI.toast(err.message, "error");
          }
        };
      };
    }

    const newRoute = document.getElementById("btn-new-route");
    if (newRoute) newRoute.onclick = () => this.openRouteModal(null);

    const presetBtn = document.getElementById("btn-preset-accpro") || document.getElementById("btn-preset-accpro-empty");
    if (presetBtn) presetBtn.onclick = () => this.openRouteModal(this.accProPreset());

    document.querySelectorAll("[data-toggle-route]").forEach((cb) => {
      cb.onchange = async () => {
        try {
          await API.toggleRoute(Number(cb.dataset.toggleRoute), cb.checked);
          UI.toast(cb.checked ? "路由已启用并热生效" : "路由已停用并热生效");
          await this.loadRoutes();
        } catch (err) {
          UI.toast(err.message, "error");
          await this.loadRoutes();
        }
      };
    });

    document.querySelectorAll("[data-edit-route]").forEach((btn) => {
      btn.onclick = () => {
        const r = State.routes.find((x) => x.id === Number(btn.dataset.editRoute));
        if (r) this.openRouteModal(r);
      };
    });

    document.querySelectorAll("[data-del-route]").forEach((btn) => {
      btn.onclick = () => {
        const id = Number(btn.dataset.delRoute);
        UI.confirmDialog("删除路由", "确定删除该反代路由吗？删除后立即生效。", async () => {
          await API.deleteRoute(id);
          UI.toast("路由已删除");
          await this.loadRoutes();
        }, true);
      };
    });

    document.querySelectorAll("[data-purge-route]").forEach((btn) => {
      btn.onclick = async () => {
        const res = await API.purgeCache(Number(btn.dataset.purgeRoute));
        UI.toast(res.message);
      };
    });

    document.querySelectorAll("[data-probe-route]").forEach((btn) => {
      btn.onclick = async () => {
        btn.disabled = true;
        btn.textContent = "探测中...";
        try {
          const res = await API.probeRoute(Number(btn.dataset.probeRoute));
          const summary = (res.results || []).map((x) =>
            `${x.upstream_url}: ${x.healthy ? `✅ HTTP ${x.status_code} (${x.latency_ms}ms)` : `❌ ${x.last_error}`}`
          ).join(" | ");
          UI.toast(summary || "探测完成");
          await this.loadRoutes();
        } catch (err) {
          UI.toast(err.message, "error");
          btn.disabled = false;
          btn.textContent = "📡 测速探活";
        }
      };
    });

    // Certs
    const newCert = document.getElementById("btn-new-cert");
    if (newCert) newCert.onclick = () => this.openCertModal(null);
    document.querySelectorAll("[data-edit-cert]").forEach((btn) => {
      btn.onclick = () => {
        const c = State.certs.find((x) => x.id === Number(btn.dataset.editCert));
        if (c) this.openCertModal(c);
      };
    });
    document.querySelectorAll("[data-del-cert]").forEach((btn) => {
      btn.onclick = () => {
        const id = Number(btn.dataset.delCert);
        UI.confirmDialog("删除 HTTPS 证书", "确认删除该证书吗？", async () => {
          await API.deleteCert(id);
          UI.toast("证书已删除");
          await this.loadCerts();
        }, true);
      };
    });

    const kpiOnline = document.getElementById("kpi-online-ips");
    if (kpiOnline) {
      kpiOnline.onclick = () => {
        State.tab = "online";
        State.logSubTab = "online";
        this.loadTab("online");
      };
    }
    const dashAllIps = document.getElementById("btn-dash-all-ips");
    if (dashAllIps) {
      dashAllIps.onclick = () => {
        State.tab = "online";
        State.logSubTab = "online";
        this.loadTab("online");
      };
    }

    // Logs, Online IPs & Bans
    document.querySelectorAll("[data-log-sub]").forEach((btn) => {
      btn.onclick = () => {
        const nextSub = btn.dataset.logSub;
        State.logSubTab = nextSub;
        State.tab = nextSub === "access" ? "logs" : "online";
        this.loadLogs(false);
      };
    });
    const reloadLogs = document.getElementById("btn-reload-logs");
    if (reloadLogs) reloadLogs.onclick = () => this.loadLogs(false);
    const clearLogs = document.getElementById("btn-clear-logs");
    if (clearLogs) {
      clearLogs.onclick = () => {
        UI.confirmDialog("清空访问日志", "确定清空当前内存中的实时访问日志吗？", async () => {
          const res = await API.clearLogs();
          UI.toast(res.message);
          await this.loadLogs(false);
        }, true);
      };
    }
    const bindLiveSearch = (elId, onVal) => {
      const el = document.getElementById(elId);
      if (!el) return;
      const run = () => {
        const pos = el.selectionStart ?? el.value.length;
        onVal(el.value);
        this.loadLogs(false).then(() => {
          const next = document.getElementById(elId);
          if (next) {
            next.focus();
            try { next.setSelectionRange(pos, pos); } catch {}
          }
        });
      };
      el.oninput = () => {
        clearTimeout(State.searchTimer);
        State.searchTimer = setTimeout(run, 260);
      };
      el.onchange = () => {
        clearTimeout(State.searchTimer);
        run();
      };
    };
    bindLiveSearch("log-q", (v) => { State.logFilter.q = v; });
    const logRoute = document.getElementById("log-route");
    if (logRoute) logRoute.onchange = () => { State.logFilter.route_id = logRoute.value; this.loadLogs(false); };
    const logMethod = document.getElementById("log-method");
    if (logMethod) logMethod.onchange = () => { State.logFilter.method = logMethod.value; this.loadLogs(false); };
    const logStatus = document.getElementById("log-status");
    if (logStatus) logStatus.onchange = () => { State.logFilter.status = logStatus.value; this.loadLogs(false); };
    const logSince = document.getElementById("log-since");
    if (logSince) logSince.onchange = () => { State.logFilter.since = logSince.value; this.loadLogs(false); };

    bindLiveSearch("online-q", (v) => { State.onlineFilter.q = v; });
    const onlineWin = document.getElementById("online-window");
    if (onlineWin) onlineWin.onchange = () => { State.onlineFilter.window = onlineWin.value; this.loadLogs(false); };
    const onlineSort = document.getElementById("online-sort");
    if (onlineSort) onlineSort.onchange = () => { State.onlineFilter.sort = onlineSort.value; this.loadLogs(false); };

    document.querySelectorAll("[data-filter-ip]").forEach((btn) => {
      btn.onclick = () => {
        State.logFilter.q = btn.dataset.filterIp;
        State.tab = "logs";
        State.logSubTab = "access";
        this.loadLogs(false);
      };
    });

    document.querySelectorAll("[data-ban-ip]").forEach((btn) => {
      btn.onclick = () => {
        const ip = btn.dataset.banIp;
        UI.confirmDialog("封禁客户端 IP", `确定全站封禁 ${ip} 吗？封禁后该 IP 的请求将立即返回 403。`, async () => {
          const res = await API.banIP(ip, "日志/在线IP面板一键封禁", 0);
          UI.toast(res.message);
          if (State.tab === "dashboard") await this.loadDashboard(false);
          else await this.loadLogs(false);
        }, true);
      };
    });

    document.querySelectorAll("[data-unban-ip]").forEach((btn) => {
      btn.onclick = async () => {
        const res = await API.unbanIP(btn.dataset.unbanIp);
        UI.toast(res.message);
        if (State.tab === "dashboard") await this.loadDashboard(false);
        else await this.loadLogs(false);
      };
    });

    const banForm = document.getElementById("ban-form");
    if (banForm) {
      banForm.onsubmit = async (e) => {
        e.preventDefault();
        const fd = new FormData(banForm);
        try {
          const res = await API.banIP(fd.get("ip"), fd.get("reason"), Number(fd.get("ttl_minutes") || 0));
          UI.toast(res.message);
          banForm.reset();
          await this.loadLogs(false);
        } catch (err) {
          UI.toast(err.message, "error");
        }
      };
    }

    document.querySelectorAll("[data-log-detail]").forEach((btn) => {
      btn.onclick = () => {
        const l = State.logs[Number(btn.dataset.logDetail)];
        if (!l) return;
        UI.openModal(`
          <div class="modal-panel" style="max-width:560px;">
            <div class="modal-header"><h3>请求详情 #${l.id}</h3><button class="btn btn-sm" id="ld-x">✕</button></div>
            <div class="modal-body" style="font-size:13px;display:flex;flex-direction:column;gap:8px;">
              <div><strong>时间：</strong><span class="mono">${UI.esc(new Date(l.time).toLocaleString("zh-CN"))}</span></div>
              <div><strong>客户端 IP：</strong><span class="mono">${UI.esc(l.client_ip)}</span></div>
              <div><strong>IP 归属地：</strong>${UI.esc(l.geo || "未知")}</div>
              <div><strong>命中路由：</strong>${UI.esc(l.route_name || "-")}</div>
              <div><strong>方法 / 域名：</strong><span class="mono">${UI.esc(l.method)} ${UI.esc(l.host)}</span></div>
              <div><strong>完整路径：</strong><div class="sub-box mono" style="margin:4px 0 0;word-break:break-all;">${UI.esc(l.path)}</div></div>
              <div><strong>状态 / 缓存 / 耗时：</strong>${UI.statusBadge(l.status)} ${UI.cacheBadge(l.cache_status)} <span class="mono">${l.latency_ms} ms · ${UI.fmtBytes(l.bytes_out)}</span></div>
              <div><strong>回源上游：</strong><span class="mono">${UI.esc(l.upstream || "-")}</span></div>
              <div><strong>User-Agent：</strong><div class="sub-box mono" style="margin:4px 0 0;word-break:break-all;font-size:12px;">${UI.esc(l.user_agent || "-")}</div></div>
              ${l.error ? `<div><strong>错误信息：</strong><div class="sub-box mono" style="margin:4px 0 0;color:var(--danger);word-break:break-all;">${UI.esc(l.error)}</div></div>` : ""}
            </div>
            <div class="modal-footer">
              <button class="btn btn-danger btn-sm" id="ld-ban">🚫 封禁此 IP</button>
              <button class="btn btn-sm" id="ld-close">关闭</button>
            </div>
          </div>
        `);
        document.getElementById("ld-x").onclick = () => UI.closeModal();
        document.getElementById("ld-close").onclick = () => UI.closeModal();
        document.getElementById("ld-ban").onclick = async () => {
          try {
            const res = await API.banIP(l.client_ip, "详情弹窗一键封禁", 0);
            UI.closeModal();
            UI.toast(res.message);
            await this.loadLogs(false);
          } catch (err) {
            UI.toast(err.message, "error");
          }
        };
      };
    });

    // Settings
    const sForm = document.getElementById("settings-form");
    if (sForm) {
      sForm.onsubmit = async (e) => {
        e.preventDefault();
        const fd = new FormData(sForm);
        try {
          const res = await API.saveSettings({
            site_title: fd.get("site_title"),
            max_idle_conns_per_host: Number(fd.get("max_idle_conns_per_host")),
            idle_conn_timeout_sec: Number(fd.get("idle_conn_timeout_sec")),
            cache_max_entries: Number(fd.get("cache_max_entries")),
            cache_max_memory_mb: Number(fd.get("cache_max_memory_mb")),
            log_ring_size: Number(fd.get("log_ring_size")),
            default_block_status: Number(fd.get("default_block_status")),
            enable_http2_upstream: sForm.querySelector("[name='enable_http2_upstream']").checked,
            hide_server_banner: sForm.querySelector("[name='hide_server_banner']").checked,
            gzip_enabled: sForm.querySelector("[name='gzip_enabled']").checked,
            gzip_min_length: Number(fd.get("gzip_min_length")),
            gzip_comp_level: Number(fd.get("gzip_comp_level")),
            gzip_types: String(fd.get("gzip_types") || "").split(/[\s,]+/).filter(Boolean),
          });
          State.settings = res.settings;
          UI.toast(res.message);
          this.render();
        } catch (err) {
          UI.toast(err.message, "error");
        }
      };
    }

    const importBtn = document.getElementById("btn-import-json");
    const importInput = document.getElementById("import-file-input");
    if (importBtn && importInput) {
      importBtn.onclick = () => importInput.click();
      importInput.onchange = async () => {
        const file = importInput.files?.[0];
        if (!file) return;
        try {
          const text = await file.text();
          const parsed = JSON.parse(text);
          const res = await API.importConfig(parsed);
          UI.toast(res.message);
          await this.loadTab("routes");
        } catch (err) {
          UI.toast("导入失败：" + err.message, "error");
        }
      };
    }

    const pwdForm = document.getElementById("pwd-form");
    if (pwdForm) {
      pwdForm.onsubmit = async (e) => {
        e.preventDefault();
        const fd = new FormData(pwdForm);
        try {
          const res = await API.changePassword(fd.get("old_password"), fd.get("new_password"));
          UI.toast(res.message);
          pwdForm.reset();
        } catch (err) {
          UI.toast(err.message, "error");
        }
      };
    }
  },

  accProPreset() {
    return {
      id: 0,
      name: "acc-pro 客户端 API 反代 (api9.seox9.com)",
      enabled: true,
      domains: ["*"],
      listen_port: 0,
      path_prefix: "/",
      strip_prefix: false,
      force_https: false,
      load_balance: "failover",
      health_check_path: "",
      health_interval_sec: 300,
      connect_timeout_sec: 6,
      response_timeout_sec: 25,
      retry_count: 2,
      retry_post_on_conn_err: true,
      preserve_host: false,
      real_ip_header: "",
      rate_limit_rpm: 240,
      rate_limit_burst: 60,
      allowed_paths: ["/9f3k2m/"],
      blocked_paths: ["/.env", "/wp-login.php", "/api/v1", "/admin"],
      ip_whitelist: [],
      ip_blacklist: [],
      upstreams: [
        {
          url: "https://api9.seox9.com",
          weight: 10,
          backup: false,
          sni: "api9.seox9.com",
          host_header: "api9.seox9.com",
          insecure_tls: false,
          upstream_proxy: "",
          enabled: true,
        },
        {
          url: "https://158.178.232.1",
          weight: 5,
          backup: true,
          sni: "wordpress.ai-jd.vip",
          host_header: "wordpress.ai-jd.vip",
          insecure_tls: false,
          upstream_proxy: "",
          enabled: true,
        },
      ],
      cache_rules: [
        { path_prefix: "/9f3k2m/g0c", exact: true, ttl_seconds: 60, ignore_origin_nocache: true, max_body_kb: 256 },
        { path_prefix: "/9f3k2m/", exact: false, ttl_seconds: 0, ignore_origin_nocache: false, max_body_kb: 256 },
      ],
      req_headers_set: {},
      resp_headers_set: {},
      resp_headers_strip: ["Server", "X-Powered-By"],
      websocket_enabled: true,
      note: "按 acc-pro 客户端专用 /9f3k2m/* 全部 38 个接口反代（登录/拉节点s9m/订阅s8b/订单支付/工单/公告等），仅缓存 g0c 60秒，屏蔽 /api/v1 及扫描器",
    };
  },

  openRouteModal(existing) {
    const isEdit = !!(existing && existing.id > 0);
    const r = existing ? JSON.parse(JSON.stringify(existing)) : {
      id: 0,
      name: "",
      enabled: true,
      domains: ["*"],
      listen_port: 0,
      path_prefix: "/",
      strip_prefix: false,
      force_https: false,
      load_balance: "failover",
      health_check_path: "",
      health_interval_sec: 300,
      connect_timeout_sec: 6,
      response_timeout_sec: 25,
      retry_count: 2,
      retry_post_on_conn_err: true,
      preserve_host: false,
      real_ip_header: "X-Forwarded-For",
      rate_limit_rpm: 0,
      rate_limit_burst: 30,
      allowed_paths: [],
      blocked_paths: [],
      ip_whitelist: [],
      ip_blacklist: [],
      upstreams: [{ url: "", weight: 10, backup: false, sni: "", host_header: "", insecure_tls: false, upstream_proxy: "", enabled: true }],
      cache_rules: [],
      req_headers_set: {},
      resp_headers_set: {},
      resp_headers_strip: ["Server", "X-Powered-By"],
      websocket_enabled: true,
      note: "",
    };

    const renderUpstreams = () => {
      const box = document.getElementById("upstreams-box");
      if (!box) return;
      box.innerHTML = r.upstreams.map((u, idx) => `
        <div class="sub-box" data-up-idx="${idx}">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
            <strong>上游源站 #${idx + 1}</strong>
            <div style="display:flex;gap:6px;">
              <button type="button" class="btn btn-sm" data-test-up="${idx}">📡 测试连通</button>
              ${r.upstreams.length > 1 ? `<button type="button" class="btn btn-danger btn-sm" data-rm-up="${idx}">移除</button>` : ""}
            </div>
          </div>
          <div class="grid-2">
            <div class="form-group">
              <label class="form-label">上游地址 (支持 IP 或域名) *</label>
              <input class="input mono" data-up-field="url" data-idx="${idx}" placeholder="https://158.178.232.1" value="${UI.esc(u.url)}">
            </div>
            <div class="form-group">
              <label class="form-label">跳板代理 (可选 SOCKS5 / HTTP)</label>
              <input class="input mono" data-up-field="upstream_proxy" data-idx="${idx}" placeholder="socks5://127.0.0.1:1080" value="${UI.esc(u.upstream_proxy || "")}">
            </div>
          </div>
          <div class="grid-2">
            <div class="form-group">
              <label class="form-label">回源 Host 头 (反代 IP 必填)</label>
              <input class="input mono" data-up-field="host_header" data-idx="${idx}" placeholder="wordpress.ai-jd.vip" value="${UI.esc(u.host_header || "")}">
            </div>
            <div class="form-group">
              <label class="form-label">TLS SNI 域名 (反代 HTTPS IP 必填)</label>
              <input class="input mono" data-up-field="sni" data-idx="${idx}" placeholder="wordpress.ai-jd.vip" value="${UI.esc(u.sni || "")}">
            </div>
          </div>
          <div style="display:flex;gap:14px;flex-wrap:wrap;">
            <label class="checkbox-line"><input type="checkbox" data-up-bool="enabled" data-idx="${idx}" ${u.enabled ? "checked" : ""}><span>启用</span></label>
            <label class="checkbox-line"><input type="checkbox" data-up-bool="backup" data-idx="${idx}" ${u.backup ? "checked" : ""}><span>备用线路（主全挂才用）</span></label>
            <label class="checkbox-line"><input type="checkbox" data-up-bool="insecure_tls" data-idx="${idx}" ${u.insecure_tls ? "checked" : ""}><span>跳过源站 TLS 证书校验</span></label>
          </div>
        </div>
      `).join("");

      box.querySelectorAll("[data-up-field]").forEach((inp) => {
        inp.oninput = () => { r.upstreams[Number(inp.dataset.idx)][inp.dataset.upField] = inp.value; };
      });
      box.querySelectorAll("[data-up-bool]").forEach((cb) => {
        cb.onchange = () => { r.upstreams[Number(cb.dataset.idx)][cb.dataset.upBool] = cb.checked; };
      });
      box.querySelectorAll("[data-rm-up]").forEach((btn) => {
        btn.onclick = () => { r.upstreams.splice(Number(btn.dataset.rmUp), 1); renderUpstreams(); };
      });
      box.querySelectorAll("[data-test-up]").forEach((btn) => {
        btn.onclick = async () => {
          const u = r.upstreams[Number(btn.dataset.testUp)];
          const hc = document.getElementById("rf-hc-path")?.value || "/";
          btn.disabled = true;
          btn.textContent = "测试中...";
          try {
            const res = await API.probeAdHoc(u, hc);
            const h = res.result;
            UI.toast(h.healthy ? `连通成功：HTTP ${h.status_code}，延迟 ${h.latency_ms}ms` : `连接失败：${h.last_error}`, h.healthy ? "ok" : "error");
          } catch (err) {
            UI.toast(err.message, "error");
          } finally {
            btn.disabled = false;
            btn.textContent = "📡 测试连通";
          }
        };
      });
    };

    const renderCaches = () => {
      const box = document.getElementById("caches-box");
      if (!box) return;
      if (r.cache_rules.length === 0) {
        box.innerHTML = `<div style="font-size:12px;color:var(--text-muted);margin-bottom:8px;">暂无缓存规则（默认全动态透传）。</div>`;
        return;
      }
      box.innerHTML = r.cache_rules.map((c, idx) => `
        <div class="sub-box">
          <div class="grid-3">
            <div class="form-group" style="margin-bottom:6px;">
              <label class="form-label">路径</label>
              <input class="input mono" data-c-field="path_prefix" data-idx="${idx}" placeholder="/9f3k2m/g0c" value="${UI.esc(c.path_prefix)}">
            </div>
            <div class="form-group" style="margin-bottom:6px;">
              <label class="form-label">TTL 秒 (0=显式不缓存)</label>
              <input class="input" type="number" data-c-num="ttl_seconds" data-idx="${idx}" value="${c.ttl_seconds}">
            </div>
            <div class="form-group" style="margin-bottom:6px;display:flex;align-items:flex-end;">
              <button type="button" class="btn btn-danger btn-sm" data-rm-c="${idx}">删除此条</button>
            </div>
          </div>
          <div style="display:flex;gap:14px;flex-wrap:wrap;">
            <label class="checkbox-line"><input type="checkbox" data-c-bool="exact" data-idx="${idx}" ${c.exact ? "checked" : ""}><span>精确匹配路径</span></label>
            <label class="checkbox-line"><input type="checkbox" data-c-bool="ignore_origin_nocache" data-idx="${idx}" ${c.ignore_origin_nocache ? "checked" : ""}><span>忽略源站 no-cache 头</span></label>
          </div>
        </div>
      `).join("");
      box.querySelectorAll("[data-c-field]").forEach((inp) => {
        inp.oninput = () => { r.cache_rules[Number(inp.dataset.idx)][inp.dataset.cField] = inp.value; };
      });
      box.querySelectorAll("[data-c-num]").forEach((inp) => {
        inp.oninput = () => { r.cache_rules[Number(inp.dataset.idx)][inp.dataset.cNum] = Number(inp.value); };
      });
      box.querySelectorAll("[data-c-bool]").forEach((cb) => {
        cb.onchange = () => { r.cache_rules[Number(cb.dataset.idx)][cb.dataset.cBool] = cb.checked; };
      });
      box.querySelectorAll("[data-rm-c]").forEach((btn) => {
        btn.onclick = () => { r.cache_rules.splice(Number(btn.dataset.rmC), 1); renderCaches(); };
      });
    };

    UI.openModal(`
      <div class="modal-panel">
        <div class="modal-header">
          <h3>${isEdit ? `编辑路由：${UI.esc(r.name)}` : "新建反代路由（保存即热生效）"}</h3>
          <button class="btn btn-sm" id="rm-close">✕</button>
        </div>
        <div class="modal-body">
          <form id="route-form">
            <div class="grid-2">
              <div class="form-group">
                <label class="form-label">路由名称 *</label>
                <input class="input" name="name" required placeholder="例如：acc-pro 国内加速反代" value="${UI.esc(r.name)}">
              </div>
              <div class="form-group">
                <label class="form-label">匹配入口域名（逗号分隔，* 表示全部）</label>
                <input class="input mono" name="domains" placeholder="cn-api.ai-jd.vip, *" value="${UI.esc((r.domains || []).join(", "))}">
              </div>
            </div>

            <div class="grid-3">
              <div class="form-group">
                <label class="form-label">独立监听端口 (0=全局端口)</label>
                <input class="input" type="number" name="listen_port" value="${r.listen_port || 0}">
              </div>
              <div class="form-group">
                <label class="form-label">负载均衡 / 切线策略</label>
                <select class="select" name="load_balance">
                  <option value="failover" ${r.load_balance === "failover" ? "selected" : ""}>主备故障自动切换</option>
                  <option value="lowest_latency" ${r.load_balance === "lowest_latency" ? "selected" : ""}>最低延迟优先</option>
                  <option value="round_robin" ${r.load_balance === "round_robin" ? "selected" : ""}>轮询均衡</option>
                </select>
              </div>
              <div class="form-group">
                <label class="form-label">失败自动重试次数</label>
                <input class="input" type="number" name="retry_count" min="0" max="5" value="${r.retry_count ?? 2}">
              </div>
            </div>

            <div style="display:flex;justify-content:space-between;align-items:center;margin:10px 0 8px;">
              <strong style="font-size:13.5px;">上游源站列表（支持多源站容灾 + 跳板代理）</strong>
              <button type="button" class="btn btn-sm" id="btn-add-up">＋ 添加上游</button>
            </div>
            <div id="upstreams-box"></div>

            <div style="display:flex;justify-content:space-between;align-items:center;margin:14px 0 8px;">
              <strong style="font-size:13.5px;">边缘微缓存规则（含单飞防击穿，登录态请求绝不缓存）</strong>
              <button type="button" class="btn btn-sm" id="btn-add-cache">＋ 添加缓存规则</button>
            </div>
            <div id="caches-box"></div>

            <div class="grid-2">
              <div class="form-group">
                <label class="form-label">主动探活路径（留空=关闭定时探活）</label>
                <input class="input mono" id="rf-hc-path" name="health_check_path" placeholder="留空关闭；如需探活可填 /9f3k2m/g0c" value="${UI.esc(r.health_check_path || "")}">
                <div class="form-hint">留空仅靠真实流量被动熔断切换，不主动刷源站；填写后也会在空闲或已有真实流量时自动跳过</div>
              </div>
              <div class="form-group">
                <label class="form-label">主动探活间隔 (秒，默认 300)</label>
                <input class="input" type="number" min="10" name="health_interval_sec" value="${r.health_interval_sec || 300}">
                <div class="form-hint">仅在填了探活路径且无近期真实流量 / 故障恢复时探测，复用上游长连接</div>
              </div>
            </div>

            <div class="grid-2">
              <div class="form-group">
                <label class="form-label">连接超时 (秒)</label>
                <input class="input" type="number" name="connect_timeout_sec" value="${r.connect_timeout_sec || 6}">
              </div>
              <div class="form-group">
                <label class="form-label">回源响应超时 (秒)</label>
                <input class="input" type="number" name="response_timeout_sec" value="${r.response_timeout_sec || 25}">
              </div>
            </div>

            <div class="grid-2">
              <div class="form-group">
                <label class="form-label">仅允许路径前缀（白名单，逗号分隔，留空=整站全部反代）</label>
                <input class="input mono" name="allowed_paths" placeholder="/9f3k2m/" value="${UI.esc((r.allowed_paths || []).join(", "))}">
                <div class="form-hint">填 <span class="mono">/9f3k2m/</span> 即完整反代 acc-pro 全部 38 个客户端接口（登录/拉节点/订阅/下单/支付/工单等）</div>
              </div>
              <div class="form-group">
                <label class="form-label">屏蔽路径前缀（逗号分隔）</label>
                <input class="input mono" name="blocked_paths" placeholder="/.env, /wp-login.php, /api/v1, /admin" value="${UI.esc((r.blocked_paths || []).join(", "))}">
                <div class="form-hint">命中后直接在中转机拦截，不打海外源站</div>
              </div>
            </div>

            <div class="grid-3">
              <div class="form-group">
                <label class="form-label">单 IP 限流 (次/分, 0不限)</label>
                <input class="input" type="number" name="rate_limit_rpm" value="${r.rate_limit_rpm || 0}">
              </div>
              <div class="form-group">
                <label class="form-label">限流突发容量</label>
                <input class="input" type="number" name="rate_limit_burst" value="${r.rate_limit_burst || 30}">
              </div>
              <div class="form-group">
                <label class="form-label">信任真实 IP 头（直连公网请留空）</label>
                <input class="input mono" name="real_ip_header" placeholder="前端挂CDN/Nginx才填 X-Forwarded-For" value="${UI.esc(r.real_ip_header || "")}">
              </div>
            </div>

            <div class="grid-2">
              <div class="form-group">
                <label class="form-label">IP 黑名单 (IP/CIDR 逗号分隔)</label>
                <input class="input mono" name="ip_blacklist" placeholder="1.2.3.4, 10.0.0.0/8" value="${UI.esc((r.ip_blacklist || []).join(", "))}">
              </div>
              <div class="form-group">
                <label class="form-label">剥离响应头 (逗号分隔)</label>
                <input class="input mono" name="resp_headers_strip" value="${UI.esc((r.resp_headers_strip || []).join(", "))}">
              </div>
            </div>

            <div style="display:flex;gap:14px;flex-wrap:wrap;margin-bottom:12px;">
              <label class="checkbox-line"><input type="checkbox" name="enabled" ${r.enabled ? "checked" : ""}><span>启用此路由</span></label>
              <label class="checkbox-line"><input type="checkbox" name="preserve_host" ${r.preserve_host ? "checked" : ""}><span>透传原始 Host</span></label>
              <label class="checkbox-line"><input type="checkbox" name="force_https" ${r.force_https ? "checked" : ""}><span>HTTP 跳转 HTTPS</span></label>
              <label class="checkbox-line"><input type="checkbox" name="websocket_enabled" ${r.websocket_enabled ? "checked" : ""}><span>支持 WebSocket</span></label>
            </div>

            <div class="form-group">
              <label class="form-label">备注</label>
              <input class="input" name="note" value="${UI.esc(r.note || "")}">
            </div>
          </form>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn" id="rm-cancel">取消</button>
          <button type="button" class="btn btn-primary" id="rm-save">💾 保存并立即生效</button>
        </div>
      </div>
    `);

    renderUpstreams();
    renderCaches();

    document.getElementById("rm-close").onclick = () => UI.closeModal();
    document.getElementById("rm-cancel").onclick = () => UI.closeModal();
    document.getElementById("btn-add-up").onclick = () => {
      r.upstreams.push({ url: "", weight: 10, backup: false, sni: "", host_header: "", insecure_tls: false, upstream_proxy: "", enabled: true });
      renderUpstreams();
    };
    document.getElementById("btn-add-cache").onclick = () => {
      r.cache_rules.push({ path_prefix: "/9f3k2m/g0c", exact: true, ttl_seconds: 60, ignore_origin_nocache: true, max_body_kb: 256 });
      renderCaches();
    };

    const splitCSV = (v) => String(v || "").split(",").map((x) => x.trim()).filter(Boolean);

    document.getElementById("rm-save").onclick = async () => {
      const form = document.getElementById("route-form");
      const fd = new FormData(form);
      const payload = {
        ...r,
        name: fd.get("name"),
        domains: splitCSV(fd.get("domains")),
        listen_port: Number(fd.get("listen_port") || 0),
        load_balance: fd.get("load_balance"),
        retry_count: Number(fd.get("retry_count") || 0),
        health_check_path: String(fd.get("health_check_path") || "").trim(),
        health_interval_sec: Number(fd.get("health_interval_sec") || 300),
        connect_timeout_sec: Number(fd.get("connect_timeout_sec") || 6),
        response_timeout_sec: Number(fd.get("response_timeout_sec") || 25),
        allowed_paths: splitCSV(fd.get("allowed_paths")),
        blocked_paths: splitCSV(fd.get("blocked_paths")),
        rate_limit_rpm: Number(fd.get("rate_limit_rpm") || 0),
        rate_limit_burst: Number(fd.get("rate_limit_burst") || 30),
        real_ip_header: fd.get("real_ip_header"),
        ip_blacklist: splitCSV(fd.get("ip_blacklist")),
        resp_headers_strip: splitCSV(fd.get("resp_headers_strip")),
        enabled: form.querySelector("[name='enabled']").checked,
        preserve_host: form.querySelector("[name='preserve_host']").checked,
        force_https: form.querySelector("[name='force_https']").checked,
        websocket_enabled: form.querySelector("[name='websocket_enabled']").checked,
        note: fd.get("note"),
      };
      try {
        const res = isEdit ? await API.updateRoute(r.id, payload) : await API.createRoute(payload);
        UI.closeModal();
        UI.toast(res.message || "已保存并热生效");
        if (res.warnings && res.warnings.length) {
          UI.toast("提示：" + res.warnings.join("; "), "error");
        }
        await this.loadRoutes();
      } catch (err) {
        UI.toast(err.message, "error");
      }
    };
  },

  openCertModal(existing) {
    const isEdit = !!(existing && existing.id > 0);
    UI.openModal(`
      <div class="modal-panel" style="max-width:600px;">
        <div class="modal-header">
          <h3>${isEdit ? "更新 HTTPS 证书" : "新增 HTTPS 证书（动态 SNI）"}</h3>
          <button class="btn btn-sm" id="cm-close">✕</button>
        </div>
        <div class="modal-body">
          <form id="cert-form">
            <div class="form-group">
              <label class="form-label">证书备注名（留空自动取证书域名）</label>
              <input class="input" name="name" value="${UI.esc(existing?.name || "")}" placeholder="例如：*.ai-jd.vip">
            </div>
            <div class="form-group">
              <label class="form-label">证书公钥 / Fullchain PEM *</label>
              <textarea class="textarea mono" name="cert_pem" rows="6" placeholder="-----BEGIN CERTIFICATE-----">${UI.esc(existing?.cert_pem || "")}</textarea>
            </div>
            <div class="form-group">
              <label class="form-label">证书私钥 Private Key PEM ${isEdit ? "(留空保持原私钥不变)" : "*"}</label>
              <textarea class="textarea mono" name="key_pem" rows="5" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>
            </div>
            <label class="checkbox-line">
              <input type="checkbox" name="enabled" ${existing ? (existing.enabled ? "checked" : "") : "checked"}>
              <span>启用此证书</span>
            </label>
          </form>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn" id="cm-cancel">取消</button>
          <button type="button" class="btn btn-primary" id="cm-save">保存并热加载</button>
        </div>
      </div>
    `);
    document.getElementById("cm-close").onclick = () => UI.closeModal();
    document.getElementById("cm-cancel").onclick = () => UI.closeModal();
    document.getElementById("cm-save").onclick = async () => {
      const form = document.getElementById("cert-form");
      const fd = new FormData(form);
      const body = {
        name: fd.get("name"),
        cert_pem: fd.get("cert_pem"),
        key_pem: fd.get("key_pem"),
        enabled: form.querySelector("[name='enabled']").checked,
      };
      try {
        const res = isEdit ? await API.updateCert(existing.id, body) : await API.createCert(body);
        UI.closeModal();
        UI.toast(res.message);
        await this.loadCerts();
      } catch (err) {
        UI.toast(err.message, "error");
      }
    };
  },
};

document.addEventListener("DOMContentLoaded", () => App.init());
