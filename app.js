"use strict";

const DEFAULT_INTERVAL = 5;
const MIN_INTERVAL = 2;
const MAX_INTERVAL = 300;

/* ================== i18n ================== */
const I18N = {
  zh: {
    title: "🛡 Net Guard 监控",
    subtitle: "使用 API Token 登录",
    signIn: "登录",
    logout: "登出",
    lang: "EN",
    connecting: "连接中…",
    connected: "已连接",
    connectionLost: "连接断开",
    services: "服务状态",
    recentAlerts: "告警",
    baselineInfo: "基线: {entries} 条 · 已学习: {learned} 条",
    start: "启动",
    stop: "停止",
    restart: "重启",
    learnMode: "学习模式",
    idle: "空闲",
    learning: "学习中",
    startLearn: "开始学习",
    min10: "10 分钟",
    min30: "30 分钟",
    hour1: "1 小时",
    active: "运行中",
    inactive: "已停止",
    noAlerts: "没有符合条件的告警。",
    refresh: "刷新:",
    seconds: "秒",
    nextIn: "下次 {n} 秒后",
    paused: "已暂停",
    pause: "⏸ 暂停",
    resume: "▶ 继续",
    criticalBanner: "有 {n} 条严重告警需处理",
    highBanner: "有 {n} 条高危告警",
    criticalBannerAction: "需立即调查。",
    highBannerAction: "请尽快查看。",
    severity: { CRITICAL: "严重", HIGH: "高危", MEDIUM: "中危" },
    alertTypes: {
      shell_outbound: "Shell/网络工具外连",
      suspicious_port: "外连命中高危端口",
      web_outbound: "Web 进程异常外连",
      new_connection: "未在基线中的外连",
      shell_exec: "Shell 解释器启动",
      legacy: "旧格式告警",
    },
    alertTemplates: {
      shell_outbound: "{comm} (pid={pid}, exe={exe}) → {remote_ip}:{remote_port}",
      suspicious_port: "{comm} (pid={pid}, exe={exe}) → {remote_ip}:{remote_port}",
      web_outbound: "{comm} (pid={pid}, exe={exe}) → {remote_ip}:{remote_port}",
      new_connection: "{comm} (pid={pid}, exe={exe}) → {remote_ip}:{remote_port}",
      shell_exec: "{comm} (pid={pid}, ppid={ppid}, exe={exe})",
    },
    filters: {
      severityFilter: "严重级别:",
      allTime: "全部",
      last1h: "最近 1 小时",
      last6h: "最近 6 小时",
      last24h: "最近 24 小时",
      last7d: "最近 7 天",
      clearAll: "清空日志",
      clearConfirm: "确认删除所有告警日志？此操作不可恢复。",
      clearSuccess: "已清空 {n} 条告警",
      showing: "显示 {shown} / {total}",
    },
    token: {
      hintTitle: "在服务器上获取 API Token:",
      hintAlt: "如果 /run 文件不存在（旧版本）:",
      hintWarn: "⚠ 只粘贴 Token 的值。不要有空格，不要有 'API TOKEN:' 前缀，不要整行日志。",
      placeholder: "在此粘贴 Token",
      empty: "Token 不能为空。",
      hasSpace: "Token 不能包含空格。你可能粘贴了整行日志。",
      hasColon: "Token 不能包含 ':'。请去掉 'API TOKEN:' 前缀。",
      tooShort: "Token 太短（{n} 个字符）。请复制完整值。",
      rejected: "Token 被拒绝 (401)。请重新运行 `sudo cat /run/net-guard/api_token` — 每次 net-guard-api 重启都会换新 Token。",
      networkError: "网络错误: {msg}",
    },
    responder: {
      title: "🛡 阻断策略（fail2ban 风格）",
      enable: "启用自动阻断",
      enabled: "已启用",
      disabled: "已关闭",
      backend: "防火墙后端:",
      banSeconds: "封禁时长（秒，0=永久）:",
      whitelist: "白名单（IP/CIDR，每行一个）:",
      saveWhitelist: "保存白名单",
      saveSuccess: "阻断策略已更新",
      saveFailed: "保存失败: ",
      bannedTitle: "当前已封禁 IP",
      bannedEmpty: "暂无封禁记录。",
      extended: "已延长 {n} 次",
      bannedAt: "封禁于",
      reason: "原因",
      unsavedHint: "（有未保存的修改）",
      whitelistPlaceholder: "每行一个 IP 或 CIDR，例如：\n203.0.113.10\n10.0.0.0/8",
      killPid: "严重告警时直接终止违规进程 (SIGKILL)",
    },
    advice: {
      title: "📋 建议与提示",
      criticalTitle: "🚨 严重 — 立即处理",
      criticalItems: [
        "Shell 或网络工具（bash, sh, nc, socat, python, perl）发起外连。",
        "连接命中已知反弹 Shell / C2 端口（4444, 31337 等）。",
        "排查: ps -fp <pid>; ls -l /proc/<pid>/exe; cat /proc/<pid>/cmdline; ss -tnp.",
        "确认恶意: 隔离主机，保留证据，轮换凭据。",
      ],
      highTitle: "⚠ 高危 — 今天内调查",
      highItems: [
        "Web 用户（www-data, nginx, apache）向非标准端口外连 — 可能是 Webshell。",
        "服务进程执行了 Shell 解释器 — 可能是 cron/管理脚本，也可能是攻击者。",
        "核实命令行。如果是你未调度过的，按已被入侵处理。",
      ],
      mediumTitle: "🟡 中危 — 有空时核实",
      mediumItems: [
        "新连接不在基线中 — 大概率是合理的业务变更。",
        "与负责团队确认后，运行学习模式加入基线。",
      ],
      filterTitle: "筛选与清空",
      filterItems: [
        "使用严重级别复选框快速隐藏中/高危信息，聚焦严重告警。",
        "时间范围下拉框可以只看最近 1 小时、24 小时、7 天等。",
        "清空日志会删除服务器上的 alerts.log 全部内容，用于清理已处理的历史记录。",
      ],
      opsTitle: "运维最佳实践",
      opsItems: [
        "在低峰期运行学习模式，避免攻击流量被学进基线。",
        "每次学习后审核 /etc/net-guard/learned_baseline.json，合并到 baseline.json。",
        "面板绑定在 127.0.0.1；远程访问用 SSH 隧道，绝不要暴露 8443。",
        "如果面板无法访问: sudo systemctl restart net-guard-api，从 /run 读取新 Token。",
      ],
    },
  },
  en: {
    title: "🛡 Net Guard Monitor",
    subtitle: "Sign in with the API token",
    signIn: "Sign in",
    logout: "Logout",
    lang: "中文",
    connecting: "connecting…",
    connected: "connected",
    connectionLost: "connection lost",
    services: "Services",
    recentAlerts: "Alerts",
    baselineInfo: "Baseline: {entries} entries · Learned: {learned} entries",
    start: "Start",
    stop: "Stop",
    restart: "Restart",
    learnMode: "learn mode",
    idle: "idle",
    learning: "learning",
    startLearn: "Start learn",
    min10: "10 min",
    min30: "30 min",
    hour1: "1 hour",
    active: "active",
    inactive: "inactive",
    noAlerts: "No alerts matching the current filters.",
    refresh: "Refresh:",
    seconds: "s",
    nextIn: "next in {n}s",
    paused: "paused",
    pause: "⏸ Pause",
    resume: "▶ Resume",
    criticalBanner: "{n} CRITICAL alert(s) need attention",
    highBanner: "{n} HIGH severity alert(s)",
    criticalBannerAction: "Immediate investigation required.",
    highBannerAction: "Please review when you can.",
    severity: { CRITICAL: "CRITICAL", HIGH: "HIGH", MEDIUM: "MEDIUM" },
    alertTypes: {
      shell_outbound: "Shell/network tool outbound",
      suspicious_port: "Outbound to suspicious port",
      web_outbound: "Web process abnormal outbound",
      new_connection: "Connection not in baseline",
      shell_exec: "Shell interpreter exec",
      legacy: "Legacy alert",
    },
    alertTemplates: {
      shell_outbound: "{comm} (pid={pid}, exe={exe}) → {remote_ip}:{remote_port}",
      suspicious_port: "{comm} (pid={pid}, exe={exe}) → {remote_ip}:{remote_port}",
      web_outbound: "{comm} (pid={pid}, exe={exe}) → {remote_ip}:{remote_port}",
      new_connection: "{comm} (pid={pid}, exe={exe}) → {remote_ip}:{remote_port}",
      shell_exec: "{comm} (pid={pid}, ppid={ppid}, exe={exe})",
    },
    filters: {
      severityFilter: "Severity:",
      allTime: "All time",
      last1h: "Last 1 hour",
      last6h: "Last 6 hours",
      last24h: "Last 24 hours",
      last7d: "Last 7 days",
      clearAll: "Clear all",
      clearConfirm: "Delete all alert logs? This cannot be undone.",
      clearSuccess: "Cleared {n} alert(s)",
      showing: "Showing {shown} / {total}",
    },
    token: {
      hintTitle: "Get the API token on the server:",
      hintAlt: "If /run file is missing (older build):",
      hintWarn: "⚠ Paste ONLY the token value. No spaces, no 'API TOKEN:' prefix, no log line.",
      placeholder: "Paste token here",
      empty: "Token is empty.",
      hasSpace: "Token must not contain spaces. You probably pasted the whole log line.",
      hasColon: "Token must not contain ':'. Remove the 'API TOKEN:' prefix.",
      tooShort: "Token too short ({n} chars). Copy the full value.",
      rejected: "Token rejected (401). Run `sudo cat /run/net-guard/api_token` again — the token changes every time net-guard-api restarts.",
      networkError: "Network error: {msg}",
    },
    responder: {
      title: "🛡 Blocking policy (fail2ban style)",
      enable: "Enable auto-blocking",
      enabled: "enabled",
      disabled: "disabled",
      backend: "Firewall backend:",
      banSeconds: "Ban duration (s, 0=permanent):",
      whitelist: "Whitelist (IP/CIDR, one per line):",
      saveWhitelist: "Save whitelist",
      saveSuccess: "Blocking policy updated",
      saveFailed: "Save failed: ",
      bannedTitle: "Currently banned IPs",
      bannedEmpty: "No bans yet.",
      extended: "extended {n}×",
      bannedAt: "banned at",
      reason: "reason",
      unsavedHint: "(unsaved changes)",
      whitelistPlaceholder: "One IP or CIDR per line, e.g.:\n203.0.113.10\n10.0.0.0/8",
      killPid: "Kill offending process on CRITICAL (SIGKILL)",
    },
    advice: {
      title: "📋 Advice & Suggestions",
      criticalTitle: "🚨 CRITICAL — act now",
      criticalItems: [
        "Shell or network tool (bash, sh, nc, socat, python, perl) initiating an outbound connection.",
        "Connection to well-known reverse-shell / C2 ports (4444, 31337, etc.).",
        "Triage: ps -fp <pid>; ls -l /proc/<pid>/exe; cat /proc/<pid>/cmdline; ss -tnp.",
        "Confirmed malicious: isolate host, capture evidence, rotate credentials.",
      ],
      highTitle: "⚠ HIGH — investigate today",
      highItems: [
        "Web user (www-data, nginx, apache) outbound to a non-standard port — possible webshell.",
        "Shell interpreter executed by a service — could be cron/admin script, or attacker.",
        "Verify the command line. If it does not match anything you scheduled, treat as compromised.",
      ],
      mediumTitle: "🟡 MEDIUM — verify when convenient",
      mediumItems: [
        "New connection not in baseline — probably a legitimate service change.",
        "Confirm with the owning team, then run learn mode to add it to baseline.",
      ],
      filterTitle: "Filters & clearing",
      filterItems: [
        "Use the severity checkboxes to hide MEDIUM/HIGH and focus on CRITICAL.",
        "Use the time-range dropdown to show last hour, 24 hours, 7 days, etc.",
        "Clear all deletes the entire alerts.log on the server — use it to discard already-handled history.",
      ],
      opsTitle: "Operational best practices",
      opsItems: [
        "Run learn mode during quiet hours so attacker traffic is not learned into baseline.",
        "After each learn session, review /etc/net-guard/learned_baseline.json and merge into baseline.json.",
        "Keep this dashboard bound to 127.0.0.1; use SSH tunnel for remote access — never expose 8443.",
        "If dashboard becomes unreachable: sudo systemctl restart net-guard-api and read the new token from /run.",
      ],
    },
  },
};

function t(key, vars) {
  const dict = I18N[state.lang] || I18N.zh;
  let val = dict;
  for (const p of key.split(".")) {
    val = val ? val[p] : undefined;
  }
  if (typeof val !== "string") return key;
  if (!vars) return val;
  return val.replace(/\{(\w+)\}/g, (_, k) =>
    vars[k] !== undefined ? String(vars[k]) : "{" + k + "}"
  );
}

/* ================== state ================== */
function loadInterval() {
  try {
    const v = parseInt(localStorage.getItem("ng_refresh_interval"), 10);
    if (!isNaN(v) && v >= MIN_INTERVAL && v <= MAX_INTERVAL) return v;
  } catch (_) {}
  return DEFAULT_INTERVAL;
}

function loadPaused() {
  try { return localStorage.getItem("ng_refresh_paused") === "1"; }
  catch (_) { return false; }
}

function loadLang() {
  try {
    const v = localStorage.getItem("ng_lang");
    if (v === "en" || v === "zh") return v;
  } catch (_) {}
  return "zh";
}

function loadSeverityFilter() {
  const def = { CRITICAL: true, HIGH: true, MEDIUM: true };
  try {
    for (const k of ["CRITICAL", "HIGH", "MEDIUM"]) {
      const v = localStorage.getItem("ng_severity_" + k);
      if (v === "0") def[k] = false;
      else if (v === "1") def[k] = true;
    }
  } catch (_) {}
  return def;
}

function loadTimeFilter() {
  try {
    const v = parseInt(localStorage.getItem("ng_time_filter"), 10);
    if (!isNaN(v) && v >= 0 && v <= 8760) return v;
  } catch (_) {}
  return 1;
}

const state = {
  token: sessionStorage.getItem("ng_token") || "",
  status: null,
  alerts: [],
  refreshTimer: null,
  countdownTimer: null,
  errorStreak: 0,
  refreshInterval: loadInterval(),
  refreshPaused: loadPaused(),
  nextRefreshAt: null,
  lastRefreshAt: null,
  lang: loadLang(),
  severityFilter: loadSeverityFilter(),
  timeFilterHours: loadTimeFilter(),
};

/* ================== responder UI state ==================
 * These flags protect user input from being overwritten by auto-refresh.
 */
const responderUi = {
  whitelistDirty: false,     // user typed in whitelist but hasn't saved yet
  whitelistFocused: false,   // user is actively editing whitelist
};

/* ================== safe DOM builder ================== */
function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  if (attrs) {
    for (const k of Object.keys(attrs)) {
      const v = attrs[k];
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k === "checked" || k === "selected" || k === "disabled") e[k] = Boolean(v);
      else if (k === "value") e.value = v;
      else if (k === "dataset" && typeof v === "object") Object.assign(e.dataset, v);
      else if (k.startsWith("on") && typeof v === "function") {
        e.addEventListener(k.slice(2).toLowerCase(), v);
      } else if (v === true) e.setAttribute(k, "");
      else e.setAttribute(k, String(v));
    }
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    if (typeof c === "string" || typeof c === "number") {
      e.appendChild(document.createTextNode(String(c)));
    } else if (c instanceof Node) {
      e.appendChild(c);
    }
  }
  return e;
}

function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

/* ================== API client ================== */
async function api(method, path, body, options = {}) {
  const opts = {
    method,
    headers: {
      "Authorization": "Bearer " + state.token,
      "Content-Type": "application/json",
    },
    credentials: "omit",
    referrerPolicy: "no-referrer",
    mode: "same-origin",
    cache: "no-store",
  };
  if (body !== undefined) opts.body = JSON.stringify(body);
  let res;
  try {
    res = await fetch(path, opts);
  } catch (e) {
    throw new Error("network error");
  }
  let data = {};
  try { data = await res.json(); } catch (_) {}
  if (res.status === 401) {
    if (!options.silent401) logout();
    throw new Error("unauthorized");
  }
  if (!res.ok) throw new Error((data && data.error) || ("HTTP " + res.status));
  return data;
}

/* ================== login ================== */
function renderLogin() {
  stopAllTimers();
  const app = document.getElementById("app");
  clear(app);

  const form = el("form", { class: "login-form" },
    el("h1", { text: t("title") }),
    el("p", { class: "subtitle", text: t("subtitle") }),
    el("div", { class: "hint-box" },
      el("p", { class: "hint-title", text: t("token.hintTitle") }),
      el("pre", { class: "cmd", text: "sudo cat /run/net-guard/api_token" }),
      el("p", { class: "hint-alt", text: t("token.hintAlt") }),
      el("pre", { class: "cmd",
        text: "sudo journalctl -u net-guard-api --no-pager | grep -oP 'API TOKEN:\\s*\\K\\S+' | tail -1" }),
      el("p", { class: "warn", text: t("token.hintWarn") }),
    ),
    el("input", {
      type: "password", id: "token-input",
      placeholder: t("token.placeholder"),
      autocomplete: "off", spellcheck: "false", required: true,
    }),
    el("button", { type: "submit", text: t("signIn") }),
    el("div", { id: "login-error", class: "error" }),
  );

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const input = document.getElementById("token-input");
    const errBox = document.getElementById("login-error");
    const token = (input.value || "").trim();
    errBox.textContent = "";
    if (!token) { errBox.textContent = t("token.empty"); return; }
    if (/\s/.test(token)) { errBox.textContent = t("token.hasSpace"); return; }
    if (token.includes(":")) { errBox.textContent = t("token.hasColon"); return; }
    if (token.length < 20) { errBox.textContent = t("token.tooShort", { n: token.length }); return; }
    state.token = token;
    try {
      await api("GET", "/api/status", undefined, { silent401: true });
      sessionStorage.setItem("ng_token", token);
      renderApp();
    } catch (e) {
      if (String(e.message).includes("unauthorized")) {
        errBox.textContent = t("token.rejected");
      } else {
        errBox.textContent = t("token.networkError", { msg: e.message });
      }
      state.token = "";
    }
  });

  app.appendChild(form);
  const input = document.getElementById("token-input");
  if (input) input.focus();
}

function logout() {
  sessionStorage.removeItem("ng_token");
  stopAllTimers();
  state.token = "";
  state.status = null;
  state.alerts = [];
  state.errorStreak = 0;
  state.nextRefreshAt = null;
  state.lastRefreshAt = null;
  responderUi.whitelistDirty = false;
  responderUi.whitelistFocused = false;
  renderLogin();
}

/* ================== timers ================== */
function stopAllTimers() {
  if (state.refreshTimer) { clearTimeout(state.refreshTimer); state.refreshTimer = null; }
  if (state.countdownTimer) { clearInterval(state.countdownTimer); state.countdownTimer = null; }
}

function startCountdown() {
  if (state.countdownTimer) clearInterval(state.countdownTimer);
  state.countdownTimer = setInterval(updateCountdown, 500);
  updateCountdown();
}

function updateCountdown() {
  const c = document.getElementById("countdown");
  if (!c) return;
  if (state.refreshPaused) { c.textContent = t("paused"); return; }
  if (!state.nextRefreshAt) { c.textContent = ""; return; }
  const remain = Math.max(0, Math.ceil((state.nextRefreshAt - Date.now()) / 1000));
  c.textContent = t("nextIn", { n: remain });
}

function scheduleRefresh() {
  if (state.refreshTimer) { clearTimeout(state.refreshTimer); state.refreshTimer = null; }
  if (state.refreshPaused || !state.token) {
    state.nextRefreshAt = null;
    updateCountdown();
    return;
  }
  const ms = state.refreshInterval * 1000;
  state.nextRefreshAt = Date.now() + ms;
  state.refreshTimer = setTimeout(async () => {
    state.refreshTimer = null;
    await refresh();
    scheduleRefresh();
  }, ms);
  updateCountdown();
}

/* ================== language ================== */
function toggleLanguage() {
  state.lang = state.lang === "zh" ? "en" : "zh";
  try { localStorage.setItem("ng_lang", state.lang); } catch (_) {}
  if (state.token) renderApp();
  else renderLogin();
}

/* ================== filters ================== */
function parseTs(ts) {
  if (!ts) return NaN;
  return new Date(ts.replace(" ", "T")).getTime();
}

function filterByTime(alerts, hours) {
  if (!hours || hours <= 0) return alerts;
  const cutoff = Date.now() - hours * 3600 * 1000;
  return alerts.filter(a => {
    const tsMs = parseTs(a.ts);
    return !isNaN(tsMs) && tsMs >= cutoff;
  });
}

function getVisibleAlerts() {
  let list = state.alerts.slice();
  list.sort((a, b) => (b.ts || "").localeCompare(a.ts || ""));
  if (state.timeFilterHours > 0) list = filterByTime(list, state.timeFilterHours);
  list = list.filter(a => state.severityFilter[a.severity] !== false);
  return list;
}

function countBySeverity(alerts) {
  const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
  for (const a of alerts) {
    if (a.severity in c) c[a.severity]++;
  }
  return c;
}

/* ================== actions ================== */
async function clearAllAlerts() {
  if (!confirm(t("filters.clearConfirm"))) return;
  try {
    const r = await api("POST", "/api/alerts/clear", {});
    if (r.error) {
      showToast("Clear failed: " + r.error, "error");
    } else {
      showToast(t("filters.clearSuccess", { n: r.cleared || 0 }), "info");
      await refresh();
      scheduleRefresh();
    }
  } catch (e) {
    showToast(e.message, "error");
  }
}

async function showLearnDiagnostics() {
  try {
    const data = await api("GET", "/api/learn/status");
    if (data.active) return;   // nothing to show
    // Only show when a recent attempt failed and the unit has logs
    if (!data.log) return;
    const lines = data.log.split("\n").filter(Boolean).slice(-15);
    console.warn("learn unit last logs:\n" + lines.join("\n"));
  } catch (_) {}
}

/* ================== main UI ================== */
function renderApp() {
  stopAllTimers();
  const app = document.getElementById("app");
  clear(app);

  const intervalInput = el("input", {
    type: "number", id: "refresh-interval", class: "refresh-input",
    min: String(MIN_INTERVAL), max: String(MAX_INTERVAL), step: "1",
    value: String(state.refreshInterval),
    title: "Refresh interval (" + MIN_INTERVAL + "–" + MAX_INTERVAL + "s)",
    onChange: onRefreshIntervalChange,
  });

  const pauseBtn = el("button", {
    id: "pause-btn", class: "pause-btn", onClick: togglePause,
    text: state.refreshPaused ? t("resume") : t("pause"),
  });

  app.appendChild(
    el("div", { class: "topbar" },
      el("h1", { text: t("title") }),
      el("div", { class: "topbar-right" },
        el("span", { id: "conn-dot", class: "dot dot-unknown" }),
        el("span", { id: "conn-label", text: t("connecting") }),
        el("span", { id: "countdown", class: "countdown", text: "" }),
        el("span", { class: "refresh-control" },
          el("label", { class: "refresh-label", for: "refresh-interval", text: t("refresh") }),
          intervalInput,
          el("span", { class: "refresh-unit", text: t("seconds") }),
        ),
        pauseBtn,
        el("button", {
          class: "lang-btn", onClick: toggleLanguage, text: t("lang"),
          title: state.lang === "zh" ? "Switch to English" : "切换到中文",
        }),
        el("button", { class: "logout", onClick: logout, text: t("logout") }),
      ),
    )
  );
  app.appendChild(el("div", { id: "banner" }));
  app.appendChild(el("div", { id: "stats", class: "stats" }));
  app.appendChild(el("div", { id: "services", class: "panel" }));
  app.appendChild(el("div", { id: "responder", class: "panel" }));
  app.appendChild(el("div", { id: "alerts", class: "panel" }));
  app.appendChild(el("div", { class: "panel advice" }, renderAdvice()));
  setTimeout(showLearnDiagnostics, 500);

  startCountdown();
  refresh().finally(() => scheduleRefresh());
}

function onRefreshIntervalChange(ev) {
  const input = ev.target;
  const raw = (input.value || "").trim();
  const v = parseInt(raw, 10);
  if (isNaN(v) || v < MIN_INTERVAL || v > MAX_INTERVAL) {
    input.value = String(state.refreshInterval);
    showToast("Interval must be " + MIN_INTERVAL + "–" + MAX_INTERVAL + "s", "error");
    return;
  }
  state.refreshInterval = v;
  try { localStorage.setItem("ng_refresh_interval", String(v)); } catch (_) {}
  showToast((state.lang === "zh" ? "刷新间隔已设为 " : "Refresh interval set to ") + v + "s", "info");
  scheduleRefresh();
}

function togglePause() {
  state.refreshPaused = !state.refreshPaused;
  try { localStorage.setItem("ng_refresh_paused", state.refreshPaused ? "1" : "0"); } catch (_) {}
  const btn = document.getElementById("pause-btn");
  if (btn) btn.textContent = state.refreshPaused ? t("resume") : t("pause");
  if (state.refreshPaused) {
    scheduleRefresh();
  } else {
    refresh().finally(() => scheduleRefresh());
  }
}

async function refresh() {
  if (!state.token) return;
  try {
    const [status, alertsData] = await Promise.all([
      api("GET", "/api/status"),
      api("GET", "/api/alerts?limit=2000"),
      refreshResponder(),
    ]);
    state.status = status;
    state.alerts = alertsData.alerts || [];
    state.errorStreak = 0;
    state.lastRefreshAt = Date.now();
    setConn("ok", t("connected"));
    updateUI();
  } catch (e) {
    state.errorStreak++;
    if (state.errorStreak >= 3) setConn("bad", t("connectionLost"));
  }
}

function setConn(kind, label) {
  const dot = document.getElementById("conn-dot");
  const lbl = document.getElementById("conn-label");
  if (!dot || !lbl) return;
  dot.className = "dot dot-" + kind;
  lbl.textContent = label;
}

function updateUI() {
  const st = state.status;
  if (!st) return;

  const visible = getVisibleAlerts();
  const counts = countBySeverity(visible);

  const banner = document.getElementById("banner");
  clear(banner);
  if (counts.CRITICAL > 0) {
    banner.appendChild(
      el("div", { class: "banner banner-critical pulse" },
        el("div", { class: "banner-icon", text: "🚨" }),
        el("div", { class: "banner-text" },
          el("strong", { text: t("criticalBanner", { n: counts.CRITICAL }) }),
          el("p", { text: t("criticalBannerAction") }),
        ),
      )
    );
  } else if (counts.HIGH > 0) {
    banner.appendChild(
      el("div", { class: "banner banner-high" },
        el("div", { class: "banner-icon", text: "⚠" }),
        el("div", { class: "banner-text" },
          el("strong", { text: t("highBanner", { n: counts.HIGH }) }),
          el("p", { text: t("highBannerAction") }),
        ),
      )
    );
  }

  const stats = document.getElementById("stats");
  clear(stats);
  stats.appendChild(statCard(t("severity.CRITICAL"), counts.CRITICAL, "critical"));
  stats.appendChild(statCard(t("severity.HIGH"), counts.HIGH, "high"));
  stats.appendChild(statCard(t("severity.MEDIUM"), counts.MEDIUM, "medium"));

  const sv = document.getElementById("services");
  clear(sv);
  sv.appendChild(el("h2", { text: t("services") }));
  sv.appendChild(serviceRow("net-guard", st.services.net_guard, "net-guard.service"));
  sv.appendChild(serviceRow("net-guard-api", st.services.net_guard_api, "net-guard-api.service"));
  sv.appendChild(serviceRow("net-guard-responder", st.services.net_guard_responder, "net-guard-responder.service"));
  sv.appendChild(serviceRow("auditd", st.services.auditd, "auditd.service"));
  sv.appendChild(learnRow(st.services.learn));
  sv.appendChild(
    el("div", { class: "baseline-info",
      text: t("baselineInfo", { entries: st.baseline.entries, learned: st.baseline.learned }) })
  );

  renderResponderPanel();
  renderAlertsPanel(visible);
}

function statCard(label, count, cls) {
  return el("div", { class: "stat-card stat-" + cls },
    el("div", { class: "stat-count", text: String(count) }),
    el("div", { class: "stat-label", text: label }),
  );
}

function serviceRow(name, active, unit) {
  return el("div", { class: "service-row" },
    el("span", { class: "dot " + (active ? "dot-ok" : "dot-bad") }),
    el("span", { class: "service-name", text: name }),
    el("span", { class: "service-status " + (active ? "ok" : "bad"),
                text: active ? t("active") : t("inactive") }),
    el("div", { class: "service-actions" },
      el("button", { onClick: () => doAction("start", unit), disabled: active, text: t("start") }),
      el("button", { onClick: () => doAction("stop", unit), disabled: !active, text: t("stop") }),
      el("button", { onClick: () => doAction("restart", unit), text: t("restart") }),
    ),
  );
}

function learnRow(active) {
  const sel = el("select", { id: "learn-duration", disabled: active });
  [["600", t("min10")], ["1800", t("min30")], ["3600", t("hour1")]].forEach(([v, label]) => {
    sel.appendChild(el("option", { value: v, text: label }));
  });
  return el("div", { class: "service-row" },
    el("span", { class: "dot " + (active ? "dot-ok" : "dot-bad") }),
    el("span", { class: "service-name", text: t("learnMode") }),
    el("span", { class: "service-status " + (active ? "ok" : "bad"),
                text: active ? t("learning") : t("idle") }),
    el("div", { class: "service-actions" },
      sel,
      el("button", { onClick: startLearn, disabled: active, text: t("startLearn") }),
      el("button", { onClick: () => doAction("stop", "net-guard-learn.service"),
                     disabled: !active, text: t("stop") }),
    ),
  );
}

async function startLearn() {
  const sel = document.getElementById("learn-duration");
  if (!sel) return;
  const duration = parseInt(sel.value, 10);
  try {
    const r = await api("POST", "/api/action/learn", { duration });

    if (r.error || r.returncode !== 0) {
      const reason = r.error || r.stderr || ("rc=" + r.returncode);
      showToast(t("responder.saveFailed") + reason, "error");
      // Surface the reason in the console for triage
      console.error("learn start failed:", r);
      return;
    }

    showToast((state.lang === "zh"
      ? "学习模式已启动，持续 " + Math.round(duration / 60) + " 分钟"
      : "Learn started for " + Math.round(duration / 60) + " min"), "info");
    refresh().finally(() => scheduleRefresh());
  } catch (e) {
    showToast(e.message, "error");
  }
}

async function doAction(action, unit) {
  try {
    const r = await api("POST", "/api/action/" + action, { unit });
    if (r.error) showToast(action + " " + unit + ": " + r.error, "error");
    else showToast(action + " " + unit + ": OK", "info");
    refresh().finally(() => scheduleRefresh());
  } catch (e) {
    showToast(e.message, "error");
  }
}

/* ================== alert rendering ================== */
function renderAlertsPanel(visible) {
  const al = document.getElementById("alerts");
  const oldList = al.querySelector(".alert-list");
  const scrollTop = oldList ? oldList.scrollTop : 0;
  clear(al);

  al.appendChild(el("h2", { text: t("recentAlerts") + " (" + visible.length + ")" }));
  al.appendChild(renderAlertToolbar(visible));

  if (visible.length === 0) {
    al.appendChild(el("p", { class: "empty", text: t("noAlerts") }));
    return;
  }
  const list = el("div", { class: "alert-list" });
  for (const a of visible.slice(0, 500)) {
    list.appendChild(renderAlertRow(a));
  }
  al.appendChild(list);
  list.scrollTop = scrollTop;
}

function renderAlertToolbar(visible) {
  const bar = el("div", { class: "alert-toolbar" });

  const sevs = el("div", { class: "severity-filters" });
  sevs.appendChild(el("span", { class: "filter-label", text: t("filters.severityFilter") }));
  for (const sev of ["CRITICAL", "HIGH", "MEDIUM"]) {
    const cb = el("input", {
      type: "checkbox",
      checked: state.severityFilter[sev] !== false,
      onChange: (ev) => {
        state.severityFilter[sev] = ev.target.checked;
        try {
          localStorage.setItem("ng_severity_" + sev, ev.target.checked ? "1" : "0");
        } catch (_) {}
        updateUI();
      },
    });
    sevs.appendChild(el("label", { class: "filter-cb" }, cb, " ", t("severity." + sev)));
  }
  bar.appendChild(sevs);

  const sel = el("select", {
    class: "time-filter",
    onChange: (ev) => {
      state.timeFilterHours = parseInt(ev.target.value, 10) || 0;
      try { localStorage.setItem("ng_time_filter", String(state.timeFilterHours)); } catch (_) {}
      updateUI();
    },
  });
  [["0", t("filters.allTime")], ["1", t("filters.last1h")],
   ["6", t("filters.last6h")], ["24", t("filters.last24h")],
   ["168", t("filters.last7d")]].forEach(([v, label]) => {
    const o = el("option", { value: v, text: label });
    if (String(state.timeFilterHours) === v) o.selected = true;
    sel.appendChild(o);
  });
  bar.appendChild(sel);

  bar.appendChild(el("span", { class: "alert-count",
    text: t("filters.showing", { shown: visible.length, total: state.alerts.length }) }));

  bar.appendChild(el("button", {
    class: "clear-btn", text: t("filters.clearAll"), onClick: clearAllAlerts,
  }));

  return bar;
}

function renderAlertRow(a) {
  const sev = (a.severity || "MEDIUM");
  const sevLow = sev.toLowerCase();
  const sevLabel = t("severity." + sev) || sev;
  const typeLabel = t("alertTypes." + a.type) || a.type;
  const template = t("alertTemplates." + a.type);

  let message;
  if (template && a.data && Object.keys(a.data).length > 0) {
    message = template.replace(/\{(\w+)\}/g, (_, k) => {
      const v = a.data[k];
      if (v === undefined || v === null) return "?";
      return String(v);
    });
  } else if (a.data && a.data.message) {
    message = a.data.message;
  } else {
    message = typeLabel;
  }

  return el("div", { class: "alert-row alert-" + sevLow },
    el("span", { class: "alert-time", text: a.ts || "?" }),
    el("span", { class: "alert-sev sev-" + sevLow, text: sevLabel }),
    el("div", { class: "alert-body" },
      el("span", { class: "alert-type", text: typeLabel }),
      el("span", { class: "alert-msg", text: message }),
    ),
  );
}

/* ================== responder panel (FIXED) ================== */
let responderCache = null;

async function refreshResponder() {
  try {
    responderCache = await api("GET", "/api/responder");
  } catch (_) { /* keep old cache */ }
}

function buildResponderPanel(p, pol, banned) {
  clear(p);
  p.dataset.built = "1";
  p.appendChild(el("h2", { text: t("responder.title") }));

  // === Total enable ===
  const enableCb = el("input", {
    type: "checkbox",
    id: "responder-enabled",
    checked: Boolean(pol.enabled),
    onChange: async (ev) => {
      await saveResponder({ enabled: ev.target.checked });
    },
  });
  // === Kill offending process on CRITICAL (optional) ===
  const killCb = el("input", {
    type: "checkbox",
    id: "responder-kill-pid",
    checked: Boolean(pol.kill_pid_on_critical),
    onChange: async (ev) => {
      await saveResponder({ kill_pid_on_critical: ev.target.checked });
    },
  });
  p.appendChild(
    el("div", { class: "service-row" },
      el("label", { class: "filter-cb" },
        killCb, " " + (state.lang === "zh"
          ? "严重告警时直接终止违规进程 (SIGKILL)"
          : "Kill offending process on CRITICAL (SIGKILL)")),
    )
  );
  const statusSpan = el("span", {
    id: "responder-status",
    class: "service-status " + (pol.enabled ? "ok" : "bad"),
    text: pol.enabled ? t("responder.enabled") : t("responder.disabled"),
  });
  p.appendChild(
    el("div", { class: "service-row" },
      el("label", { class: "filter-cb" }, enableCb, " " + t("responder.enable")),
      statusSpan,
    )
  );

  // === Backend + ban_seconds ===
  const backendSel = el("select", {
    id: "responder-backend",
    onChange: async (ev) => saveResponder({ backend: ev.target.value }),
  });
  [["nftables", "nftables（推荐）"], ["iptables", "iptables + ipset"], ["firewalld", "firewalld"]]
    .forEach(([v, label]) => {
      const o = el("option", { value: v, text: label });
      if ((pol.backend || "nftables") === v) o.selected = true;
      backendSel.appendChild(o);
    });

  const banInput = el("input", {
    type: "number",
    id: "responder-ban-seconds",
    class: "refresh-input",
    min: "0", max: "2592000", step: "60",
    value: String(pol.ban_seconds ?? 3600),
    onChange: async (ev) => {
      const v = parseInt(ev.target.value, 10);
      if (isNaN(v) || v < 0) {
        ev.target.value = String(pol.ban_seconds ?? 3600);
        return;
      }
      await saveResponder({ ban_seconds: v });
    },
  });
  p.appendChild(
    el("div", { class: "service-row" },
      el("span", { text: t("responder.backend") }), backendSel,
      el("span", { text: " " + t("responder.banSeconds") }), banInput,
    )
  );

  // === Whitelist textarea (draft-protected) ===
  const wlTa = el("textarea", {
    id: "responder-whitelist",
    class: "whitelist-input",
    rows: "4",
    placeholder: t("responder.whitelistPlaceholder"),
    value: (pol.whitelist || []).join("\n"),
  });
  wlTa.addEventListener("input", () => { responderUi.whitelistDirty = true; });
  wlTa.addEventListener("focus", () => { responderUi.whitelistFocused = true; });
  wlTa.addEventListener("blur", () => { responderUi.whitelistFocused = false; });

  const wlSaveBtn = el("button", {
    text: t("responder.saveWhitelist"),
    onClick: async () => {
      const list = wlTa.value.split(/\s+/).filter(Boolean);
      const ok = await saveResponder({ whitelist: list });
      if (ok) responderUi.whitelistDirty = false;
    },
  });
  const wlHint = el("span", { id: "responder-wl-hint", class: "unsaved-hint", text: "" });

  p.appendChild(
    el("div", { class: "service-row", style: "align-items:flex-start" },
      el("div", { class: "wl-wrap" },
        el("div", { class: "wl-label-row" },
          el("span", { text: t("responder.whitelist") }), wlHint,
        ),
        wlTa,
        el("div", {}, wlSaveBtn),
      ),
    )
  );

  // === Banned list wrap (rebuilt every refresh) ===
  p.appendChild(el("h3", { id: "responder-banned-title", text: t("responder.bannedTitle") }));
  const bannedWrap = el("div", { id: "responder-banned-wrap" });
  p.appendChild(bannedWrap);
  populateBannedList(bannedWrap, banned);

  updateUnsavedHint();
}

function updateUnsavedHint() {
  const hint = document.getElementById("responder-wl-hint");
  if (!hint) return;
  if (responderUi.whitelistDirty) {
    hint.textContent = " " + t("responder.unsavedHint");
    hint.style.color = "#d29922";
  } else {
    hint.textContent = "";
  }
}

function populateBannedList(wrap, banned) {
  clear(wrap);
  const entries = Object.entries(banned || {}).sort((a, b) =>
    (b[1].banned_at || "").localeCompare(a[1].banned_at || "")
  );
  const title = document.getElementById("responder-banned-title");
  if (title) title.textContent = t("responder.bannedTitle") + " (" + entries.length + ")";

  if (entries.length === 0) {
    wrap.appendChild(el("p", { class: "empty", text: t("responder.bannedEmpty") }));
    return;
  }
  const list = el("div", { class: "alert-list", style: "max-height:240px" });
  for (const [ip, info] of entries.slice(0, 200)) {
    const ext = Number(info.extension_count || 0);
    const extText = ext > 0 ? " — " + t("responder.extended", { n: ext }) : "";
    const msg = `${ip} — ${info.seconds}s${extText} — ${t("responder.reason")}: ${info.reason || "?"} — ${info.backend || "?"}`;
    list.appendChild(
      el("div", { class: "alert-row alert-high" },
        el("span", { class: "alert-time", text: info.banned_at || "?" }),
        el("span", { class: "alert-sev sev-high", text: "封禁" }),
        el("span", { class: "alert-msg", text: msg }),
      )
    );
  }
  wrap.appendChild(list);
}

/**
 * Update the responder panel — build once, then only refresh dynamic parts.
 * Protects the whitelist textarea and ban_seconds input from user-typing loss.
 */
function renderResponderPanel(forceRebuild = false) {
  const p = document.getElementById("responder");
  if (!p) return;
  const st = responderCache || { policy: {}, banned: {} };
  const pol = st.policy || {};
  const banned = st.banned || {};

  if (forceRebuild || p.dataset.built !== "1") {
    buildResponderPanel(p, pol, banned);
    return;
  }

  // ---- in-place update of safe parts ----

  const cb = p.querySelector("#responder-enabled");
  if (cb && document.activeElement !== cb) {
    cb.checked = Boolean(pol.enabled);
  }

  const stat = p.querySelector("#responder-status");
  if (stat) {
    stat.textContent = pol.enabled ? t("responder.enabled") : t("responder.disabled");
    stat.className = "service-status " + (pol.enabled ? "ok" : "bad");
  }

  const sel = p.querySelector("#responder-backend");
  if (sel && document.activeElement !== sel) {
    sel.value = pol.backend || "nftables";
  }

  const ban = p.querySelector("#responder-ban-seconds");
  if (ban && document.activeElement !== ban) {
    ban.value = String(pol.ban_seconds ?? 3600);
  }

  // Whitelist: only auto-update when user is NOT editing and has NOT changed it
  const wl = p.querySelector("#responder-whitelist");
  if (wl && document.activeElement !== wl && !responderUi.whitelistDirty) {
    const serverVal = (pol.whitelist || []).join("\n");
    if (wl.value !== serverVal) wl.value = serverVal;
  }

  const killCb = p.querySelector("#responder-kill-pid");
  if (killCb && document.activeElement !== killCb) {
    killCb.checked = Boolean(pol.kill_pid_on_critical);
  }

  // Banned list — always re-render subtree
  const wrap = p.querySelector("#responder-banned-wrap");
  if (wrap) populateBannedList(wrap, banned);

  updateUnsavedHint();
}

async function saveResponder(patch) {
  try {
    const r = await api("POST", "/api/responder/config", patch);
    if (r.error) {
      showToast(t("responder.saveFailed") + r.error, "error");
      return false;
    }
    showToast(t("responder.saveSuccess"), "info");
    if ("whitelist" in patch) responderUi.whitelistDirty = false;
    await refreshResponder();
    renderResponderPanel(true);  // force rebuild so inputs reflect server state
    return true;
  } catch (e) {
    showToast(e.message, "error");
    return false;
  }
}

/* ================== toast ================== */
function showToast(msg, kind) {
  const tEl = el("div", { class: "toast toast-" + kind, text: msg });
  document.body.appendChild(tEl);
  setTimeout(() => tEl.remove(), 4000);
}

/* ================== advice ================== */
function renderAdvice() {
  const a = I18N[state.lang].advice;
  function list(items) {
    const ul = el("ul", {});
    for (const item of items) ul.appendChild(el("li", { text: item }));
    return ul;
  }
  return el("div", {},
    el("h2", { text: a.title }),
    el("h3", { text: a.criticalTitle }), list(a.criticalItems),
    el("h3", { text: a.highTitle }), list(a.highItems),
    el("h3", { text: a.mediumTitle }), list(a.mediumItems),
    el("h3", { text: a.filterTitle }), list(a.filterItems),
    el("h3", { text: a.opsTitle }), list(a.opsItems),
  );
}

/* ================== boot ================== */
if (state.token) renderApp();
else renderLogin();
