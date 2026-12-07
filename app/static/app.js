/* Frontend Control Plane, Dual-Role Login & Employee Self-Service Portal for AI Ops Bastion v1.3.0 */

let authToken = localStorage.getItem("bastion_jwt") || "";
let portalToken = localStorage.getItem("bastion_portal_jwt") || "";
let pendingPreauthToken = "";
let currentTheme = localStorage.getItem("bastion_ui_theme") || "tactical-dark";
let currentUser = null;
let cachedAssets = [];
let cachedSkills = [];
let cachedUsers = [];
let cachedRbacRoles = [];
let cachedPermissions = [];
let cachedDirectoryUsers = [];
let cachedAgents = [];
let cachedGrantableTools = [];
let cachedAnalytics = null;
let dashboardTimer = null;

const VALID_THEMES = ["tactical-dark", "enterprise-light", "aurora-glass", "cyber-matrix"];

window.applyTheme = function (themeId) {
  const chosen = VALID_THEMES.includes(themeId) ? themeId : "tactical-dark";
  currentTheme = chosen;
  document.documentElement.setAttribute("data-theme", chosen);
  localStorage.setItem("bastion_ui_theme", chosen);
  document.querySelectorAll(".theme-chip").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.setTheme === chosen);
  });
  document.querySelectorAll(".theme-preview-card").forEach((card) => {
    const isAct = card.dataset.themeCard === chosen;
    card.classList.toggle("active", isAct);
    card.querySelector(".theme-active-badge")?.classList.toggle("hidden", !isAct);
  });
  if (cachedAnalytics && !document.getElementById("tab-dashboard").classList.contains("hidden")) {
    renderDashboardCharts(cachedAnalytics);
  }
};

// Apply saved theme immediately on script parse
applyTheme(currentTheme);

// Replay Player State
let replayState = {
  data: null,
  idx: 0,
  playing: false,
  speed: 1,
  timer: null,
};

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add("hidden"), 3500);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function apiFetch(path, options = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
  if (authToken) {
    headers["Authorization"] = `Bearer ${authToken}`;
  }
  const resp = await fetch(path, Object.assign({}, options, { headers }));
  if (resp.status === 401 && path !== "/api/auth/login") {
    logout();
    throw new Error("会话已失效，请重新登录");
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || `请求失败 (${resp.status})`);
  }
  return data;
}

function openModal(title, htmlContent, wide = false) {
  stopReplayTimer();
  const box = document.getElementById("modal-box");
  if (wide) box.classList.add("modal-wide");
  else box.classList.remove("modal-wide");
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = htmlContent;
  document.getElementById("modal-backdrop").classList.remove("hidden");
}

function closeModal() {
  stopReplayTimer();
  document.getElementById("modal-backdrop").classList.add("hidden");
}

function logout(notifyServer = false) {
  stopReplayTimer();
  if (dashboardTimer) {
    clearInterval(dashboardTimer);
    dashboardTimer = null;
  }
  if (notifyServer && authToken) {
    fetch("/api/auth/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${authToken}` },
    }).catch(() => {});
  }
  authToken = "";
  pendingPreauthToken = "";
  localStorage.removeItem("bastion_jwt");
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("portal-view")?.classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
  if (typeof window.switchLoginRole === "function") {
    window.switchLoginRole("console");
  }
  cancelTotpLogin();
}

document.getElementById("logout-btn").addEventListener("click", () => logout(true));

window.cancelTotpLogin = function () {
  pendingPreauthToken = "";
  document.getElementById("totp-login-form")?.classList.add("hidden");
  document.getElementById("login-form")?.classList.remove("hidden");
  document.getElementById("console-mfa-resend-btn")?.classList.add("hidden");
  const codeEl = document.getElementById("login-totp-code");
  if (codeEl) codeEl.value = "";
};

window.resendConsoleFeishuMfa = async function () {
  if (!pendingPreauthToken) return;
  const errEl = document.getElementById("totp-login-error");
  errEl?.classList.add("hidden");
  const btn = document.getElementById("console-mfa-resend-btn");
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch("/api/auth/login/resend-feishu-mfa", {
      method: "POST",
      body: JSON.stringify({ preauth_token: pendingPreauthToken }),
    });
    const hintBox = document.getElementById("console-mfa-hint-box");
    if (hintBox && res.message) hintBox.textContent = res.message;
    showToast(res.message || "已重新推送飞书 6 位动态令牌");
  } catch (err) {
    if (errEl) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  } finally {
    if (btn) btn.disabled = false;
  }
};

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("login-error");
  errEl.classList.add("hidden");
  try {
    const username = document.getElementById("login-user").value.trim();
    const password = document.getElementById("login-pass").value;
    const res = await apiFetch("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password, auth_source: "local" }),
    });
    if (res.mfa_required && res.preauth_token) {
      pendingPreauthToken = res.preauth_token;
      document.getElementById("login-pass").value = "";
      document.getElementById("login-form").classList.add("hidden");
      document.getElementById("totp-login-form").classList.remove("hidden");
      const hintBox = document.getElementById("console-mfa-hint-box");
      const lbl = document.getElementById("console-mfa-label");
      const resendBtn = document.getElementById("console-mfa-resend-btn");
      if (res.mfa_type === "feishu_bot") {
        if (hintBox) hintBox.textContent = res.message || "第一阶段密码核验通过，已通过飞书机器人向您私聊推送 6 位动态令牌。";
        if (lbl) lbl.textContent = "飞书 6 位一对一动态令牌";
        resendBtn?.classList.remove("hidden");
      } else {
        if (hintBox) hintBox.innerHTML = "第一阶段密码核验已通过。请输入身份验证器 App 上的 <strong>6 位动态口令</strong>：";
        if (lbl) lbl.textContent = "6 位 TOTP 双因子动态口令";
        resendBtn?.classList.add("hidden");
      }
      document.getElementById("login-totp-code").focus();
      return;
    }
    authToken = res.access_token;
    localStorage.setItem("bastion_jwt", authToken);
    document.getElementById("login-pass").value = "";
    enterApp();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

document.getElementById("totp-login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("totp-login-error");
  errEl.classList.add("hidden");
  try {
    const totp_code = document.getElementById("login-totp-code").value.trim();
    const res = await apiFetch("/api/auth/login/verify-totp", {
      method: "POST",
      body: JSON.stringify({ preauth_token: pendingPreauthToken, totp_code }),
    });
    pendingPreauthToken = "";
    authToken = res.access_token;
    localStorage.setItem("bastion_jwt", authToken);
    cancelTotpLogin();
    enterApp();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

window.switchTabProgrammatically = function (tab) {
  let activeGroup = "平台管理";
  let activeTitle = "系统配置中心";
  document.querySelectorAll(".nav-btn").forEach((b) => {
    const match = b.dataset.tab === tab;
    b.classList.toggle("active", match);
    if (match) {
      activeGroup = b.dataset.group || "监控与资产";
      activeTitle = b.querySelector(".nav-btn-inner span:last-child")?.textContent || tab;
    }
  });
  const crumbEl = document.getElementById("topbar-breadcrumb");
  if (crumbEl) {
    crumbEl.innerHTML = `<span class="crumb-group">${escapeHtml(activeGroup)}</span><span style="color:var(--border-strong);">/</span><span>${escapeHtml(activeTitle)}</span>`;
  }
  document.querySelectorAll(".tab-section").forEach((sec) => sec.classList.add("hidden"));
  document.getElementById(`tab-${tab}`)?.classList.remove("hidden");
  if (tab === "mcphub") {
    switchTabProgrammatically("assets");
    switchAssetGroupTab("mcp");
    return;
  }
  const targetSec = document.getElementById(`tab-${tab}`);
  if (!targetSec) {
    tab = "dashboard";
  }
  localStorage.setItem("bastion_console_tab", tab);
  if (tab === "dashboard") loadDashboard();
  if (tab === "overview") loadOverview();
  if (tab === "assets") loadAssetCenter();
  if (tab === "directory") loadDirectoryCenter();
  if (tab === "agents") loadAgents();
  if (tab === "guardrails") loadDangerGuardrails();
  if (tab === "aidefense") loadAiDefenseCenter();
  if (tab === "skills") loadSkills();
  if (tab === "approvals") loadApprovals();
  if (tab === "replays") loadSessions();
  if (tab === "audits") loadAudits();
  if (tab === "iam") loadIamCenter();
  if (tab === "settings") loadSettingsCenter();
};

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchTabProgrammatically(btn.dataset.tab));
});

function riskPill(level) {
  const cls = "pill-" + String(level || "").toLowerCase();
  return `<span class="pill ${escapeHtml(cls)}">${escapeHtml(level)}</span>`;
}

function userHasPerm(permCode) {
  const perms = currentUser?.permissions || [];
  return perms.includes("*") || perms.includes(permCode);
}

async function enterApp() {
  try {
    currentUser = await apiFetch("/api/auth/me");
  } catch (_e) {
    return;
  }
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("portal-view")?.classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");

  document.getElementById("cu-name").textContent = currentUser.display_name || currentUser.username;
  document.getElementById("cu-role").textContent = currentUser.role;
  const totpEl = document.getElementById("cu-totp-badge");
  if (totpEl) {
    const mMode = currentUser.mfa_mode || (currentUser.totp_enabled ? "totp" : "none");
    if (mMode === "feishu_bot") {
      totpEl.textContent = "飞书MFA:开启";
      totpEl.style.color = "var(--emerald)";
    } else if (mMode === "totp") {
      totpEl.textContent = "TOTP:已开启";
      totpEl.style.color = "var(--emerald)";
    } else {
      totpEl.textContent = "MFA:未开启";
      totpEl.style.color = "var(--text-muted)";
    }
  }
  document.getElementById("nav-iam-item").classList.toggle("hidden", !userHasPerm("iam:manage"));

  let savedTab = localStorage.getItem("bastion_console_tab") || "dashboard";
  if (savedTab === "iam" && !userHasPerm("iam:manage")) {
    savedTab = "dashboard";
  }
  if (!document.getElementById(`tab-${savedTab}`)) {
    savedTab = "dashboard";
  }
  if (savedTab !== "dashboard") {
    switchTabProgrammatically(savedTab);
  } else {
    await loadDashboard();
  }
  toggleDashboardAutoRefresh();
}

/* -------------------- Executive Operations Dashboard (SVG Charts & Bento Matrix) -------------------- */
window.toggleDashboardAutoRefresh = function () {
  if (dashboardTimer) {
    clearInterval(dashboardTimer);
    dashboardTimer = null;
  }
  const chk = document.getElementById("dash-autorefresh");
  if (chk && chk.checked) {
    dashboardTimer = setInterval(() => {
      const dashVisible = !document.getElementById("tab-dashboard")?.classList.contains("hidden");
      if (authToken && dashVisible && !document.hidden) {
        loadDashboard(true);
      }
    }, 15000);
  }
};

async function loadDashboard(silent = false) {
  try {
    const d = await apiFetch("/api/dashboard/analytics");
    cachedAnalytics = d;
    document.getElementById("sidebar-version").textContent = d.version || "v1.0.0";
    document.getElementById("topbar-updated-at").textContent = `更新于 ${d.generated_at}`;
    syncTopbarKillSwitchUi(!!d.posture?.panic_kill_switch);

    const k = d.kpis || {};
    document.getElementById("d-kpi-assets").textContent = k.assets_total ?? 0;
    document.getElementById("d-sub-assets").textContent = `已启用在线资产: ${k.assets_enabled ?? 0}`;
    document.getElementById("d-kpi-agents").textContent = k.active_agents ?? 0;
    document.getElementById("d-sub-skills").textContent = `关联生效 SOP Skill: ${k.active_skills ?? 0}`;
    document.getElementById("d-kpi-sessions").textContent = k.mcp_sessions ?? 0;
    document.getElementById("d-kpi-calls").textContent = k.total_calls ?? 0;
    document.getElementById("d-sub-users").textContent = `授权企业人员: ${k.directory_users ?? 0} · 本地管理员: ${k.active_users ?? 1}`;
    document.getElementById("d-kpi-blocked").textContent = k.blocked_calls ?? 0;
    document.getElementById("d-sub-blockrate").textContent = `异常阻断占比: ${k.block_rate_pct ?? 0}%`;
    document.getElementById("d-kpi-approvals").textContent = k.pending_approvals ?? 0;

    const badge = document.getElementById("pending-badge");
    if (k.pending_approvals > 0) {
      badge.textContent = k.pending_approvals;
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }

    renderDashboardCharts(d);

    // Recent logs table on dashboard
    const tbody = document.getElementById("dash-recent-tbody");
    const logs = d.recent_logs || [];
    if (!logs.length) {
      tbody.innerHTML = `<tr><td colspan="8" style="color:var(--text-muted);text-align:center;">暂无实时审计事件</td></tr>`;
    } else {
      tbody.innerHTML = logs
        .map(
          (l) => `<tr>
            <td class="mono" style="font-size:12px;">${escapeHtml(l.created_at)}</td>
            <td><strong>${escapeHtml(l.agent_name)}</strong></td>
            <td>${escapeHtml(l.asset_name)}</td>
            <td><code>${escapeHtml(l.tool_name)}</code></td>
            <td class="mono" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(l.action_summary)}">${escapeHtml(l.action_summary)}</td>
            <td>${riskPill(l.risk_level)}</td>
            <td>${riskPill(l.decision)}</td>
            <td>${
              l.session_id
                ? `<button class="btn btn-secondary btn-sm" onclick="openReplayPlayer('${escapeHtml(l.session_id)}')">过程回放</button>`
                : `<button class="btn btn-secondary btn-sm" onclick="inspectAuditLog(${l.id})">详情</button>`
            }</td>
          </tr>`
        )
        .join("");
    }
  } catch (err) {
    if (!silent) showToast(err.message);
  }
}

function renderDashboardCharts(d) {
  renderHourlyTrendSvg(d.hourly_trend || []);
  renderProtocolDonutSvg(d.by_protocol || {}, d.kpis?.assets_total || 0);
  renderSecurityPosture(d.posture || {}, d.kpis || {});
  renderRiskDistributionBars(d.by_risk_level || {}, d.kpis?.total_calls || 0);
  renderTopAgentsPanel(d.top_agents || []);
}

function renderHourlyTrendSvg(series) {
  const box = document.getElementById("dash-trend-chart");
  if (!box) return;
  const W = 680;
  const H = 210;
  const padL = 38;
  const padR = 18;
  const padT = 18;
  const padB = 30;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const maxVal = Math.max(4, ...series.map((x) => Math.max(x.allowed || 0, x.blocked || 0)));
  const n = Math.max(1, series.length);
  const xAt = (i) => padL + (n === 1 ? plotW / 2 : (i / (n - 1)) * plotW);
  const yAt = (v) => padT + plotH - (v / maxVal) * plotH;

  let gridLines = "";
  for (let g = 0; g <= 4; g++) {
    const val = Math.round((maxVal / 4) * g);
    const y = yAt(val);
    gridLines += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="var(--chart-grid)" stroke-width="1" />`;
    gridLines += `<text x="${padL - 7}" y="${y + 4}" text-anchor="end" fill="var(--text-muted)" font-size="10.5" font-family="var(--font-mono)">${val}</text>`;
  }

  const okPts = series.map((pt, i) => `${xAt(i).toFixed(1)},${yAt(pt.allowed).toFixed(1)}`);
  const blkPts = series.map((pt, i) => `${xAt(i).toFixed(1)},${yAt(pt.blocked).toFixed(1)}`);

  const areaPath =
    series.length > 1
      ? `M ${xAt(0).toFixed(1)},${(padT + plotH).toFixed(1)} L ${okPts.join(" L ")} L ${xAt(n - 1).toFixed(1)},${(padT + plotH).toFixed(1)} Z`
      : "";

  const xLabels = series
    .map((pt, i) => {
      if (i % 2 !== 0 && i !== n - 1) return "";
      return `<text x="${xAt(i).toFixed(1)}" y="${H - 8}" text-anchor="middle" fill="var(--text-muted)" font-size="10.5" font-family="var(--font-mono)">${escapeHtml(pt.hour)}</text>`;
    })
    .join("");

  const okMarkers = series
    .map(
      (pt, i) =>
        `<circle cx="${xAt(i).toFixed(1)}" cy="${yAt(pt.allowed).toFixed(1)}" r="3.5" fill="var(--bg-card)" stroke="var(--primary)" stroke-width="2"><title>${escapeHtml(pt.full_hour)} 正常放行: ${pt.allowed}</title></circle>`
    )
    .join("");

  // Accessible distinct diamond markers for blocked anomalies
  const blkMarkers = series
    .map((pt, i) => {
      const cx = xAt(i);
      const cy = yAt(pt.blocked);
      const s = pt.blocked > 0 ? 4.5 : 3;
      return `<polygon points="${cx},${cy - s} ${cx + s},${cy} ${cx},${cy + s} ${cx - s},${cy}" fill="var(--danger)"><title>${escapeHtml(pt.full_hour)} 异常阻断: ${pt.blocked}</title></polygon>`;
    })
    .join("");

  box.innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" width="100%" height="100%" role="img" aria-label="近12小时MCP调用放行与拦截趋势图">
      <defs>
        <linearGradient id="okAreaGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--primary)" stop-opacity="0.32" />
          <stop offset="100%" stop-color="var(--primary)" stop-opacity="0.02" />
        </linearGradient>
      </defs>
      ${gridLines}
      ${areaPath ? `<path d="${areaPath}" fill="url(#okAreaGrad)" />` : ""}
      ${series.length > 1 ? `<polyline fill="none" stroke="var(--primary)" stroke-width="2.4" points="${okPts.join(" ")}" />` : ""}
      ${series.length > 1 ? `<polyline fill="none" stroke="var(--danger)" stroke-width="2" stroke-dasharray="5,4" points="${blkPts.join(" ")}" />` : ""}
      ${okMarkers}
      ${blkMarkers}
      ${xLabels}
    </svg>
  `;
}

function renderProtocolDonutSvg(protoMap, totalAssets) {
  const el = document.getElementById("dash-proto-donut");
  if (!el) return;
  const items = [
    { key: "ssh", label: "SSH (Linux/网络)", color: "#3b82f6", count: protoMap.ssh || 0 },
    { key: "sql", label: "SQL (四大数据库)", color: "#10b981", count: protoMap.sql || 0 },
    { key: "winrm", label: "WinRM (Windows)", color: "#8b5cf6", count: protoMap.winrm || 0 },
    { key: "api", label: "REST API (云/安全)", color: "#f59e0b", count: protoMap.api || 0 },
    { key: "telnet", label: "Telnet (终端)", color: "#06b6d4", count: protoMap.telnet || 0 },
  ];

  const sum = items.reduce((a, b) => a + b.count, 0);
  const r = 52;
  const c = 2 * Math.PI * r;
  let offset = 0;

  let segments = "";
  if (sum === 0) {
    segments = `<circle cx="72" cy="72" r="${r}" fill="none" stroke="var(--border)" stroke-width="16" />`;
  } else {
    items.forEach((it) => {
      if (it.count <= 0) return;
      const len = (it.count / sum) * c;
      segments += `<circle cx="72" cy="72" r="${r}" fill="none" stroke="${it.color}" stroke-width="16" stroke-dasharray="${len.toFixed(2)} ${(c - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 72 72)"><title>${it.label}: ${it.count}</title></circle>`;
      offset += len;
    });
  }

  const legendHtml = items
    .map((it) => {
      const pct = sum > 0 ? Math.round((it.count / sum) * 100) : 0;
      return `<div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;margin-bottom:7px;">
        <span style="display:inline-flex;align-items:center;gap:7px;">
          <span style="width:9px;height:9px;border-radius:2px;background:${it.color};display:inline-block;"></span>
          <span>${escapeHtml(it.label)}</span>
        </span>
        <span class="mono"><strong>${it.count}</strong> (${pct}%)</span>
      </div>`;
    })
    .join("");

  el.innerHTML = `
    <svg viewBox="0 0 144 144" width="144" height="144" role="img" aria-label="多协议资产占比环形图">
      ${segments}
      <text x="72" y="68" text-anchor="middle" fill="var(--text-main)" font-size="22" font-weight="700" font-family="var(--font-mono)">${totalAssets}</text>
      <text x="72" y="86" text-anchor="middle" fill="var(--text-muted)" font-size="11">纳管资产</text>
    </svg>
    <div>${legendHtml}</div>
  `;
}

function renderSecurityPosture(posture, kpis) {
  const el = document.getElementById("dash-posture-list");
  if (!el) return;
  const rows = [
    {
      name: "AI 提示词防火墙与蜜罐诱捕",
      sub: `双向注入过滤 · 蜜罐资产 ${kpis.honeypot_assets || 0} 台 · JIT提权 ${kpis.active_jit_grants || 0} 笔`,
      on: posture.prompt_firewall_enabled !== false,
      tab: "aidefense",
    },
    {
      name: "智能体跳板横向移动拦截",
      sub: `拓扑感知防跨机跳转 · 累计阻断跳板 ${kpis.lateral_intercepted || 0} 次`,
      on: posture.lateral_guard_enabled !== false,
      tab: "guardrails",
    },
    {
      name: "等保 2.0 哈希链防篡改存储",
      sub: `SHA-256 链 + WORM 触发器保护 · 文件传输 ${kpis.file_transfers || 0} 次`,
      on: posture.mlps20_worm_active !== false,
      tab: "audits",
    },
    {
      name: "高危操作四眼复核审批",
      sub: posture.four_eyes_enabled ? "强制一审 + 异岗二审职责分离" : "当前为单人审批模式",
      on: !!posture.four_eyes_enabled,
      tab: "approvals",
    },
    {
      name: "高危操作自动拦截引擎",
      sub: `${kpis.enabled_danger_rules || 0} 条生效规则` + (posture.block_all_l3 ? " · 封网模式开启" : ""),
      on: !!posture.danger_guard_enabled,
      tab: "guardrails",
    },
    {
      name: "多因素认证与 LDAP/AD 匹配",
      sub: `MCP 动态码:${posture.mcp_mfa_enabled ? "开" : "关"} · AD目录:${posture.ad_dir_enabled ? "开" : "关"}`,
      on: !!(posture.mcp_mfa_enabled || posture.ad_dir_enabled),
      tab: "directory",
    },
  ];

  el.innerHTML = rows
    .map(
      (r) => `
      <div class="posture-item">
        <div>
          <div style="font-weight:600;">${escapeHtml(r.name)}</div>
          <div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(r.sub)}</div>
        </div>
        <span class="pill ${r.on ? "pill-l1" : "pill-l2"}">${r.on ? "已启用" : "未启用"}</span>
      </div>
    `
    )
    .join("");
}

function renderRiskDistributionBars(riskMap, totalCalls) {
  const el = document.getElementById("dash-risk-bars");
  if (!el) return;
  const denom = Math.max(1, totalCalls);
  const tiers = [
    { key: "L1", label: "L1 只读观测与元数据查询", color: "var(--emerald)", val: riskMap.L1 || 0 },
    { key: "L2", label: "L2 网络探测与执行计划预检", color: "var(--amber)", val: riskMap.L2 || 0 },
    { key: "L3", label: "L3 生产变更与带外人工审批", color: "var(--purple)", val: riskMap.L3 || 0 },
    { key: "BLOCKED", label: "BLOCKED 高危拦截与越权阻断", color: "var(--danger)", val: riskMap.BLOCKED || 0 },
  ];

  el.innerHTML = tiers
    .map((t) => {
      const pct = totalCalls > 0 ? Math.round((t.val / denom) * 100) : 0;
      return `
        <div class="bullet-row">
          <div class="bullet-head">
            <span>${escapeHtml(t.label)}</span>
            <span class="mono"><strong>${t.val}</strong> (${pct}%)</span>
          </div>
          <div class="bullet-track">
            <div class="bullet-fill" style="width:${Math.max(pct, t.val > 0 ? 4 : 0)}%;background:${t.color};"></div>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderTopAgentsPanel(topAgents) {
  const el = document.getElementById("dash-top-agents");
  if (!el) return;
  if (!topAgents.length) {
    el.innerHTML = `<div style="color:var(--text-muted);font-size:12.5px;padding:18px 0;text-align:center;">暂无智能体调用统计数据</div>`;
    return;
  }
  el.innerHTML = topAgents
    .map(
      (a) => `
      <div class="posture-item">
        <div>
          <div style="font-weight:600;">${escapeHtml(a.agent_name)}</div>
          <div style="font-size:11.5px;color:var(--text-muted);">累计请求 ${a.call_count} 次</div>
        </div>
        ${
          a.block_count > 0
            ? `<span class="pill pill-blocked">阻断 ${a.block_count}</span>`
            : `<span class="pill pill-l1">合规正常</span>`
        }
      </div>
    `
    )
    .join("");
}

/* -------------------- Policy Sandbox -------------------- */
async function loadOverview() {
  try {
    const s = await apiFetch("/api/dashboard/stats");
    document.getElementById("sidebar-version").textContent = s.version || "v0.7.0";

    const badge = document.getElementById("pending-badge");
    if (s.pending_approvals > 0) {
      badge.textContent = s.pending_approvals;
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }

    const tbody = document.getElementById("overview-logs-tbody");
    if (!s.recent_logs.length) {
      tbody.innerHTML = `<tr><td colspan="8" style="color:var(--text-muted);text-align:center;">暂无 MCP 调用审计记录</td></tr>`;
    } else {
      tbody.innerHTML = s.recent_logs
        .map(
          (l) => `<tr>
            <td class="mono">${escapeHtml(l.created_at)}</td>
            <td>${escapeHtml(l.agent_name)}</td>
            <td>${escapeHtml(l.asset_name)}</td>
            <td><code>${escapeHtml(l.tool_name)}</code></td>
            <td class="mono">${escapeHtml(l.action_summary)}</td>
            <td>${riskPill(l.risk_level)}</td>
            <td>${riskPill(l.decision)}</td>
            <td>${
              l.session_id
                ? `<button class="btn btn-secondary btn-sm" onclick="openReplayPlayer('${escapeHtml(l.session_id)}')">过程回放</button>`
                : "-"
            }</td>
          </tr>`
        )
        .join("");
    }
  } catch (err) {
    showToast(err.message);
  }
}

async function runPolicySim() {
  const proto = document.getElementById("sim-proto").value;
  const raw = document.getElementById("sim-input").value.trim();
  const resBox = document.getElementById("sim-result");
  let payload = { protocol: proto, action_type: "command", command: raw };
  if (proto === "api") {
    const parts = raw.split(/\s+/);
    const method = parts.length > 1 ? parts[0].toUpperCase() : "GET";
    const path = parts.length > 1 ? parts.slice(1).join(" ") : parts[0] || "/";
    payload = { protocol: "api", action_type: "api", method, endpoint_path: path };
  }
  try {
    const r = await apiFetch("/api/policy/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    resBox.innerHTML = `判定结果：${riskPill(r.risk_level)} &nbsp; <span>${escapeHtml(r.reason)}</span>`;
    resBox.classList.remove("hidden");
  } catch (err) {
    showToast(err.message);
  }
}

/* -------------------- Multi-Protocol & SQL Assets (Create + Full Edit) -------------------- */
let editingAssetSnapshot = null;

let activeAssetGroup = ["device", "database", "system", "mcp"].includes(localStorage.getItem("bastion_asset_group"))
  ? localStorage.getItem("bastion_asset_group")
  : "device";
let cachedAssetCatalog = null;

let assetFilterState = {
  category: "",
  protocol: "",
  zone: "",
  status: "",
  keyword: "",
};

const ASSET_CATEGORY_LABELS = {
  linux: "Linux 主机",
  windows: "Windows 主机",
  network: "网络设备",
  security: "安全设备",
  cloud: "云与虚拟化",
  database: "数据库",
  business_system: "业务系统",
  portal: "Web 门户",
  stdio: "Stdio 本地进程",
  streamable_http: "Streamable HTTP",
  sse: "HTTP + SSE",
};

function _assetCatLabel(cat) {
  return ASSET_CATEGORY_LABELS[cat] || cat;
}

window.buildAssetFilterControls = function () {
  const pillsBox = document.getElementById("asset-cat-pills");
  const protoSel = document.getElementById("asset-filter-proto");
  const zoneSel = document.getElementById("asset-filter-zone");
  if (!pillsBox) return;

  const isMcp = activeAssetGroup === "mcp";
  if (protoSel) protoSel.classList.toggle("hidden", isMcp);
  if (zoneSel) zoneSel.classList.toggle("hidden", isMcp);

  if (isMcp) {
    const servers = cachedMcpHubServers || [];
    const counts = {};
    servers.forEach((s) => {
      const k = String(s.transport_type || "streamable_http").toLowerCase();
      counts[k] = (counts[k] || 0) + 1;
    });
    const keys = Object.keys(counts);
    if (assetFilterState.category && !counts[assetFilterState.category]) {
      assetFilterState.category = "";
    }
    pillsBox.innerHTML = [
      `<button type="button" class="asset-group-pill ${assetFilterState.category === "" ? "active" : ""}" onclick="selectAssetCategoryFilter('')">全部类型 (${servers.length})</button>`,
      ...keys.map(
        (k) =>
          `<button type="button" class="asset-group-pill ${assetFilterState.category === k ? "active" : ""}" onclick="selectAssetCategoryFilter('${escapeHtml(k)}')">${escapeHtml(_assetCatLabel(k))} (${counts[k]})</button>`
      ),
    ].join("");
    return;
  }

  const groupAssets = cachedAssets.filter((a) => (a.asset_group || "device") === activeAssetGroup);
  const catCounts = {};
  const protoSet = new Set();
  const zoneSet = new Set();
  groupAssets.forEach((a) => {
    const cat = String(a.category || "other").toLowerCase();
    catCounts[cat] = (catCounts[cat] || 0) + 1;
    if (a.protocol) protoSet.add(String(a.protocol).toLowerCase());
    if (a.zone) zoneSet.add(String(a.zone));
  });

  if (assetFilterState.category && !catCounts[assetFilterState.category]) {
    assetFilterState.category = "";
  }
  const catKeys = Object.keys(catCounts).sort((a, b) => catCounts[b] - catCounts[a]);
  pillsBox.innerHTML = [
    `<button type="button" class="asset-group-pill ${assetFilterState.category === "" ? "active" : ""}" onclick="selectAssetCategoryFilter('')">全部类别 (${groupAssets.length})</button>`,
    ...catKeys.map(
      (k) =>
        `<button type="button" class="asset-group-pill ${assetFilterState.category === k ? "active" : ""}" onclick="selectAssetCategoryFilter('${escapeHtml(k)}')">${escapeHtml(_assetCatLabel(k))} (${catCounts[k]})</button>`
    ),
  ].join("");

  if (protoSel) {
    const prevProto = assetFilterState.protocol || "";
    const protos = Array.from(protoSet).sort();
    protoSel.innerHTML = `<option value="">全部协议</option>` + protos.map((p) => `<option value="${escapeHtml(p)}">${escapeHtml(p.toUpperCase())}</option>`).join("");
    protoSel.value = protos.includes(prevProto) ? prevProto : "";
    assetFilterState.protocol = protoSel.value;
  }
  if (zoneSel) {
    const prevZone = assetFilterState.zone || "";
    const zones = Array.from(zoneSet).sort();
    zoneSel.innerHTML = `<option value="">全部安全域</option>` + zones.map((z) => `<option value="${escapeHtml(z)}">${escapeHtml(z)}</option>`).join("");
    zoneSel.value = zones.includes(prevZone) ? prevZone : "";
    assetFilterState.zone = zoneSel.value;
  }
};

window.selectAssetCategoryFilter = function (cat) {
  assetFilterState.category = cat || "";
  if (ENHANCED_TABLE_STATE["assets-tbody"]) ENHANCED_TABLE_STATE["assets-tbody"].page = 1;
  buildAssetFilterControls();
  if (activeAssetGroup === "mcp") {
    renderMcpHubServersList();
  } else {
    renderInfraAssetsTable();
  }
};

window.onAssetFilterChange = function () {
  assetFilterState.protocol = document.getElementById("asset-filter-proto")?.value || "";
  assetFilterState.zone = document.getElementById("asset-filter-zone")?.value || "";
  assetFilterState.status = document.getElementById("asset-filter-status")?.value || "";
  assetFilterState.keyword = (document.getElementById("asset-filter-kw")?.value || "").trim().toLowerCase();
  if (ENHANCED_TABLE_STATE["assets-tbody"]) ENHANCED_TABLE_STATE["assets-tbody"].page = 1;
  if (activeAssetGroup === "mcp") {
    renderMcpHubServersList();
  } else {
    renderInfraAssetsTable();
  }
};

window.resetAssetFilters = function () {
  assetFilterState = { category: "", protocol: "", zone: "", status: "", keyword: "" };
  const pEl = document.getElementById("asset-filter-proto");
  const zEl = document.getElementById("asset-filter-zone");
  const sEl = document.getElementById("asset-filter-status");
  const kEl = document.getElementById("asset-filter-kw");
  if (pEl) pEl.value = "";
  if (zEl) zEl.value = "";
  if (sEl) sEl.value = "";
  if (kEl) kEl.value = "";
  if (ENHANCED_TABLE_STATE["assets-tbody"]) ENHANCED_TABLE_STATE["assets-tbody"].page = 1;
  buildAssetFilterControls();
  if (activeAssetGroup === "mcp") {
    renderMcpHubServersList();
  } else {
    renderInfraAssetsTable();
  }
};

window.switchAssetGroupTab = function (grp) {
  activeAssetGroup = ["device", "database", "system", "mcp"].includes(grp) ? grp : "device";
  localStorage.setItem("bastion_asset_group", activeAssetGroup);
  assetFilterState.category = "";
  assetFilterState.protocol = "";
  const pEl = document.getElementById("asset-filter-proto");
  if (pEl) pEl.value = "";
  if (ENHANCED_TABLE_STATE["assets-tbody"]) ENHANCED_TABLE_STATE["assets-tbody"].page = 1;

  document.querySelectorAll(".asset-group-tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.agroup === activeAssetGroup);
  });
  const isMcp = activeAssetGroup === "mcp";
  document.getElementById("asset-pane-infra")?.classList.toggle("hidden", isMcp);
  document.getElementById("asset-pane-mcp")?.classList.toggle("hidden", !isMcp);
  document.getElementById("asset-header-actions-infra")?.classList.toggle("hidden", isMcp);
  document.getElementById("asset-header-actions-mcp")?.classList.toggle("hidden", !isMcp);

  const addBtn = document.getElementById("btn-add-asset-primary");
  if (addBtn) {
    const labelMap = {
      device: "+ 纳管新设备资产",
      database: "+ 纳管新数据库资产",
      system: "+ 纳管新业务系统",
    };
    addBtn.textContent = labelMap[activeAssetGroup] || "+ 纳管新资产";
  }

  buildAssetFilterControls();
  if (isMcp) {
    renderMcpHubServersList();
  } else {
    renderInfraAssetsTable();
  }
};

window.openAssetModalForActiveGroup = function () {
  openAssetModal(null, activeAssetGroup);
};

window.loadAssetCenter = async function () {
  try {
    const catalog = await apiFetch("/api/assets/catalog");
    cachedAssetCatalog = catalog;
    cachedAssets = [
      ...(catalog.devices || []),
      ...(catalog.databases || []),
      ...(catalog.systems || []),
    ];
    cachedMcpHubServers = catalog.mcps || [];
    cachedGrantableTools = [];

    const c = catalog.counts || {};
    const setCnt = (id, v) => {
      const el = document.getElementById(id);
      if (el) el.textContent = v ?? 0;
    };
    setCnt("ac-cnt-device", c.devices ?? 0);
    setCnt("ac-cnt-database", c.databases ?? 0);
    setCnt("ac-cnt-system", c.systems ?? 0);
    setCnt("ac-cnt-mcp", c.mcps ?? 0);

    switchAssetGroupTab(activeAssetGroup);
  } catch (err) {
    showToast(err.message);
  }
};

async function loadAssets() {
  return window.loadAssetCenter();
}

function renderInfraAssetsTable() {
  const canEdit = userHasPerm("assets:write") || userHasPerm("iam:manage");
  const tbody = document.getElementById("assets-tbody");
  if (!tbody) return;
  const groupList = cachedAssets.filter((a) => (a.asset_group || "device") === activeAssetGroup);
  const kw = assetFilterState.keyword;
  const list = groupList.filter((a) => {
    if (assetFilterState.category && String(a.category || "").toLowerCase() !== assetFilterState.category) return false;
    if (assetFilterState.protocol && String(a.protocol || "").toLowerCase() !== assetFilterState.protocol) return false;
    if (assetFilterState.zone && String(a.zone || "") !== assetFilterState.zone) return false;
    if (assetFilterState.status === "enabled" && !a.enabled) return false;
    if (assetFilterState.status === "disabled" && a.enabled) return false;
    if (kw) {
      const ext = a.extra_config || {};
      const hay = [a.name, a.host, a.port, a.category, a.protocol, a.zone, a.tags, a.description, ext.portal_url, ext.base_url]
        .map((v) => String(v || "").toLowerCase())
        .join(" ");
      if (!hay.includes(kw)) return false;
    }
    return true;
  });

  const statsEl = document.getElementById("asset-filter-stats");
  if (statsEl) statsEl.textContent = `命中 ${list.length} / 共 ${groupList.length} 条`;

  const emptyHintMap = {
    device: "尚未纳管任何服务器、网络或安全设备资产，请点击右上角「+ 纳管新设备资产」或批量导入",
    database: "尚未纳管任何数据库资产（支持 PostgreSQL / MySQL / SQL Server / Oracle），请点击右上角添加",
    system: "尚未纳管任何企业业务系统，点击右上角「+ 纳管新业务系统」即可发布员工门户入口或托管后端 API",
  };

  if (!list.length) {
    const msg = groupList.length ? "当前筛选条件下无匹配资产，请调整筛选条件或点击「重置筛选」" : (emptyHintMap[activeAssetGroup] || "暂无资产记录");
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:24px;">${escapeHtml(msg)}</td></tr>`;
    return;
  }

  tbody.innerHTML = list
    .map((a) => {
      const cs = a.credential_summary || {};
      const ext = a.extra_config || {};
      let credDesc = "未配置密钥";
      if (a.protocol === "portal") {
        credDesc = '<span style="color:var(--cyan);">门户跳转入口（免托管账密）</span>';
      } else if (cs.has_private_key) {
        credDesc = "SSH私钥已加密";
      } else if (cs.has_password) {
        credDesc = `账号(${escapeHtml(cs.username || "-")})口令已加密`;
      } else if (cs.has_token || cs.has_api_key) {
        credDesc = `API凭据(${escapeHtml(cs.auth_type || "token")})已加密`;
      }
      const protoBadge =
        a.protocol === "sql" && ext.db_engine
          ? `sql · ${ext.db_engine}`
          : a.protocol === "portal"
          ? "WEB 门户入口"
          : a.asset_group === "system" && a.protocol === "api"
          ? "WEB + REST API"
          : a.protocol;
      const hpBadge = a.is_honeypot
        ? ` <span class="pill pill-blocked" title="高交互欺骗诱捕资产：任何智能体触碰将立即冻结 Token">蜜罐诱捕</span>`
        : "";
      const stBadge = a.enabled === false ? ` <span class="pill pill-l2">已停用</span>` : "";
      const catLabel = ext.system_type ? `${a.category} · ${ext.system_type}` : a.category;
      const endpointHtml =
        a.asset_group === "system" && a.portal_url
          ? `<a href="${escapeHtml(a.portal_url)}" target="_blank" rel="noopener noreferrer" class="mono" style="color:var(--primary);text-decoration:none;">${escapeHtml(a.portal_url)} ↗</a>
             ${a.protocol === "api" ? `<div class="mono" style="font-size:11px;color:var(--text-muted);">API: ${escapeHtml(a.host)}:${a.port}</div>` : ""}`
          : `<span class="mono">${escapeHtml(a.host)}:${a.port}</span>`;

      return `<tr>
        <td class="mono">#${a.id}</td>
        <td><strong>${escapeHtml(a.name)}</strong>${hpBadge}${stBadge}<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(a.description || "")}</div></td>
        <td>${escapeHtml(catLabel)}</td>
        <td><span class="pill pill-proto">${escapeHtml(protoBadge)}</span></td>
        <td>${endpointHtml}</td>
        <td><code>${escapeHtml(a.zone)}</code></td>
        <td style="color:#34d399;font-size:12px;">${credDesc}</td>
        <td>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            ${canEdit ? `<button class="btn btn-primary btn-sm" onclick="openAssetModal(${a.id})">编辑</button>` : ""}
            <button class="btn btn-secondary btn-sm" onclick="testAsset(${a.id})">连通探测</button>
            ${canEdit ? `<button class="btn btn-danger btn-sm" onclick="removeAsset(${a.id})">移除</button>` : ""}
          </div>
        </td>
      </tr>`;
    })
    .join("");
}

function renderProtoFields(proto, assetObj = null) {
  const isSameProto = assetObj && assetObj.protocol === proto;
  const cs = isSameProto ? assetObj.credential_summary || {} : {};
  const ext = assetObj ? assetObj.extra_config || {} : {};
  const pwHint = cs.has_password
    ? `<span style="color:var(--emerald);font-size:11.5px;">（已加密保存，留空保持不变）</span>`
    : "";
  const pkeyHint = cs.has_private_key
    ? `<span style="color:var(--emerald);font-size:11.5px;">（私钥已加密，留空保持不变）</span>`
    : "";
  const tokHint = cs.has_token || cs.has_api_key
    ? `<span style="color:var(--emerald);font-size:11.5px;">（凭据已加密，留空保持不变）</span>`
    : "";

  if (proto === "portal") {
    return `
      <div class="form-row">
        <div class="form-group">
          <label>业务系统访问入口 URL（员工登录个人门户后可一键点击进入）</label>
          <input type="text" id="f-portal-url" value="${escapeHtml(ext.portal_url || assetObj?.portal_url || "")}" placeholder="如 https://oa.company.com 或 https://grafana.company.com" class="mono" />
        </div>
        <div class="form-group">
          <label>业务系统类型标签</label>
          <input type="text" id="f-sys-type" value="${escapeHtml(ext.system_type || "企业业务系统")}" placeholder="如 办公协同 / 生产业务 / 研发平台 / 监控系统" />
        </div>
      </div>
      <div class="login-arch-note" style="margin-top:0;margin-bottom:12px;">
        当前选择「纯 Web 门户入口」模式：无需填写底层服务器账密，授权后员工登录个人门户即可在「我的业务系统」中看到该系统卡片并一键访问。如需同时让智能体通过个人 MCP 令牌代调用该系统的后端接口，请将协议切换为 <strong>REST API（Web 入口 + API 托管）</strong>。
      </div>
    `;
  }
  if (proto === "ssh") {
    return `
      <div class="form-row">
        <div class="form-group"><label>SSH 用户名</label><input type="text" id="f-user" value="${escapeHtml(cs.username || "root")}" /></div>
        <div class="form-group"><label>SSH 密码 ${pwHint}</label><input type="password" id="f-pass" placeholder="${cs.has_password ? "留空保持原加密密码不变，输入新值则覆盖" : "输入密码或留空改用私钥"}" /></div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label>通道模式</label>
          <select id="f-ssh-mode">
            <option value="exec" ${ext.ssh_mode !== "shell" ? "selected" : ""}>Linux 标准 Exec 模式</option>
            <option value="shell" ${ext.ssh_mode === "shell" ? "selected" : ""}>网络/安全设备交互式 Shell 模式</option>
          </select>
        </div>
        <div class="form-group">
          <label>设备去分页指令（仅交互 Shell 可选）</label>
          <input type="text" id="f-paging" value="${escapeHtml(ext.disable_paging_cmd || "")}" placeholder="如 screen-length 0 temporary 或 terminal length 0" />
        </div>
      </div>
      <div class="form-group"><label>SSH 私钥 PEM（可选） ${pkeyHint}</label><textarea id="f-pkey" rows="3" placeholder="${cs.has_private_key ? "留空保持原私钥不变；粘贴新私钥则覆盖" : "-----BEGIN OPENSSH PRIVATE KEY-----"}"></textarea></div>
    `;
  }
  if (proto === "winrm") {
    return `
      <div class="form-row">
        <div class="form-group"><label>Windows 管理员用户名</label><input type="text" id="f-user" value="${escapeHtml(cs.username || "Administrator")}" /></div>
        <div class="form-group"><label>密码 ${pwHint}</label><input type="password" id="f-pass" placeholder="${cs.has_password ? "留空保持原密码不变" : ""}" /></div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label>WinRM 认证协议</label>
          <select id="f-transport">
            <option value="ntlm" ${ext.transport !== "basic" ? "selected" : ""}>NTLM（推荐）</option>
            <option value="basic" ${ext.transport === "basic" ? "selected" : ""}>Basic</option>
          </select>
        </div>
        <div class="form-group">
          <label>HTTPS 加密通道</label>
          <select id="f-ssl">
            <option value="false" ${!ext.use_ssl ? "selected" : ""}>HTTP (5985)</option>
            <option value="true" ${ext.use_ssl ? "selected" : ""}>HTTPS (5986)</option>
          </select>
        </div>
      </div>
    `;
  }
  if (proto === "telnet") {
    return `
      <div class="form-row">
        <div class="form-group"><label>登录用户名（可选）</label><input type="text" id="f-user" value="${escapeHtml(cs.username || "")}" /></div>
        <div class="form-group"><label>登录密码 ${pwHint}</label><input type="password" id="f-pass" placeholder="${cs.has_password ? "留空保持原密码不变" : ""}" /></div>
      </div>
      <div class="form-group">
        <label>去分页指令（可选）</label>
        <input type="text" id="f-paging" value="${escapeHtml(ext.disable_paging_cmd || "")}" placeholder="如 terminal length 0" />
      </div>
    `;
  }
  if (proto === "sql") {
    const curEng = ext.db_engine || "postgresql";
    const curDb = ext.database || ext.service_name || "";
    return `
      <div class="form-row">
        <div class="form-group">
          <label>数据库引擎类型</label>
          <select id="f-db-engine" onchange="onSqlEngineChange()">
            <option value="postgresql" ${curEng === "postgresql" ? "selected" : ""}>PostgreSQL (5432)</option>
            <option value="mysql" ${curEng === "mysql" ? "selected" : ""}>MySQL / MariaDB (3306)</option>
            <option value="sqlserver" ${curEng === "sqlserver" ? "selected" : ""}>SQL Server (1433)</option>
            <option value="oracle" ${curEng === "oracle" ? "selected" : ""}>Oracle Database (1521)</option>
          </select>
        </div>
        <div class="form-group">
          <label>默认数据库名 / Oracle Service Name</label>
          <input type="text" id="f-dbname" value="${escapeHtml(curDb)}" placeholder="如 postgres / mydb / ORCL" />
        </div>
      </div>
      <div class="form-row">
        <div class="form-group"><label>数据库账号</label><input type="text" id="f-user" value="${escapeHtml(cs.username || "")}" placeholder="建议配置最小权限只读或运维账号" /></div>
        <div class="form-group"><label>数据库密码 ${pwHint}</label><input type="password" id="f-pass" placeholder="${cs.has_password ? "留空保持原数据库密码不变" : ""}" /></div>
      </div>
      <div class="form-group">
        <label>Oracle SID（仅老版本 Oracle 按 SID 连接时选填，Service Name 留空即可）</label>
        <input type="text" id="f-ora-sid" value="${escapeHtml(ext.sid || "")}" placeholder="可选，默认留空使用 Service Name" />
      </div>
    `;
  }
  const curAuth = cs.auth_type || "bearer";
  const curHeaderOrUser = curAuth === "basic" ? cs.username || "" : cs.header_name || "";
  return `
    <div class="form-row">
      <div class="form-group">
        <label>业务系统 Web 门户入口 URL（可选，配置后员工可在个人门户一键打开系统页面）</label>
        <input type="text" id="f-portal-url" value="${escapeHtml(ext.portal_url || "")}" placeholder="如 https://cmdb.company.com（留空按下方协议地址生成）" class="mono" />
      </div>
      <div class="form-group">
        <label>业务系统类型标签（可选）</label>
        <input type="text" id="f-sys-type" value="${escapeHtml(ext.system_type || "")}" placeholder="如 CMDB 资产库 / 工单系统 / 云管平台" />
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>协议头 (Scheme)</label>
        <select id="f-scheme">
          <option value="https" ${ext.scheme !== "http" ? "selected" : ""}>HTTPS</option>
          <option value="http" ${ext.scheme === "http" ? "selected" : ""}>HTTP</option>
        </select>
      </div>
      <div class="form-group">
        <label>认证注入类型</label>
        <select id="f-auth-type">
          <option value="bearer" ${curAuth === "bearer" ? "selected" : ""}>Bearer Token</option>
          <option value="api_key_header" ${curAuth === "api_key_header" ? "selected" : ""}>自定义 Header API-Key</option>
          <option value="basic" ${curAuth === "basic" ? "selected" : ""}>HTTP Basic Auth</option>
        </select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>Token / API Key / Basic密码 ${tokHint}${pwHint}</label><input type="password" id="f-token" placeholder="${cs.has_token || cs.has_api_key || cs.has_password ? "留空保持原加密凭据不变" : ""}" /></div>
      <div class="form-group"><label>Header 名称 或 Basic 用户名</label><input type="text" id="f-header-user" value="${escapeHtml(curHeaderOrUser)}" placeholder="如 X-API-Key 或 admin" /></div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>基础路径前缀 (可选)</label><input type="text" id="f-basepath" value="${escapeHtml(ext.base_path || "")}" placeholder="如 /api/v1" /></div>
      <div class="form-group"><label>连通探测路径</label><input type="text" id="f-healthpath" value="${escapeHtml(ext.health_path || "/")}" /></div>
    </div>
  `;
}

window.openAssetModal = function (editId = null, defaultGroup = null) {
  const a = editId ? cachedAssets.find((x) => x.id === editId) : null;
  editingAssetSnapshot = a || null;
  const isEdit = !!a;
  const grp = defaultGroup || activeAssetGroup || "device";
  let initProto = a ? a.protocol : "ssh";
  let initCat = a ? a.category : "linux";
  let initPort = a ? a.port : 22;
  if (!isEdit) {
    if (grp === "database") {
      initCat = "database";
      initProto = "sql";
      initPort = 5432;
    } else if (grp === "system") {
      initCat = "business_system";
      initProto = "portal";
      initPort = 443;
    }
  }

  openModal(
    isEdit ? `编辑修改资产 #${a.id} — ${a.name}` : "纳管受控资产（设备 / 数据库 / 业务系统）",
    `
    <div class="form-row">
      <div class="form-group"><label>资产名称</label><input type="text" id="a-name" value="${escapeHtml(a?.name || "")}" placeholder="如 OA协同系统 / prod-pg-db01 / prod-linux-01" /></div>
      <div class="form-group">
        <label>资产所属分类</label>
        <select id="a-cat" onchange="onAssetCatChange()">
          <option value="business_system" ${initCat === "business_system" ? "selected" : ""}>企业业务系统（Web 门户入口 / 业务 API）</option>
          <option value="database" ${initCat === "database" ? "selected" : ""}>数据库系统 (PostgreSQL / MySQL / SQL Server / Oracle)</option>
          <option value="linux" ${initCat === "linux" ? "selected" : ""}>Linux 服务器</option>
          <option value="windows" ${initCat === "windows" ? "selected" : ""}>Windows 服务器</option>
          <option value="network" ${initCat === "network" ? "selected" : ""}>网络设备 (交换机/路由器)</option>
          <option value="security" ${initCat === "security" ? "selected" : ""}>安全设备 (防火墙/WAF/态势)</option>
          <option value="cloud" ${initCat === "cloud" ? "selected" : ""}>云平台网关系统</option>
          <option value="virtualization" ${initCat === "virtualization" ? "selected" : ""}>虚拟化平台 (vCenter/PVE/KVM)</option>
        </select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>接入方式与协议</label>
        <select id="a-proto" onchange="onProtoChange()">
          <option value="portal" ${initProto === "portal" ? "selected" : ""}>业务系统纯 Web 门户入口（员工门户卡片直达）</option>
          <option value="api" ${initProto === "api" ? "selected" : ""}>REST API（支持 Web 入口 + 个人 MCP 令牌代填凭据调用）</option>
          <option value="sql" ${initProto === "sql" ? "selected" : ""}>SQL 数据库直连 (MySQL / PG / MSSQL / Oracle)</option>
          <option value="ssh" ${initProto === "ssh" ? "selected" : ""}>SSH (Linux / 网络安全 CLI)</option>
          <option value="winrm" ${initProto === "winrm" ? "selected" : ""}>WinRM (Windows PowerShell)</option>
          <option value="telnet" ${initProto === "telnet" ? "selected" : ""}>Telnet (传统网络终端)</option>
        </select>
      </div>
      <div class="form-group"><label>所属安全域 (Zone)</label><input type="text" id="a-zone" value="${escapeHtml(a?.zone || "prod-core")}" /></div>
    </div>
    <div id="a-host-port-row" class="form-row ${initProto === "portal" ? "hidden" : ""}">
      <div class="form-group"><label>主机 IP 或域名</label><input type="text" id="a-host" value="${escapeHtml(a?.host || "")}" placeholder="example.internal 或 IP" /></div>
      <div class="form-group"><label>端口</label><input type="number" id="a-port" value="${initPort}" /></div>
    </div>
    <div id="proto-dynamic-fields">${renderProtoFields(initProto, a)}</div>
    <div class="form-row">
      <div class="form-group"><label>功能与用途说明</label><input type="text" id="a-desc" value="${escapeHtml(a?.description || "")}" placeholder="说明该系统/设备承载的业务职能" /></div>
      <div class="form-group">
        <label>资产启用状态</label>
        <select id="a-enabled">
          <option value="true" ${a?.enabled !== false ? "selected" : ""}>启用（允许按授权策略访问）</option>
          <option value="false" ${a?.enabled === false ? "selected" : ""}>停用隔离（临时关闭访问）</option>
        </select>
      </div>
    </div>
    <div class="form-group" style="background:var(--bg-hover);padding:10px 12px;border-radius:var(--radius-sm);border:1px dashed var(--danger);">
      <label style="display:flex;align-items:center;gap:8px;margin:0;cursor:pointer;color:var(--danger);font-weight:600;">
        <input type="checkbox" id="a-honeypot" ${a?.is_honeypot ? "checked" : ""} /> 设为高交互蜜罐诱捕资产（Canary Honeypot：一旦有智能体试图连接操作，立即阻断并自动冻结其 Token）
      </label>
    </div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitAsset(${isEdit ? a.id : "null"})">${isEdit ? "保存修改" : "加密保存资产"}</button>
    </div>
  `,
    true
  );
};

window.onAssetCatChange = function () {
  const cat = document.getElementById("a-cat")?.value;
  const protoEl = document.getElementById("a-proto");
  if (!protoEl || editingAssetSnapshot) return;
  if (cat === "business_system") protoEl.value = "portal";
  else if (cat === "database") protoEl.value = "sql";
  else if (cat === "windows") protoEl.value = "winrm";
  else if (cat === "cloud" || cat === "virtualization") protoEl.value = "api";
  else protoEl.value = "ssh";
  onProtoChange();
};

window.onProtoChange = function () {
  const proto = document.getElementById("a-proto").value;
  const portMap = { ssh: 22, winrm: 5985, sql: 5432, api: 443, portal: 443, telnet: 23 };
  document.getElementById("a-host-port-row")?.classList.toggle("hidden", proto === "portal");
  if (editingAssetSnapshot && editingAssetSnapshot.protocol === proto) {
    document.getElementById("a-port").value = editingAssetSnapshot.port;
  } else {
    document.getElementById("a-port").value = portMap[proto] || 22;
  }
  if (proto === "sql") document.getElementById("a-cat").value = "database";
  if (proto === "portal") document.getElementById("a-cat").value = "business_system";
  document.getElementById("proto-dynamic-fields").innerHTML = renderProtoFields(proto, editingAssetSnapshot);
};

window.onSqlEngineChange = function () {
  const eng = document.getElementById("f-db-engine")?.value;
  const dbPorts = { postgresql: 5432, mysql: 3306, sqlserver: 1433, oracle: 1521 };
  if (eng && dbPorts[eng]) document.getElementById("a-port").value = dbPorts[eng];
};

window.submitAsset = async function (editId = null) {
  const proto = document.getElementById("a-proto").value;
  let credentials = {};
  let extra_config = {};

  if (proto === "portal") {
    const portalUrl = document.getElementById("f-portal-url")?.value.trim() || "";
    if (!portalUrl) {
      showToast("请填写业务系统访问入口 URL");
      return;
    }
    extra_config = {
      portal_url: portalUrl,
      system_type: document.getElementById("f-sys-type")?.value.trim() || "企业业务系统",
      api_enabled: false,
    };
  } else if (proto === "ssh") {
    credentials = {
      username: document.getElementById("f-user").value.trim(),
      password: document.getElementById("f-pass").value,
      private_key: document.getElementById("f-pkey").value.trim(),
    };
    extra_config = {
      ssh_mode: document.getElementById("f-ssh-mode").value,
      disable_paging_cmd: document.getElementById("f-paging").value.trim(),
    };
  } else if (proto === "winrm") {
    credentials = {
      username: document.getElementById("f-user").value.trim(),
      password: document.getElementById("f-pass").value,
    };
    extra_config = {
      transport: document.getElementById("f-transport").value,
      use_ssl: document.getElementById("f-ssl").value === "true",
    };
  } else if (proto === "telnet") {
    credentials = {
      username: document.getElementById("f-user").value.trim(),
      password: document.getElementById("f-pass").value,
    };
    extra_config = {
      disable_paging_cmd: document.getElementById("f-paging").value.trim(),
    };
  } else if (proto === "sql") {
    const dbEngine = document.getElementById("f-db-engine").value;
    const dbName = document.getElementById("f-dbname").value.trim();
    const oraSid = document.getElementById("f-ora-sid").value.trim();
    credentials = {
      username: document.getElementById("f-user").value.trim(),
      password: document.getElementById("f-pass").value,
    };
    extra_config = {
      db_engine: dbEngine,
      database: dbName,
      service_name: dbEngine === "oracle" ? dbName : "",
      sid: dbEngine === "oracle" ? oraSid : "",
    };
  } else if (proto === "api") {
    const authType = document.getElementById("f-auth-type").value;
    const secretVal = document.getElementById("f-token").value;
    const headerOrUser = document.getElementById("f-header-user").value.trim();
    credentials = { auth_type: authType };
    if (authType === "bearer") credentials.token = secretVal;
    if (authType === "api_key_header") {
      credentials.api_key = secretVal;
      credentials.header_name = headerOrUser || "X-API-Key";
    }
    if (authType === "basic") {
      credentials.username = headerOrUser || "admin";
      credentials.password = secretVal;
    }
    extra_config = {
      portal_url: document.getElementById("f-portal-url")?.value.trim() || "",
      system_type: document.getElementById("f-sys-type")?.value.trim() || "",
      api_enabled: true,
      scheme: document.getElementById("f-scheme").value,
      base_path: document.getElementById("f-basepath").value.trim(),
      health_path: document.getElementById("f-healthpath").value.trim() || "/",
      verify_ssl: false,
    };
  }

  const bodyObj = {
    name: document.getElementById("a-name").value.trim(),
    category: document.getElementById("a-cat").value,
    protocol: proto,
    host: proto === "portal" ? "" : document.getElementById("a-host").value.trim(),
    port: Number(document.getElementById("a-port")?.value || 443),
    zone: document.getElementById("a-zone").value.trim() || "default",
    description: document.getElementById("a-desc").value.trim(),
    enabled: document.getElementById("a-enabled")?.value !== "false",
    is_honeypot: !!document.getElementById("a-honeypot")?.checked,
    credentials,
    extra_config,
  };

  try {
    let saved = null;
    if (editId) {
      saved = await apiFetch(`/api/assets/${editId}`, {
        method: "PUT",
        body: JSON.stringify(bodyObj),
      });
      showToast(`资产 #${editId} 配置已修改生效`);
    } else {
      saved = await apiFetch("/api/assets", {
        method: "POST",
        body: JSON.stringify(bodyObj),
      });
      showToast("资产已成功纳管");
    }
    if (saved?.asset_group) {
      activeAssetGroup = saved.asset_group;
    }
    closeModal();
    loadAssetCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.downloadAssetImportTemplate = async function () {
  try {
    const resp = await fetch("/api/assets/import/template", {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (!resp.ok) throw new Error("下载导入模板失败");
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ai_ops_bastion_assets_template.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast("CSV 资产批量导入模板已下载");
  } catch (err) {
    showToast(err.message);
  }
};

window.fillBatchAssetDemoCsv = function () {
  const ta = document.getElementById("bi-content");
  if (!ta) return;
  ta.value = [
    "name,category,protocol,host,port,zone,username,password,db_engine,database,device_vendor,tags,description",
    "demo-web-01,linux,ssh,198.51.100.11,22,prod-dmz,ops_ro,DemoPass123!,,,\"\",\"web,nginx\",批量导入Linux示例",
    "demo-win-01,windows,winrm,198.51.100.21,5985,corp-ad,svc_winrm,WinPass123!,,,\"\",\"windows\",批量导入Windows示例",
    "demo-pg-01,database,sql,198.51.100.31,5432,prod-db,dba_ro,DbPass123!,postgresql,orders,,\"postgres\",批量导入PG示例",
  ].join("\n");
};

window.openBatchImportAssetsModal = function () {
  openModal(
    "批量导入纳管基础设施资产（CSV / Excel / JSON）",
    `
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;">
      <div style="font-size:12.5px;color:var(--text-muted);">
        支持上传 Excel 导出的 <code>.csv</code>（自动兼容 UTF-8 / GBK）或 <code>.json</code> 文件，也支持直接粘贴表格数据。所有凭据入库前自动 Fernet 加密。
      </div>
      <div style="display:flex;gap:8px;">
        <button type="button" class="btn btn-secondary btn-sm" onclick="downloadAssetImportTemplate()">下载标准 CSV 模板</button>
        <button type="button" class="btn btn-secondary btn-sm" onclick="fillBatchAssetDemoCsv()">填充示例数据</button>
      </div>
    </div>

    <div class="form-row">
      <div class="form-group">
        <label>选择本地 CSV / JSON 文件（可选，优先于下方文本框）</label>
        <input type="file" id="bi-file" accept=".csv,.json,.txt" />
      </div>
      <div class="form-group">
        <label>同名资产冲突处理策略</label>
        <select id="bi-conflict">
          <option value="skip">跳过已存在的同名资产（推荐默认）</option>
          <option value="update">覆盖更新已有资产配置与非空凭据</option>
          <option value="error">同名视为错误并阻断该行</option>
        </select>
      </div>
    </div>

    <div class="form-group">
      <label>或直接粘贴 CSV / JSON 批量数据（支持表头：<code>name,category,protocol,host,port,zone,username,password,db_engine,database,base_url,device_vendor,tags,description</code>）</label>
      <textarea id="bi-content" rows="7" class="mono" style="font-size:12px;" placeholder="name,category,protocol,host,port,zone,username,password&#10;prod-linux-01,linux,ssh,198.51.100.10,22,prod,ops_ro,YourPass123!"></textarea>
    </div>

    <div id="bi-result-box" class="hidden" style="margin-bottom:12px;"></div>

    <div class="modal-footer">
      <button type="button" class="btn btn-secondary" onclick="closeModal()">关闭</button>
      <button type="button" class="btn btn-secondary" onclick="submitBatchImportAssets(true)">校验预览 (Dry-Run)</button>
      <button type="button" class="btn btn-primary" onclick="submitBatchImportAssets(false)">确认批量导入</button>
    </div>
    `,
    true
  );
};

window.submitBatchImportAssets = async function (dryRun = false) {
  const fileEl = document.getElementById("bi-file");
  const file = fileEl?.files?.[0] || null;
  const conflictMode = document.getElementById("bi-conflict")?.value || "skip";
  const content = document.getElementById("bi-content")?.value || "";
  const resBox = document.getElementById("bi-result-box");

  try {
    let res;
    if (file) {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("conflict_mode", conflictMode);
      fd.append("dry_run", dryRun ? "true" : "false");
      const resp = await fetch("/api/assets/import-file", {
        method: "POST",
        headers: { Authorization: `Bearer ${authToken}` },
        body: fd,
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "文件导入失败");
      res = data;
    } else {
      res = await apiFetch("/api/assets/import", {
        method: "POST",
        body: JSON.stringify({
          content,
          format: "auto",
          conflict_mode: conflictMode,
          dry_run: dryRun,
        }),
      });
    }

    const errHtml = (res.errors || []).length
      ? `<div style="margin-top:8px;color:var(--danger);font-size:12px;">
          <strong>异常行明细：</strong>
          <ul style="margin:4px 0 0 18px;">${res.errors.map((e) => `<li>第 ${e.row} 行 [${escapeHtml(e.name)}]: ${escapeHtml(e.reason)}</li>`).join("")}</ul>
        </div>`
      : "";

    if (resBox) {
      resBox.innerHTML = `
        <div style="padding:10px 12px;border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--bg-elevated);font-size:13px;">
          <div><strong>${res.dry_run ? "校验预览结果（未写入数据库）" : "批量导入完成"}</strong>：
            共解析 <strong>${res.total_rows}</strong> 条 ·
            新增 <strong style="color:var(--emerald);">${res.created_count}</strong> ·
            更新 <strong style="color:var(--primary);">${res.updated_count}</strong> ·
            跳过 <strong>${res.skipped_count}</strong> ·
            失败 <strong style="color:var(--danger);">${res.failed_count}</strong>
          </div>
          ${errHtml}
        </div>`;
      resBox.classList.remove("hidden");
    }

    if (!dryRun) {
      showToast(`批量导入完成：新增 ${res.created_count} 台，更新 ${res.updated_count} 台，跳过 ${res.skipped_count} 台`);
      loadAssets();
    } else {
      showToast("校验预览完成，请核对下方统计结果");
    }
  } catch (err) {
    showToast(err.message);
  }
};

window.testAsset = async function (id) {
  showToast("正在发起连通性探测...");
  try {
    const res = await apiFetch(`/api/assets/${id}/test`, { method: "POST" });
    openModal(
      `资产 #${id} 连通性探测结果`,
      `
      <p style="margin-bottom:10px;">状态：${res.success ? '<span class="pill pill-l1">连通正常</span>' : '<span class="pill pill-blocked">连接失败</span>'} &nbsp; 耗时：<code>${res.duration_ms} ms</code></p>
      <pre class="code-block">${escapeHtml(res.output || res.error || "(无输出)")}</pre>
      `
    );
  } catch (err) {
    showToast(err.message);
  }
};

window.removeAsset = async function (id) {
  if (!confirm(`确定移除资产 #${id} 吗？`)) return;
  try {
    await apiFetch(`/api/assets/${id}`, { method: "DELETE" });
    showToast("资产已移除");
    loadAssets();
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- User MCP Token Governance & Revocation (Admin Never Mints Tokens) -------------------- */
async function loadAgents() {
  try {
    const [list, assets] = await Promise.all([
      apiFetch("/api/agents"),
      cachedAssets.length ? Promise.resolve(cachedAssets) : apiFetch("/api/assets"),
    ]);
    cachedAgents = list;
    cachedAssets = assets;
    const assetNameMap = {};
    (cachedAssets || []).forEach((a) => {
      assetNameMap[String(a.id)] = `#${a.id} ${a.name}`;
    });

    const canWrite = userHasPerm("agents:write") || userHasPerm("iam:manage");
    const tbody = document.getElementById("agents-tbody");
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="10" style="text-align:center;color:var(--text-muted);padding:24px;">当前暂无员工自助创建的 MCP 令牌记录（管理员配置人员资产访问权限后，由员工登录个人门户自行创建令牌）</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((ag) => {
        const bu = ag.bound_user_summary;
        const ownerHtml = bu
          ? `<div><strong>${escapeHtml(bu.display_name || bu.username)}</strong> <span class="pill pill-proto" style="font-size:10px;">${escapeHtml(String(bu.identity_source).toUpperCase())}</span></div>
             <div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(bu.dept_full_path || bu.department || bu.username)}</div>`
          : `<span class="pill pill-l2">历史遗留未绑定</span>`;

        const pType = ag.principal_type || "agent";
        const pPill =
          pType === "human"
            ? '<span class="pill pill-l2" style="font-size:10px;">👤 人员</span>'
            : '<span class="pill pill-proto" style="font-size:10px;">🤖 智能体</span>';

        const bMode = ag.binding_mode || "one_to_many";
        const bPill =
          bMode === "all"
            ? '<span class="pill pill-l3" style="font-size:10px;">全量继承 (*)</span>'
            : bMode === "one_to_one"
            ? '<span class="pill pill-l1" style="font-size:10px;">1:1 专属</span>'
            : bMode === "none"
            ? '<span class="pill pill-blocked" style="font-size:10px;">未绑定</span>'
            : '<span class="pill pill-proto" style="font-size:10px;">1:N 组合</span>';

        const aIds = (ag.allowed_asset_ids || []).map(String);
        const mTools = (ag.allowed_mcp_tools || []).map(String);
        const scopeBadges = [bPill];
        if (aIds.includes("*")) {
          scopeBadges.push('<span class="pill pill-l1">本人获批资产</span>');
        } else if (aIds.length) {
          scopeBadges.push(...aIds.slice(0, 2).map((id) => `<code>${escapeHtml(assetNameMap[id] || "#" + id)}</code>`));
          if (aIds.length > 2) scopeBadges.push(`<span class="org-count-pill">+${aIds.length - 2}</span>`);
        }
        if (!mTools.includes("*")) {
          if (mTools.length) {
            scopeBadges.push(`<span class="pill pill-proto">限定MCP:${mTools.length}项</span>`);
          } else {
            scopeBadges.push(`<span style="font-size:11px;color:var(--text-muted);">不含导入MCP</span>`);
          }
        }

        const expHtml = ag.is_expired
          ? `<span class="pill pill-blocked">已过期</span><div class="mono" style="font-size:11px;color:var(--text-muted);">${escapeHtml(ag.expires_at)}</div>`
          : ag.expires_at
          ? `<span class="mono" style="font-size:11.5px;">${escapeHtml(ag.expires_at)}</span>`
          : `<span class="pill pill-proto">长期有效</span>`;

        const statusHtml = ag.admin_frozen
          ? '<span class="pill pill-blocked">管理员冻结</span>'
          : ag.is_expired
          ? '<span class="pill pill-blocked">已到期失效</span>'
          : ag.enabled
          ? '<span class="pill pill-l1">生效中</span>'
          : '<span class="pill pill-l2">员工已暂停</span>';

        return `<tr>
          <td class="mono">#${ag.id}</td>
          <td>
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <strong>${escapeHtml(ag.name)}</strong>
              ${pPill}
            </div>
            <div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(ag.description || "")}</div>
          </td>
          <td>${ownerHtml}</td>
          <td class="mono"><code>${escapeHtml(ag.token_prefix)}</code></td>
          <td>${riskPill(ag.max_risk_level)}</td>
          <td style="max-width:220px;">${scopeBadges.join(" ") || "-"}</td>
          <td>${expHtml}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(ag.last_used_at || "尚未使用")}</td>
          <td>${statusHtml}</td>
          <td style="white-space:nowrap;">
            ${
              canWrite
                ? `<button class="btn btn-secondary btn-sm" onclick="openTokenGovernanceModal(${ag.id})">风控设置</button>
                   <button class="btn btn-secondary btn-sm" onclick="toggleAdminAgentStatus(${ag.id}, ${!ag.enabled})">${ag.enabled ? "冻结" : "恢复"}</button>
                   <button class="btn btn-danger btn-sm" onclick="removeAgent(${ag.id})">强制吊销</button>`
                : "-"
            }
          </td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

window.openTokenGovernanceModal = function (agentId) {
  const ag = cachedAgents.find((x) => x.id === agentId);
  if (!ag) return;
  const bu = ag.bound_user_summary;
  openModal(
    `用户令牌风控策略配置: ${ag.name}`,
    `
    <div class="login-arch-note" style="margin-top:0;margin-bottom:14px;">
      安全边界说明：该令牌由员工 <strong>${escapeHtml(bu ? `${bu.display_name} (${bu.username})` : ag.name)}</strong> 自助签发。管理员可调整速率限制、审批与二次认证策略或紧急冻结，不可查看或轮换明文密钥。
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>L3 变更带外人工审批</label>
        <select id="gov-approval">
          <option value="true" ${ag.require_l3_approval !== false ? "selected" : ""}>强制挂起并由人工四眼复核（推荐）</option>
          <option value="false" ${ag.require_l3_approval === false ? "selected" : ""}>允许在授权范围内直接执行</option>
        </select>
      </div>
      <div class="form-group">
        <label>飞书动态 MFA 二次认证策略</label>
        <select id="gov-mfa-policy">
          <option value="inherit" ${(ag.mfa_policy || "inherit") === "inherit" ? "selected" : ""}>跟随全局管理员开关</option>
          <option value="always" ${ag.mfa_policy === "always" ? "selected" : ""}>强制每次会话飞书动态码认证</option>
          <option value="disabled" ${ag.mfa_policy === "disabled" ? "selected" : ""}>豁免二次 MFA</option>
        </select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>速率熔断阈值（每分钟最大调用次数）</label>
        <input type="number" id="gov-rate" value="${ag.rate_limit_per_min || 30}" min="1" max="600" />
      </div>
      <div class="form-group">
        <label>令牌风控状态</label>
        <select id="gov-enabled">
          <option value="true" ${ag.enabled !== false ? "selected" : ""}>正常放行</option>
          <option value="false" ${ag.enabled === false ? "selected" : ""}>紧急冻结（立即阻断所有请求）</option>
        </select>
      </div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitTokenGovernance(${ag.id})">保存风控策略</button>
    </div>
    `
  );
};

window.submitTokenGovernance = async function (agentId) {
  try {
    await apiFetch(`/api/agents/${agentId}`, {
      method: "PUT",
      body: JSON.stringify({
        require_l3_approval: document.getElementById("gov-approval").value === "true",
        mfa_policy: document.getElementById("gov-mfa-policy").value,
        rate_limit_per_min: Number(document.getElementById("gov-rate").value) || 30,
        enabled: document.getElementById("gov-enabled").value === "true",
      }),
    });
    closeModal();
    showToast("用户令牌风控策略已更新");
    loadAgents();
  } catch (err) {
    showToast(err.message);
  }
};

window.toggleAdminAgentStatus = async function (agentId, enabled) {
  try {
    await apiFetch(`/api/agents/${agentId}`, {
      method: "PUT",
      body: JSON.stringify({ enabled }),
    });
    showToast(`令牌 #${agentId} 已${enabled ? "恢复放行" : "紧急冻结"}`);
    loadAgents();
  } catch (err) {
    showToast(err.message);
  }
};

window.removeAgent = async function (id) {
  if (!confirm(`确定强制吊销并删除用户令牌 #${id} 吗？吊销后员工客户端将立即失去连接。`)) return;
  try {
    await apiFetch(`/api/agents/${id}`, { method: "DELETE" });
    showToast("用户 MCP 令牌已强制吊销");
    loadAgents();
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- Ops Skills Library -------------------- */
async function loadSkills() {
  try {
    cachedSkills = await apiFetch("/api/skills");
    const tbody = document.getElementById("skills-tbody");
    tbody.innerHTML = cachedSkills
      .map(
        (sk) => `<tr>
          <td><code>${escapeHtml(sk.slug)}</code></td>
          <td><strong>${escapeHtml(sk.title)}</strong></td>
          <td><span class="pill pill-proto">${escapeHtml(sk.category)}</span></td>
          <td style="color:var(--text-muted);">${escapeHtml(sk.description)}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(sk.updated_at)}</td>
          <td>
            <button class="btn btn-secondary btn-sm" onclick="viewSkill(${sk.id})">查看/编辑</button>
            <button class="btn btn-danger btn-sm" onclick="removeSkill(${sk.id})">删除</button>
          </td>
        </tr>`
      )
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

window.openSkillModal = function (skill = null) {
  const isEdit = !!skill;
  openModal(
    isEdit ? `编辑运维 Skill: ${skill.slug}` : "新建集中式运维 Skill (SOP)",
    `
    <div class="form-row">
      <div class="form-group"><label>唯一标识 (Slug)</label><input type="text" id="sk-slug" value="${escapeHtml(skill?.slug || "")}" placeholder="如 db-mysql-slowquery-sop" /></div>
      <div class="form-group">
        <label>领域分类</label>
        <select id="sk-cat">
          ${["linux", "windows", "database", "network", "security", "cloud", "general"]
            .map((c) => `<option value="${c}" ${skill?.category === c ? "selected" : ""}>${c}</option>`)
            .join("")}
        </select>
      </div>
    </div>
    <div class="form-group"><label>标题</label><input type="text" id="sk-title" value="${escapeHtml(skill?.title || "")}" /></div>
    <div class="form-group"><label>摘要描述</label><input type="text" id="sk-desc" value="${escapeHtml(skill?.description || "")}" /></div>
    <div class="form-group"><label>Markdown 标准作业规范正文</label><textarea id="sk-content" rows="11">${escapeHtml(skill?.content || "")}</textarea></div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="saveSkill(${skill ? skill.id : "null"})">保存并同步至 MCP</button>
    </div>
    `
  );
};

window.viewSkill = function (id) {
  const sk = cachedSkills.find((x) => x.id === id);
  if (sk) openSkillModal(sk);
};

window.saveSkill = async function (id) {
  const body = {
    slug: document.getElementById("sk-slug").value.trim(),
    category: document.getElementById("sk-cat").value,
    title: document.getElementById("sk-title").value.trim(),
    description: document.getElementById("sk-desc").value.trim(),
    content: document.getElementById("sk-content").value,
    enabled: true,
  };
  try {
    if (id) {
      await apiFetch(`/api/skills/${id}`, { method: "PUT", body: JSON.stringify(body) });
    } else {
      await apiFetch("/api/skills", { method: "POST", body: JSON.stringify(body) });
    }
    closeModal();
    showToast("运维 Skill 已保存");
    loadSkills();
  } catch (err) {
    showToast(err.message);
  }
};

window.removeSkill = async function (id) {
  if (!confirm("确定删除该运维 Skill 吗？")) return;
  try {
    await apiFetch(`/api/skills/${id}`, { method: "DELETE" });
    loadSkills();
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- L3 Approvals -------------------- */
/* -------------------- L3 Four-Eyes Dual-Person Approvals -------------------- */
async function loadApprovals() {
  try {
    const [rows, secPol] = await Promise.all([apiFetch("/api/approvals"), apiFetch("/api/security/policies")]);
    const feChk = document.getElementById("pol-four-eyes");
    if (feChk) {
      feChk.checked = !!secPol.four_eyes_enabled;
      feChk.disabled = !userHasPerm("iam:manage");
    }

    const tbody = document.getElementById("approvals-tbody");
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);">当前没有高危变更审批记录</td></tr>`;
      return;
    }
    tbody.innerHTML = rows
      .map((r) => {
        const payloadText = JSON.stringify(r.payload);
        const modeTag = r.four_eyes_required
          ? '<span class="pill pill-l3">四眼双人复核</span>'
          : '<span class="pill pill-proto">单人复核</span>';
        const revTrace = `
          <div>${modeTag}</div>
          <div style="font-size:11.5px;margin-top:4px;">一审: <code>${escapeHtml(r.first_reviewer || "待初核")}</code></div>
          ${
            r.four_eyes_required
              ? `<div style="font-size:11.5px;">二审: <code>${escapeHtml(r.second_reviewer || "待异岗终核")}</code></div>`
              : ""
          }
        `;

        let actions = `<button class="btn btn-secondary btn-sm" onclick='showApprovalOutput(${JSON.stringify(r.execution_output || r.review_note || "")})'>查看结果</button>`;
        if (r.status === "pending") {
          const btnLbl = r.four_eyes_required ? "一审通过" : "批准并执行";
          actions = `<button class="btn btn-primary btn-sm" onclick="reviewTicket(${r.id}, 'approve', 'first', ${r.four_eyes_required})">${btnLbl}</button>
                     <button class="btn btn-danger btn-sm" onclick="reviewTicket(${r.id}, 'reject', 'first', ${r.four_eyes_required})">驳回</button>`;
        } else if (r.status === "pending_second") {
          actions = `<button class="btn btn-success btn-sm" onclick="reviewTicket(${r.id}, 'approve', 'second', true)">四眼二审放行</button>
                     <button class="btn btn-danger btn-sm" onclick="reviewTicket(${r.id}, 'reject', 'second', true)">二审驳回</button>`;
        }

        const statusLabel =
          r.status === "pending"
            ? '<span class="pill pill-l2">待一审初核</span>'
            : r.status === "pending_second"
            ? '<span class="pill pill-l3">待四眼二审</span>'
            : riskPill(r.status);

        return `<tr>
          <td class="mono">#${r.id}</td>
          <td><strong>${escapeHtml(r.agent_name)}</strong>${r.requester_username ? `<div class="mono" style="font-size:11px;color:var(--emerald);">发起员工: ${escapeHtml(r.requester_username)}</div>` : ""}</td>
          <td>${escapeHtml(r.asset_name)} <span class="pill pill-proto">${escapeHtml(r.protocol)} · ${escapeHtml(r.action_type)}</span></td>
          <td style="max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(payloadText)}"><code>${escapeHtml(payloadText)}</code></td>
          <td style="font-size:12px;color:var(--text-muted);max-width:200px;">${escapeHtml(r.reason)}</td>
          <td>${revTrace}</td>
          <td>${statusLabel}</td>
          <td>${actions}</td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

window.saveFourEyesPolicyToggle = async function () {
  const four_eyes_enabled = document.getElementById("pol-four-eyes").checked;
  try {
    const cur = await apiFetch("/api/security/policies");
    await apiFetch("/api/security/policies", {
      method: "PUT",
      body: JSON.stringify({
        four_eyes_enabled,
        enforce_console_totp: !!cur.enforce_console_totp,
        audit_retention_days: cur.audit_retention_days || 180,
      }),
    });
    showToast(`高危操作审批模式已更新为：${four_eyes_enabled ? "双人四眼复核（职责分离）" : "单人审批"}`);
    loadApprovals();
  } catch (err) {
    showToast(err.message);
    loadApprovals();
  }
};

window.reviewTicket = async function (id, action, stage = "first", isFourEyes = true) {
  let label = "驳回";
  if (action === "approve") {
    label = stage === "second" ? "四眼二审终核通过并立即由堡垒机代执行" : isFourEyes ? "一审初核通过（转交第二审批人复核）" : "批准并立即代执行";
  }
  const note = prompt(`确认【${label}】工单 #${id}？请输入复核意见：`, "");
  if (note === null) return;
  try {
    const res = await apiFetch(`/api/approvals/${id}/review`, {
      method: "POST",
      body: JSON.stringify({ action, review_note: note }),
    });
    showToast(res.message || `工单 #${id} 已处理 (${res.status})`);
    loadApprovals();
    loadDashboard(true);
  } catch (err) {
    showToast(err.message);
  }
};

window.showApprovalOutput = function (text) {
  openModal("审批单执行结果回显", `<pre class="code-block">${escapeHtml(text || "(无输出)")}</pre>`);
};

/* -------------------- MCP Session Audit & Interactive Replay Player -------------------- */
const DIRECTION_LABELS = {
  agent_to_bastion: "Agent → 堡垒机",
  bastion_guardrail: "堡垒机安全护栏",
  bastion_to_asset: "堡垒机 → 目标资产",
  admin_review: "管理员带外审批",
  bastion_to_agent: "堡垒机 → Agent",
};

async function loadSessions() {
  try {
    const ag = document.getElementById("replay-agent-filter").value.trim();
    const tr = document.getElementById("replay-transport-filter").value;
    const rk = document.getElementById("replay-risk-filter").value;
    const params = new URLSearchParams({ limit: "120" });
    if (ag) params.set("agent_name", ag);
    if (tr) params.set("transport", tr);
    if (rk === "true") params.set("has_blocked", "true");

    const rows = await apiFetch(`/api/mcp-sessions?${params.toString()}`);
    const tbody = document.getElementById("sessions-tbody");
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="9" style="text-align:center;color:var(--text-muted);">暂无智能体 MCP 对接录制会话</td></tr>`;
      return;
    }
    tbody.innerHTML = rows
      .map((s) => {
        const riskSummary =
          s.blocked_count > 0
            ? `<span class="pill pill-blocked">拦截 ${s.blocked_count}</span> `
            : `<span class="pill pill-l1">无违规</span> `;
        const apprBadge =
          s.approval_count > 0 ? `<span class="pill pill-l3">L3审批 ${s.approval_count}</span>` : "";
        return `<tr>
          <td>
            <code>${escapeHtml(s.session_id)}</code>
            ${s.conversation_id ? `<div style="margin-top:3px;"><span class="pill pill-proto">对话:${escapeHtml(s.conversation_id)}</span></div>` : ""}
          </td>
          <td><strong>${escapeHtml(s.agent_name)}</strong>${s.matched_username ? `<div style="font-size:11.5px;color:var(--emerald);">匹配人员: ${escapeHtml(s.matched_username)}</div>` : ""}${s.context_summary ? `<div style="font-size:11px;color:var(--text-muted);max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(s.context_summary)}">上下文: ${escapeHtml(s.context_summary)}</div>` : ""}</td>
          <td style="font-size:12px;">${escapeHtml(s.client_name || "-")} ${s.protocol_version ? `<span class="mono">(${escapeHtml(s.protocol_version)})</span>` : ""}</td>
          <td><span class="pill pill-proto">${escapeHtml(s.transport)}</span></td>
          <td class="mono">${escapeHtml(s.client_ip || "-")}</td>
          <td class="mono">${s.event_count} 帧 / ${s.tool_call_count} 次调用</td>
          <td>${riskSummary}${apprBadge}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(s.started_at)}</td>
          <td>
            <button class="btn btn-primary btn-sm" onclick="openReplayPlayer('${escapeHtml(s.session_id)}')">过程回放</button>
            ${
              s.conversation_id
                ? `<button class="btn btn-secondary btn-sm" onclick="openConversationTraceModal('${escapeHtml(s.conversation_id)}')">全上下文</button>`
                : ""
            }
            <button class="btn btn-secondary btn-sm" onclick="downloadSessionReplay('${escapeHtml(s.session_id)}')">归档</button>
          </td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

function stopReplayTimer() {
  replayState.playing = false;
  if (replayState.timer) {
    clearTimeout(replayState.timer);
    replayState.timer = null;
  }
}

window.openReplayPlayer = async function (sessionId) {
  try {
    const rep = await apiFetch(`/api/mcp-sessions/${encodeURIComponent(sessionId)}/replay`);
    replayState = { data: rep, idx: 0, playing: false, speed: 1, timer: null };

    const s = rep.session;
    const maxIdx = Math.max(0, rep.events.length - 1);
    openModal(
      `MCP 对接全过程审计回放 — [${s.agent_name}] (${s.session_id})`,
      `
      <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;font-size:12.5px;color:var(--text-muted);margin-bottom:10px;">
        <span>通道: <code>${escapeHtml(s.transport)}</code> · 客户端: <code>${escapeHtml(s.client_name || "-")}</code> · 来源IP: <code>${escapeHtml(s.client_ip || "-")}</code></span>
        <span>建连时间: <code>${escapeHtml(s.started_at)}</code> · 总录制帧数: <strong>${rep.events.length}</strong></span>
      </div>
      <div class="replay-toolbar">
        <button id="rp-play-btn" class="btn btn-primary btn-sm" onclick="toggleReplayPlay()">▶ 自动回放</button>
        <button class="btn btn-secondary btn-sm" onclick="seekReplay(0)">⏮ 首帧</button>
        <button class="btn btn-secondary btn-sm" onclick="stepReplay(-1)">◀ 上一帧</button>
        <button class="btn btn-secondary btn-sm" onclick="stepReplay(1)">下一帧 ▶</button>
        <select id="rp-speed" onchange="changeReplaySpeed()" style="width:86px;padding:5px 8px;font-size:12px;">
          <option value="1">1.0x 倍速</option>
          <option value="2">2.0x 倍速</option>
          <option value="4">4.0x 倍速</option>
        </select>
        <input type="range" id="rp-scrubber" class="replay-scrubber" min="0" max="${maxIdx}" value="0" oninput="seekReplay(Number(this.value))" />
        <span id="rp-progress-label" class="mono" style="min-width:140px;text-align:right;">帧 1/${rep.events.length} (+0ms)</span>
      </div>
      <div class="replay-grid">
        <div id="rp-timeline" class="replay-timeline"></div>
        <div id="rp-inspector" class="replay-inspector"></div>
      </div>
      `,
      true
    );
    renderReplayFrame();
  } catch (err) {
    showToast(err.message);
  }
};

function renderReplayFrame() {
  const rep = replayState.data;
  if (!rep || !rep.events.length) {
    document.getElementById("rp-timeline").innerHTML = `<div style="color:var(--text-muted);padding:20px;">该会话暂无录制帧</div>`;
    return;
  }
  const cur = replayState.idx;
  const ev = rep.events[cur];

  const playBtn = document.getElementById("rp-play-btn");
  if (playBtn) playBtn.textContent = replayState.playing ? "⏸ 暂停回放" : "▶ 自动回放";

  const scrubber = document.getElementById("rp-scrubber");
  if (scrubber) scrubber.value = String(cur);

  const prog = document.getElementById("rp-progress-label");
  if (prog) prog.textContent = `帧 ${cur + 1}/${rep.events.length} (+${ev.offset_ms}ms)`;

  const timelineEl = document.getElementById("rp-timeline");
  timelineEl.innerHTML = rep.events
    .map((item, i) => {
      const stateCls = i === cur ? "current" : i < cur ? "passed" : "future";
      const dirLabel = DIRECTION_LABELS[item.direction] || item.direction;
      return `
        <div id="rp-step-${i}" class="replay-step ${stateCls}" onclick="seekReplay(${i})">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
            <span class="dir-tag dir-${escapeHtml(item.direction)}">#${item.seq_no} ${escapeHtml(dirLabel)}</span>
            <span class="mono" style="font-size:11px;color:var(--text-muted);">+${item.offset_ms}ms</span>
          </div>
          <div style="font-size:12.5px;font-weight:600;display:flex;justify-content:space-between;gap:6px;">
            <span>${escapeHtml(item.method_or_tool || item.event_type)}</span>
            ${item.risk_level && item.risk_level !== "INFO" ? riskPill(item.risk_level) : ""}
          </div>
          <div style="font-size:11.5px;color:var(--text-muted);margin-top:2px;">${escapeHtml(item.summary)}</div>
        </div>
      `;
    })
    .join("");

  const activeStepEl = document.getElementById(`rp-step-${cur}`);
  if (activeStepEl) {
    activeStepEl.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  const payloadFormatted =
    typeof ev.payload === "string"
      ? ev.payload
      : ev.payload !== null && ev.payload !== undefined
      ? JSON.stringify(ev.payload, null, 2)
      : "(无附加报文载荷)";

  document.getElementById("rp-inspector").innerHTML = `
    <div class="inspector-meta">
      <div><span style="color:var(--text-muted);">帧序号：</span><code>#${ev.seq_no} (${escapeHtml(ev.event_type)})</code></div>
      <div><span style="color:var(--text-muted);">交互流向：</span><strong>${escapeHtml(DIRECTION_LABELS[ev.direction] || ev.direction)}</strong></div>
      <div><span style="color:var(--text-muted);">发生时间：</span><code style="font-size:11.5px;">${escapeHtml(ev.created_at)}</code></div>
      <div><span style="color:var(--text-muted);">耗时 / 偏移：</span><code>${ev.duration_ms}ms / +${ev.offset_ms}ms</code></div>
    </div>
    <div>
      <div style="font-size:13px;font-weight:600;margin-bottom:6px;">事件摘要：${escapeHtml(ev.summary)}</div>
      <label>双向协议报文 / 策略裁决 / 脱敏终端回显详情</label>
      <pre class="code-block" style="max-height:370px;">${escapeHtml(payloadFormatted)}</pre>
    </div>
  `;
}

function scheduleNextReplayTick() {
  if (!replayState.playing || !replayState.data) return;
  const events = replayState.data.events;
  if (replayState.idx >= events.length - 1) {
    stopReplayTimer();
    renderReplayFrame();
    showToast("会话过程回放已完成");
    return;
  }
  const curOffset = events[replayState.idx].offset_ms;
  const nextOffset = events[replayState.idx + 1].offset_ms;
  // Compress long idle thinking pauses to max 1400ms, minimum 420ms for visual readability
  const rawDelta = Math.min(Math.max(nextOffset - curOffset, 450), 1400);
  const waitMs = Math.max(150, Math.round(rawDelta / replayState.speed));

  replayState.timer = setTimeout(() => {
    replayState.idx += 1;
    renderReplayFrame();
    scheduleNextReplayTick();
  }, waitMs);
}

window.toggleReplayPlay = function () {
  if (!replayState.data || !replayState.data.events.length) return;
  if (replayState.playing) {
    stopReplayTimer();
    renderReplayFrame();
  } else {
    if (replayState.idx >= replayState.data.events.length - 1) {
      replayState.idx = 0;
    }
    replayState.playing = true;
    renderReplayFrame();
    scheduleNextReplayTick();
  }
};

window.seekReplay = function (targetIdx) {
  stopReplayTimer();
  if (!replayState.data) return;
  const max = Math.max(0, replayState.data.events.length - 1);
  replayState.idx = Math.min(Math.max(0, targetIdx), max);
  renderReplayFrame();
};

window.stepReplay = function (delta) {
  if (!replayState.data) return;
  seekReplay(replayState.idx + delta);
};

window.changeReplaySpeed = function () {
  const sp = Number(document.getElementById("rp-speed")?.value || 1);
  replayState.speed = sp;
};

window.downloadSessionReplay = async function (sessionId) {
  try {
    const rep = await apiFetch(`/api/mcp-sessions/${encodeURIComponent(sessionId)}/replay`);
    const blob = new Blob([JSON.stringify(rep, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `mcp_session_replay_${sessionId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- MLPS 2.0 Hash-Chain Audits, File Transfers & Same-Conversation Trace -------------------- */
const EVENT_CAT_LABELS = {
  command: '<span class="pill pill-proto">命令/SQL/API</span>',
  file_transfer: '<span class="pill pill-l3">文件传输</span>',
  login: '<span class="pill pill-l1">登录与MFA</span>',
  approval: '<span class="pill pill-l2">四眼复核</span>',
  iam_rbac: '<span class="pill pill-proto">RBAC/授权</span>',
  context: '<span class="pill pill-l1">对话上下文</span>',
};

window.openConversationTraceModal = async function (convId) {
  try {
    const tr = await apiFetch(`/api/conversations/${encodeURIComponent(convId)}/trace`);
    const timelineHtml = (tr.timeline_events || [])
      .map(
        (ev, idx) => `
        <div class="posture-item" style="flex-direction:column;align-items:stretch;gap:6px;">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <strong>#${idx + 1} [${escapeHtml(ev.event_type)}] ${escapeHtml(ev.method_or_tool)}</strong>
            <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(ev.created_at)}</span>
          </div>
          <div style="font-size:12.5px;">${escapeHtml(ev.summary)}</div>
          ${ev.payload ? `<pre class="code-block" style="max-height:160px;margin:0;">${escapeHtml(typeof ev.payload === "string" ? ev.payload : JSON.stringify(ev.payload, null, 2))}</pre>` : ""}
        </div>`
      )
      .join("");
    openModal(
      `同一对话全上下文聚合审计 — Conversation [${convId}]`,
      `
      <div class="inspector-meta" style="margin-bottom:12px;">
        <div><span style="color:var(--text-muted);">对话线程 ID：</span><code>${escapeHtml(tr.conversation_id)}</code></div>
        <div><span style="color:var(--text-muted);">关联连接会话：</span><strong>${tr.session_count} 个</strong></div>
        <div><span style="color:var(--text-muted);">时序事件帧：</span><strong>${(tr.timeline_events || []).length} 帧</strong></div>
        <div><span style="color:var(--text-muted);">文件传输数：</span><strong>${(tr.file_transfers || []).length} 次</strong></div>
      </div>
      <div style="max-height:430px;overflow-y:auto;display:flex;flex-direction:column;gap:8px;">
        ${timelineHtml || '<div style="color:var(--text-muted);">暂无关联上下文帧</div>'}
      </div>
      `,
      true
    );
  } catch (err) {
    showToast(err.message);
  }
};

async function loadAudits() {
  try {
    const cat = document.getElementById("audit-cat-filter")?.value || "";
    const filter = document.getElementById("audit-filter").value;
    const kw = document.getElementById("audit-kw").value.trim();
    const params = new URLSearchParams({ limit: "200" });
    if (cat) params.set("event_category", cat);
    if (filter) params.set("decision", filter);
    if (kw) params.set("keyword", kw);

    const rows = await apiFetch(`/api/audit-logs?${params.toString()}`);
    const tbody = document.getElementById("audits-tbody");
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="9" style="text-align:center;color:var(--text-muted);">暂无符合条件的哈希链审计记录</td></tr>`;
    } else {
      tbody.innerHTML = rows
        .map(
          (l) => `<tr>
            <td class="mono">#${l.id}</td>
            <td class="mono" style="font-size:12px;">${escapeHtml(l.created_at)}</td>
            <td>${EVENT_CAT_LABELS[l.event_category] || `<span class="pill pill-proto">${escapeHtml(l.event_category || "command")}</span>`}</td>
            <td><strong>${escapeHtml(l.agent_name)}</strong><div class="mono" style="font-size:11px;color:var(--text-muted);">${escapeHtml(l.client_ip || "-")}</div></td>
            <td>${escapeHtml(l.asset_name)}</td>
            <td class="mono" style="max-width:230px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(l.action_summary)}">${escapeHtml(l.action_summary)}</td>
            <td>${riskPill(l.risk_level)} ${riskPill(l.decision)}</td>
            <td class="mono" style="font-size:11.5px;color:var(--emerald);" title="Prev: ${escapeHtml(l.prev_hash || '')}\nEntry: ${escapeHtml(l.entry_hash || '')}">${escapeHtml((l.entry_hash || "").slice(0, 14))}...</td>
            <td>
              <button class="btn btn-secondary btn-sm" onclick="inspectAuditLog(${l.id})">链证详情</button>
              ${
                l.session_id
                  ? `<button class="btn btn-primary btn-sm" onclick="openReplayPlayer('${escapeHtml(l.session_id)}')">回放</button>`
                  : ""
              }
            </td>
          </tr>`
        )
        .join("");
    }
    loadFileTransfers();
  } catch (err) {
    showToast(err.message);
  }
}

window.loadFileTransfers = async function () {
  const tbody = document.getElementById("file-transfers-tbody");
  if (!tbody) return;
  try {
    const rows = await apiFetch("/api/file-transfers?limit=100");
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="9" style="text-align:center;color:var(--text-muted);">暂无受控文件上传/下载传输记录</td></tr>`;
      return;
    }
    tbody.innerHTML = rows
      .map(
        (f) => `<tr>
          <td class="mono">#${f.id}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(f.created_at)}</td>
          <td><strong>${escapeHtml(f.agent_name)}</strong>${f.matched_username ? `<div class="mono" style="font-size:11px;color:var(--emerald);">${escapeHtml(f.matched_username)}</div>` : ""}</td>
          <td>${escapeHtml(f.asset_name)} <span class="pill pill-proto">${escapeHtml(f.protocol)}</span></td>
          <td>${f.direction === "upload" ? '<span class="pill pill-l3">UPLOAD 上传</span>' : '<span class="pill pill-l2">DOWNLOAD 下载</span>'}</td>
          <td class="mono">${escapeHtml(f.remote_path)}</td>
          <td class="mono">${f.file_size} B</td>
          <td class="mono" style="font-size:11.5px;color:var(--emerald);" title="${escapeHtml(f.sha256_hash)}">${f.sha256_hash ? escapeHtml(f.sha256_hash.slice(0, 18)) + "..." : "-"}</td>
          <td>${riskPill(f.status)} ${f.approval_id ? `<code>#${f.approval_id}</code>` : ""}</td>
        </tr>`
      )
      .join("");
  } catch (_e) {}
};

window.runVerifyAuditChain = async function () {
  showToast("正在全量遍历并校验 SHA-256 哈希链与 HMAC 签名...");
  try {
    const r = await apiFetch("/api/audit-logs/verify-chain");
    const catEntries = Object.entries(r.category_breakdown || {})
      .map(([k, v]) => `<span class="mono" style="margin-right:12px;">${escapeHtml(k)}: <strong>${v}</strong></span>`)
      .join("");

    openModal(
      "等保 2.0 审计日志哈希链防篡改完整性核验报告",
      `
      <div class="inspector-meta" style="margin-bottom:14px;">
        <div><span style="color:var(--text-muted);">核验结论：</span>${r.valid ? '<span class="pill pill-l1">完整性校验 100% 通过 (零篡改)</span>' : '<span class="pill pill-blocked">警告：检测到链断裂或异常</span>'}</div>
        <div><span style="color:var(--text-muted);">WORM 防删改触发器：</span>${r.worm_triggers_active ? '<span class="pill pill-l1">已激活锁定</span>' : '<span class="pill pill-blocked">未激活</span>'}</div>
        <div><span style="color:var(--text-muted);">核验总记录数：</span><strong class="mono">${r.verified_entries} / ${r.total_entries} 条</strong></div>
        <div><span style="color:var(--text-muted);">合规留存周期：</span><strong class="mono">${r.retention_days} 天</strong></div>
      </div>
      <div class="form-group">
        <label>合规标准与密码学机制</label>
        <pre class="code-block">${escapeHtml(r.compliance_standard)}\n算法机制: ${escapeHtml(r.algorithm)}\n核验时间: ${escapeHtml(r.verified_at)}</pre>
      </div>
      <div class="form-group">
        <label>创世块哈希 (Genesis Hash) → 最新链头哈希 (Head Hash)</label>
        <pre class="code-block">Genesis: ${escapeHtml(r.genesis_hash)}\nHead   : ${escapeHtml(r.head_hash)}</pre>
      </div>
      <div class="form-group">
        <label>全要素留痕分类统计</label>
        <div style="padding:10px 12px;background:var(--bg-input);border:1px solid var(--border);border-radius:var(--radius-sm);">${catEntries}</div>
      </div>
      `,
      true
    );
  } catch (err) {
    showToast(err.message);
  }
};

window.inspectAuditLog = async function (logId) {
  try {
    const d = await apiFetch(`/api/audit-logs/${logId}`);
    openModal(
      `等保 2.0 哈希链存证事件详情 #${d.id}`,
      `
      <div class="inspector-meta" style="margin-bottom:14px;">
        <div><span style="color:var(--text-muted);">时间：</span><code>${escapeHtml(d.created_at)}</code></div>
        <div><span style="color:var(--text-muted);">要素类别：</span><code>${escapeHtml(d.event_category || "command")}</code></div>
        <div><span style="color:var(--text-muted);">操作主体：</span><strong>${escapeHtml(d.agent_name)}</strong></div>
        <div><span style="color:var(--text-muted);">来源 IP：</span><code>${escapeHtml(d.client_ip || "-")}</code></div>
        <div><span style="color:var(--text-muted);">对话 / 会话：</span><code>${escapeHtml(d.conversation_id || "-")} / ${escapeHtml(d.session_id || "-")}</code></div>
        <div><span style="color:var(--text-muted);">风险 / 决策：</span>${riskPill(d.risk_level)} ${riskPill(d.decision)}</div>
      </div>
      <div class="form-group">
        <label>密码学防篡改哈希链凭证 (PrevHash → EntryHash + HMAC-SHA256)</label>
        <pre class="code-block">PrevHash : ${escapeHtml(d.prev_hash || "-")}\nEntryHash: ${escapeHtml(d.entry_hash || "-")}\nHMAC-Sig : ${escapeHtml(d.hmac_sig || "-")}</pre>
      </div>
      <div class="form-group">
        <label>请求入参载荷 (已脱敏)</label>
        <pre class="code-block">${escapeHtml(d.request_payload || d.action_summary || "-")}</pre>
      </div>
      <div class="form-group">
        <label>执行回显 / 拦截原因摘要 (已脱敏)</label>
        <pre class="code-block">${escapeHtml(d.output_excerpt || "-")}</pre>
      </div>
      ${
        d.session_id
          ? `<div class="modal-footer"><button class="btn btn-primary" onclick="openReplayPlayer('${escapeHtml(d.session_id)}')">打开完整会话过程回放</button></div>`
          : ""
      }
      `,
      true
    );
  } catch (err) {
    showToast(err.message);
  }
};

window.exportAuditsCsv = async function () {
  try {
    const filter = document.getElementById("audit-filter").value;
    const cat = document.getElementById("audit-cat-filter")?.value || "";
    const qs = new URLSearchParams();
    if (filter) qs.set("decision", filter);
    if (cat) qs.set("event_category", cat);
    const resp = await fetch(`/api/audit-logs/export/csv?${qs.toString()}`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (!resp.ok) throw new Error("导出审计报表失败");
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `bastion_mlps20_hashchain_audit_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- Enterprise Org Tree & Personnel Directory (AD / Feishu v1.3.1) -------------------- */
let selectedOrgSource = "";
let selectedOrgDeptKey = "";
let selectedOrgDeptLabel = "全部组织架构节点";
let cachedOrgTreeData = null;
let expandedOrgKeys = new Set();
let orgTreeInitializedForKey = "";
let dirCurrentPage = 1;
let dirTotalUsers = 0;
let dirTotalPages = 1;

window.searchBoundUsersForAgentModal = async function () {
  const kw = document.getElementById("ag-bound-kw")?.value.trim() || "";
  const sel = document.getElementById("ag-bound-uid");
  if (!sel) return;
  clearTimeout(window._agBoundSearchTimer);
  window._agBoundSearchTimer = setTimeout(async () => {
    try {
      const qs = new URLSearchParams({ page: "1", page_size: "80" });
      if (kw) qs.set("keyword", kw);
      const dRes = await apiFetch(`/api/directory/users?${qs.toString()}`);
      const items = dRes.items || [];
      sel.innerHTML = items.length
        ? items
            .map(
              (u) =>
                `<option value="${u.id}">[${escapeHtml(String(u.identity_source).toUpperCase())}] ${escapeHtml(u.display_name)} (${escapeHtml(u.username)})</option>`
            )
            .join("")
        : `<option value="">未检索到匹配员工</option>`;
    } catch (_e) {}
  }, 220);
};

function _nodeMapKey(node) {
  return `${node.identity_source || ""}|${node.dept_key}`;
}

function _initDefaultExpandedNodes(trees, maxDepth = 1) {
  expandedOrgKeys.clear();
  function walk(list, depth) {
    (list || []).forEach((n) => {
      if (depth <= maxDepth && n.children && n.children.length) {
        expandedOrgKeys.add(_nodeMapKey(n));
        walk(n.children, depth + 1);
      }
    });
  }
  walk(trees, 0);
}

window.toggleOrgNodeExpand = function (ev, mapKey) {
  if (ev) ev.stopPropagation();
  if (expandedOrgKeys.has(mapKey)) {
    expandedOrgKeys.delete(mapKey);
  } else {
    expandedOrgKeys.add(mapKey);
  }
  renderOrgTreeView();
};

window.expandNextOrgLevel = function () {
  if (!cachedOrgTreeData?.trees) return;
  const newlyAdded = [];
  function walk(list) {
    (list || []).forEach((n) => {
      const mk = _nodeMapKey(n);
      if (n.children && n.children.length) {
        if (expandedOrgKeys.has(mk)) {
          walk(n.children);
        } else {
          newlyAdded.push(mk);
        }
      }
    });
  }
  walk(cachedOrgTreeData.trees);
  newlyAdded.forEach((k) => expandedOrgKeys.add(k));
  renderOrgTreeView();
};

window.expandAllOrgNodes = function () {
  if (!cachedOrgTreeData?.trees) return;
  function walk(list) {
    (list || []).forEach((n) => {
      if (n.children && n.children.length) {
        expandedOrgKeys.add(_nodeMapKey(n));
        walk(n.children);
      }
    });
  }
  walk(cachedOrgTreeData.trees);
  renderOrgTreeView();
};

window.collapseAllOrgNodes = function () {
  if (!cachedOrgTreeData?.trees) return;
  // Collapse back to root level only so top domains remain visible
  _initDefaultExpandedNodes(cachedOrgTreeData.trees, 0);
  renderOrgTreeView();
};

window.onOrgTreeSearchInput = function () {
  renderOrgTreeView();
};

window.selectOrgSourceFilter = function (src) {
  selectedOrgSource = src || "";
  selectedOrgDeptKey = "";
  dirCurrentPage = 1;
  selectedOrgDeptLabel = src ? `全部 ${src.toUpperCase()} 组织节点` : "全部组织架构节点";
  const hiddenSel = document.getElementById("dir-source-filter");
  if (hiddenSel) hiddenSel.value = selectedOrgSource;
  document.querySelectorAll(".org-src-btn").forEach((b) => {
    b.classList.toggle("active", (b.dataset.orgSrc || "") === selectedOrgSource);
  });
  orgTreeInitializedForKey = "";
  loadDirectoryCenter();
};

window.selectOrgDeptNode = function (deptKey, fullLabel, nodeSource = "", mapKey = "") {
  selectedOrgDeptKey = deptKey || "";
  selectedOrgDeptLabel = fullLabel || "全部组织架构节点";
  window._selectedOrgNodeSource = nodeSource || selectedOrgSource || "ad";
  dirCurrentPage = 1;
  if (mapKey) {
    expandedOrgKeys.add(mapKey);
  }
  const canWriteDir = userHasPerm("directory:write") || userHasPerm("iam:manage");
  document.getElementById("dir-clear-dept-btn")?.classList.toggle("hidden", !selectedOrgDeptKey);
  document.getElementById("btn-dept-grant")?.classList.toggle("hidden", !selectedOrgDeptKey || !canWriteDir);
  renderOrgTreeView();
  loadDirectoryUsersOnly(nodeSource || selectedOrgSource);
};

function _filterTreeNodesForDisplay(nodes, kwLower, hideEmpty) {
  if (!nodes || !nodes.length) return [];
  const res = [];
  for (const n of nodes) {
    if (hideEmpty && (n.member_count ?? 0) === 0 && selectedOrgDeptKey !== n.dept_key) {
      continue;
    }
    const filteredChildren = _filterTreeNodesForDisplay(n.children || [], kwLower, hideEmpty);
    const selfMatch = !kwLower || String(n.name || "").toLowerCase().includes(kwLower);
    if (selfMatch || filteredChildren.length > 0) {
      res.push({
        ...n,
        _forceOpen: !!kwLower && filteredChildren.length > 0,
        _displayChildren: selfMatch && kwLower && !filteredChildren.length ? [] : filteredChildren,
      });
    }
  }
  return res;
}

function renderOrgTreeNodesHtml(nodes) {
  if (!nodes || !nodes.length) return "";
  return nodes
    .map((n) => {
      const mk = _nodeMapKey(n);
      const children = n._displayChildren || [];
      const hasChildren = children.length > 0;
      const isExpanded = n._forceOpen || expandedOrgKeys.has(mk);
      const isAct = selectedOrgDeptKey === n.dept_key;
      const srcTag = !selectedOrgSource && (n.depth || 0) === 0
        ? `<span style="font-size:10px;opacity:0.75;font-family:var(--font-mono);margin-right:3px;">[${escapeHtml(String(n.identity_source).toUpperCase())}]</span>`
        : "";

      const safeMk = escapeHtml(mk).replace(/'/g, "\\'");
      const safeKey = escapeHtml(n.dept_key).replace(/'/g, "\\'");
      const safeFull = escapeHtml(n.full_path || n.name).replace(/'/g, "\\'");
      const safeSrc = escapeHtml(n.identity_source || "").replace(/'/g, "\\'");
      const cnt = n.member_count ?? 0;

      const toggleHtml = hasChildren
        ? `<button type="button" class="org-toggle-btn ${isExpanded ? "expanded" : ""}" onclick="toggleOrgNodeExpand(event, '${safeMk}')" title="${isExpanded ? "折叠子部门" : "展开子部门"}">
             <svg class="chev-svg" viewBox="0 0 24 24"><polyline points="9 6 15 12 9 18"/></svg>
           </button>`
        : `<span class="org-leaf-spacer">·</span>`;

      const childrenHtml = hasChildren && isExpanded
        ? `<div class="org-children">${renderOrgTreeNodesHtml(children)}</div>`
        : "";

      return `
        <div>
          <div class="org-node-row">
            ${toggleHtml}
            <button type="button" class="org-node-btn ${isAct ? "active" : ""}" onclick="selectOrgDeptNode('${safeKey}', '${safeFull}', '${safeSrc}', '${safeMk}')">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(n.full_path || n.name)}">
                ${srcTag}${escapeHtml(n.name)}${n.has_dept_grant ? ' <span style="color:var(--emerald);font-size:10px;font-weight:700;" title="该部门已配置批量继承权限">★已授权</span>' : ""}
              </span>
              <span class="org-count-pill ${cnt === 0 ? "zero" : ""}">${cnt}</span>
            </button>
          </div>
          ${childrenHtml}
        </div>
      `;
    })
    .join("");
}

function renderOrgTreeView() {
  const box = document.getElementById("org-tree-container");
  const deptBadge = document.getElementById("org-dept-total-badge");
  const banner = document.getElementById("dir-active-dept-banner");
  if (banner) {
    banner.textContent = `当前范围：${selectedOrgDeptLabel}`;
  }
  const canWriteDir = userHasPerm("directory:write") || userHasPerm("iam:manage");
  document.getElementById("dir-clear-dept-btn")?.classList.toggle("hidden", !selectedOrgDeptKey);
  document.getElementById("btn-dept-grant")?.classList.toggle("hidden", !selectedOrgDeptKey || !canWriteDir);
  if (!box || !cachedOrgTreeData) return;

  if (deptBadge) {
    deptBadge.textContent = `${cachedOrgTreeData.total_departments || 0} 个部门`;
  }

  const allActive = !selectedOrgDeptKey;
  const allLabel = selectedOrgSource ? `全部 ${selectedOrgSource.toUpperCase()} 组织节点` : "全部组织架构节点";
  const rawTrees = cachedOrgTreeData.trees || [];
  const initSig = `${selectedOrgSource}|${rawTrees.length}|${cachedOrgTreeData.total_departments || 0}`;
  if (orgTreeInitializedForKey !== initSig) {
    _initDefaultExpandedNodes(rawTrees, 1);
    orgTreeInitializedForKey = initSig;
  }

  const kwLower = (document.getElementById("org-tree-search")?.value || "").trim().toLowerCase();
  const hideEmpty = !!document.getElementById("org-hide-empty")?.checked;
  const displayTrees = _filterTreeNodesForDisplay(rawTrees, kwLower, hideEmpty);

  box.innerHTML = `
    <div class="org-node-row" style="margin-bottom:4px;">
      <span class="org-leaf-spacer">◈</span>
      <button type="button" class="org-node-btn ${allActive ? "active" : ""}" onclick="selectOrgDeptNode('', '${escapeHtml(allLabel)}')">
        <span><strong>${escapeHtml(allLabel)}</strong></span>
        <span class="org-count-pill">${cachedOrgTreeData.total_users ?? 0}</span>
      </button>
    </div>
    ${
      displayTrees.length
        ? `<div>${renderOrgTreeNodesHtml(displayTrees)}</div>`
        : `<div style="font-size:12px;color:var(--text-muted);padding:16px 8px;text-align:center;">${
            rawTrees.length
              ? "没有匹配当前搜索或过滤条件的部门节点"
              : "暂无已同步组织节点，可在「系统配置 -> AD 域与飞书 MFA」配置后同步 AD 架构"
          }</div>`
    }
  `;
}

function populateIdentityProviderForms(prov) {
  if (!prov) return;
  const ad = prov.ad || {};
  const adCfg = ad.config || {};
  const adEn = document.getElementById("ad-enabled");
  if (adEn) {
    adEn.checked = !!ad.enabled;
    document.getElementById("ad-server").value = adCfg.server_url || "";
    document.getElementById("ad-mode").value = adCfg.auth_mode || "search_bind";
    document.getElementById("ad-basedn").value = adCfg.base_dn || "";
    document.getElementById("ad-sync-filter").value =
      adCfg.sync_filter || "(&(objectClass=person)(objectClass=user))";
    document.getElementById("ad-domain-hint").value =
      adCfg.auth_mode === "ntlm_direct" ? adCfg.ntlm_domain || "" : adCfg.upn_suffix || "";
    document.getElementById("ad-binddn").value = adCfg.bind_dn || "";
    document.getElementById("ad-bindpw").value = "";
    document.getElementById("ad-secret-hint").textContent = ad.secret_summary?.has_bind_password ? "(已加密配置)" : "";
    document.getElementById("ad-filter").value =
      adCfg.user_filter || "(|(sAMAccountName={username})(userPrincipalName={username}))";
    document.getElementById("ad-default-risk").value = adCfg.default_max_risk_level || "L1";
  }

  const mfa = prov.mcp_mfa || {};
  const mfaCfg = mfa.config || {};
  const mfaEn = document.getElementById("mfa-enabled");
  if (mfaEn) {
    mfaEn.checked = !!mfa.enabled;
    document.getElementById("mfa-scope").value = mfaCfg.trigger_scope || "all_tools";
    document.getElementById("mfa-ttl").value = mfaCfg.verified_ttl_minutes ?? 30;
    document.getElementById("mfa-exp").value = mfaCfg.otp_expire_seconds || 300;
    document.getElementById("mfa-appid").value = mfaCfg.app_id || "";
    document.getElementById("mfa-appsecret").value = "";
    const baseEl = document.getElementById("mfa-baseurl");
    if (baseEl) baseEl.value = mfaCfg.feishu_base_url || "https://open.feishu.cn";
    const appIdHintEl = document.getElementById("mfa-appid-hint");
    if (appIdHintEl) {
      appIdHintEl.textContent = mfaCfg.app_id ? "(已配置)" : "";
    }
    const secHintEl = document.getElementById("mfa-appsec-hint");
    if (secHintEl) {
      secHintEl.textContent = mfa.secret_summary?.has_app_secret ? "(已加密配置)" : "";
    }
    document.getElementById("mfa-default-rec").value = mfaCfg.default_recipient || "";
    renderMfaContactIndexStats(mfa.contact_index);
  }
}

function renderMfaContactIndexStats(idx) {
  const sumEl = document.getElementById("mfa-idx-summary");
  if (!sumEl) return;
  if (!idx) {
    sumEl.textContent = "尚未同步飞书姓名索引库";
    return;
  }
  const syncTime = idx.last_synced_at ? idx.last_synced_at : "尚未同步（首次发码未命中时会自动同步）";
  sumEl.innerHTML = `已缓存飞书成员 <strong style="color:var(--emerald);">${idx.cached_contacts ?? 0}</strong> 人 · 最近同步: <span class="mono">${escapeHtml(syncTime)}</span> · AD 员工已自动绑定飞书 OpenID: <strong style="color:var(--primary);">${idx.ad_bound_open_id_users ?? 0} / ${idx.ad_total_users ?? 0}</strong> 人`;
}

window.resetDirPageAndLoad = function () {
  dirCurrentPage = 1;
  loadDirectoryUsersOnly();
};

window.resetDirFilters = function () {
  const kwEl = document.getElementById("dir-kw-filter");
  if (kwEl) kwEl.value = "";
  const onlyChk = document.getElementById("dir-only-granted");
  if (onlyChk) onlyChk.checked = false;
  dirCurrentPage = 1;
  loadDirectoryUsersOnly();
};

window.goToDirPage = function (targetPage) {
  const p = Math.max(1, Math.min(dirTotalPages, Number(targetPage) || 1));
  if (p === dirCurrentPage) return;
  dirCurrentPage = p;
  loadDirectoryUsersOnly();
};

function _getTablePrefs(tbodyId) {
  try {
    const raw = localStorage.getItem(`bastion_tbl_prefs:${tbodyId}`);
    return raw ? JSON.parse(raw) : {};
  } catch (_e) {
    return {};
  }
}

function _saveTablePrefs(tbodyId, patch) {
  try {
    const cur = _getTablePrefs(tbodyId);
    localStorage.setItem(`bastion_tbl_prefs:${tbodyId}`, JSON.stringify({ ...cur, ...patch }));
  } catch (_e) {}
}

function _buildPageNumbers(cur, total) {
  if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1);
  const pages = new Set([1, 2, cur - 1, cur, cur + 1, total - 1, total]);
  const sorted = Array.from(pages).filter((p) => p >= 1 && p <= total).sort((a, b) => a - b);
  const out = [];
  for (let i = 0; i < sorted.length; i++) {
    if (i > 0 && sorted[i] - sorted[i - 1] > 1) out.push("...");
    out.push(sorted[i]);
  }
  return out;
}

window.onDirPageSizeChange = function () {
  const sel = document.getElementById("dir-page-size");
  const ps = Number(sel?.value || 20);
  _saveTablePrefs("dir-users-tbody", { pageSize: [10, 20, 50, 100].includes(ps) ? ps : 20 });
  resetDirPageAndLoad();
};

function renderDirPaginationBar(total, page, pageSize, totalPages) {
  const bar = document.getElementById("dir-pagination-bar");
  if (!bar) return;
  bar.className = "table-pager-bar";
  if (!total) {
    bar.innerHTML = `
      <div>共 <strong class="mono">0</strong> 名员工</div>
      <div class="table-pager-controls">
        <button type="button" class="btn btn-secondary btn-sm" onclick="resetTableLayoutPrefs('dir-users-tbody')">重置列宽/高度</button>
      </div>
    `;
    return;
  }
  const startIdx = (page - 1) * pageSize + 1;
  const endIdx = Math.min(total, page * pageSize);
  const nums = _buildPageNumbers(page, totalPages)
    .map((p) =>
      p === "..."
        ? `<span style="padding:0 4px;">...</span>`
        : `<button type="button" class="table-page-num-btn ${p === page ? "active" : ""}" onclick="goToDirPage(${p})">${p}</button>`
    )
    .join("");
  bar.innerHTML = `
    <div>显示第 <strong class="mono">${startIdx} - ${endIdx}</strong> 条 · 共 <strong class="mono">${total}</strong> 名员工 · 第 <strong class="mono">${page} / ${totalPages}</strong> 页</div>
    <div class="table-pager-controls">
      <button type="button" class="btn btn-secondary btn-sm" ${page <= 1 ? "disabled" : ""} onclick="goToDirPage(1)">首页</button>
      <button type="button" class="btn btn-secondary btn-sm" ${page <= 1 ? "disabled" : ""} onclick="goToDirPage(${page - 1})">上一页</button>
      ${nums}
      <button type="button" class="btn btn-secondary btn-sm" ${page >= totalPages ? "disabled" : ""} onclick="goToDirPage(${page + 1})">下一页</button>
      <button type="button" class="btn btn-secondary btn-sm" ${page >= totalPages ? "disabled" : ""} onclick="goToDirPage(${totalPages})">末页</button>
      <span style="display:inline-flex;align-items:center;gap:4px;">
        跳至 <input type="number" min="1" max="${totalPages}" value="${page}" class="table-pager-jump" onkeydown="if(event.key==='Enter'){goToDirPage(this.value)}" /> 页
      </span>
      <button type="button" class="btn btn-secondary btn-sm" onclick="resetTableLayoutPrefs('dir-users-tbody')">重置列宽/高度</button>
    </div>
  `;
}

window.loadDirectoryUsersOnly = async function (overrideSource = null) {
  try {
    const src = overrideSource !== null ? overrideSource : selectedOrgSource;
    const kw = document.getElementById("dir-kw-filter")?.value.trim() || "";
    const onlyGranted = !!document.getElementById("dir-only-granted")?.checked;
    const sizeSel = document.getElementById("dir-page-size");
    const savedPs = _getTablePrefs("dir-users-tbody").pageSize;
    if (sizeSel && !sizeSel.dataset.prefLoaded) {
      if ([10, 20, 50, 100].includes(Number(savedPs))) {
        sizeSel.value = String(savedPs);
      }
      sizeSel.dataset.prefLoaded = "1";
    }
    const pageSize = Number(sizeSel?.value || 20);

    const qs = new URLSearchParams({
      page: String(dirCurrentPage),
      page_size: String(pageSize),
    });
    if (src) qs.set("source", src);
    if (selectedOrgDeptKey) qs.set("dept_key", selectedOrgDeptKey);
    if (kw) qs.set("keyword", kw);
    if (onlyGranted) qs.set("only_granted", "true");

    const canWriteDir = userHasPerm("directory:write") || userHasPerm("iam:manage");
    document.getElementById("btn-add-dir-user")?.classList.toggle("hidden", !canWriteDir);

    const [pageData, assets, tools] = await Promise.all([
      apiFetch(`/api/directory/users?${qs.toString()}`),
      cachedAssets.length ? Promise.resolve(cachedAssets) : apiFetch("/api/assets"),
      cachedGrantableTools.length ? Promise.resolve(cachedGrantableTools) : apiFetch("/api/directory/mcp-tools"),
    ]);

    const dirUsers = Array.isArray(pageData) ? pageData : pageData.items || [];
    dirTotalUsers = Array.isArray(pageData) ? dirUsers.length : pageData.total ?? dirUsers.length;
    dirTotalPages = Array.isArray(pageData) ? 1 : pageData.total_pages ?? 1;
    dirCurrentPage = Array.isArray(pageData) ? 1 : pageData.page ?? dirCurrentPage;

    cachedDirectoryUsers = dirUsers;
    cachedAssets = assets;
    cachedGrantableTools = tools;

    document.getElementById("dir-count-badge").textContent = `共 ${dirTotalUsers} 名人员`;

    const assetNameMap = {};
    assets.forEach((a) => {
      assetNameMap[String(a.id)] = `#${a.id} ${a.name}`;
    });

    const verifyBadgeMap = {
      none: '<span style="font-size:11px;color:var(--text-muted);">免密透传</span>',
      ad_password: '<span class="pill pill-l2">AD口令核验</span>',
      feishu_otp: '<span class="pill pill-l3">飞书OTP核验</span>',
    };

    const tbody = document.getElementById("dir-users-tbody");
    if (!dirUsers.length) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:24px;">当前组织架构节点或筛选条件下暂无人员</td></tr>`;
    } else {
      tbody.innerHTML = dirUsers
        .map((u) => {
          const toolsArr = (u.allowed_mcp_tools || []).filter(
            (t) => !["bastion_list_assets", "bastion_list_skills", "bastion_get_skill"].includes(t)
          );
          let toolsSummary = "";
          if (toolsArr.includes("*")) {
            toolsSummary = '<span class="pill pill-l1">全部 MCP 服务 (*)</span>';
          } else if (toolsArr.length) {
            const shortNames = toolsArr.map((t) =>
              t.startsWith("mcp_server:") ? `MCP:${t.slice(11)}` : t.replace("bastion_", "")
            );
            const shown = shortNames.slice(0, 2).map((s) => `<code style="margin-right:3px;">${escapeHtml(s)}</code>`).join("");
            const extra = shortNames.length > 2 ? `<span class="org-count-pill" title="${escapeHtml(shortNames.join(", "))}">+${shortNames.length - 2}</span>` : "";
            toolsSummary = `${shown}${extra}`;
          } else {
            toolsSummary = '<span style="color:var(--text-muted);font-size:12px;">继承部门 / 未单配</span>';
          }

          const aIds = (u.allowed_asset_ids || []).map(String);
          const aZones = u.allowed_zones || [];
          let assetSummary = "";
          if (aIds.includes("*") || aZones.includes("*")) {
            assetSummary = '<span class="pill pill-l3">全部系统/库/设备 (*)</span>';
          } else if (aIds.length || aZones.length) {
            const labels = [
              ...aIds.map((id) => assetNameMap[id] || `#${id}`),
              ...aZones.map((z) => `域:${z}`),
            ];
            const firstTwo = labels.slice(0, 2).map((lb) => `<code style="margin-right:3px;">${escapeHtml(lb)}</code>`).join("");
            const more = labels.length > 2 ? `<span class="org-count-pill" title="${escapeHtml(labels.join(", "))}">+${labels.length - 2}</span>` : "";
            assetSummary = `${firstTwo}${more}`;
          } else {
            assetSummary = '<span style="color:var(--text-muted);font-size:12px;">继承部门 / 零直授</span>';
          }

          const fullPath = u.dept_full_path || u.department || "-";
          const pathParts = fullPath.split(" / ").filter(Boolean);
          const leafDept = pathParts.length ? pathParts[pathParts.length - 1] : fullPath;
          const parentPath = pathParts.length > 1 ? pathParts.slice(1, -1).join(" / ") : "";

          return `<tr>
            <td>
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                <strong>${escapeHtml(u.display_name || u.username)}</strong>
                <span class="pill pill-proto" style="font-size:10px;padding:1px 5px;">${escapeHtml(String(u.identity_source).toUpperCase())}</span>
              </div>
              <div class="mono" style="font-size:11.5px;color:var(--text-muted);">
                ${escapeHtml(u.username)}
              </div>
            </td>
            <td title="${escapeHtml(fullPath)}">
              <div style="font-weight:600;font-size:12.5px;">${escapeHtml(leafDept)}</div>
              <div class="dir-dept-subpath">${escapeHtml(parentPath ? parentPath + (u.email ? " · " + u.email : "") : (u.email || fullPath))}</div>
            </td>
            <td>
              <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap;">
                ${riskPill(u.max_risk_level)}
                ${verifyBadgeMap[u.verify_mode] || verifyBadgeMap.none}
              </div>
            </td>
            <td>${toolsSummary}</td>
            <td>${assetSummary}</td>
            <td>${u.enabled ? '<span class="pill pill-l1">启用</span>' : '<span class="pill pill-blocked">禁用</span>'}</td>
            <td style="white-space:nowrap;">
              ${
                canWriteDir
                  ? `<button class="btn btn-primary btn-sm" onclick="openDirectoryUserModal(${u.id})">资产授权</button>
                     <button class="btn btn-danger btn-sm" onclick="removeDirectoryUser(${u.id})">移除</button>`
                  : "-"
              }
            </td>
          </tr>`;
        })
        .join("");
    }
    renderDirPaginationBar(dirTotalUsers, dirCurrentPage, pageSize, dirTotalPages);
  } catch (err) {
    showToast(err.message);
  }
};

async function loadDirectoryCenter() {
  try {
    const treeQs = selectedOrgSource ? `?source=${encodeURIComponent(selectedOrgSource)}` : "";
    const [treeData] = await Promise.all([
      apiFetch(`/api/directory/org-tree${treeQs}`),
      loadDirectoryUsersOnly(),
    ]);
    cachedOrgTreeData = treeData;
    renderOrgTreeView();
  } catch (err) {
    showToast(err.message);
  }
}

window.toggleMcpSubtoolsBox = function (boxId) {
  document.getElementById(boxId)?.classList.toggle("hidden");
};

function buildUnifiedAssetGrantHtml(prefix, catalog, selAssets, selTools) {
  const systems = catalog.systems || [];
  const mcps = catalog.mcps || [];
  const databases = catalog.databases || [];
  const devices = catalog.devices || [];

  const renderAssetCards = (items, emptyText) => {
    if (!items.length) {
      return `<div style="font-size:12px;color:var(--text-muted);">${escapeHtml(emptyText)}</div>`;
    }
    return `<div class="check-grid">${items
      .map((a) => {
        const subDesc =
          a.asset_group === "system"
            ? `${a.portal_url || a.host}${a.api_enabled ? " · 支持API" : " · Web入口"}`
            : `${a.protocol} · ${a.host}:${a.port} (${a.zone})`;
        return `<label class="check-card">
          <input type="checkbox" class="${prefix}-asset-chk" value="${a.id}" ${selAssets.has(String(a.id)) ? "checked" : ""} />
          <div><strong>#${a.id} ${escapeHtml(a.name)}</strong><div class="mono" style="color:var(--text-muted);font-size:11.5px;">${escapeHtml(subDesc)}</div></div>
        </label>`;
      })
      .join("")}</div>`;
  };

  const mcpCardsHtml = mcps.length
    ? mcps
        .map((srv) => {
          const wholeVal = `mcp_server:${srv.slug}`;
          const tools = srv.tools || [];
          const hasAnySubChecked = tools.some((tl) => selTools.has(tl.qualified_name));
          const subBoxId = `${prefix}-mcp-sub-${srv.id}`;
          return `<div class="mcp-grant-item">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
              <label style="display:inline-flex;align-items:center;gap:8px;margin:0;cursor:pointer;">
                <input type="checkbox" class="${prefix}-tool-chk" value="${escapeHtml(wholeVal)}" ${selTools.has(wholeVal) ? "checked" : ""} />
                <span><strong>${escapeHtml(srv.name)}</strong> <code class="mono">${escapeHtml(srv.slug)}</code> <span class="pill pill-proto" style="font-size:10px;">整包授权 (${tools.length} 个子工具)</span></span>
              </label>
              ${
                tools.length
                  ? `<button type="button" class="org-mini-btn" onclick="toggleMcpSubtoolsBox('${subBoxId}')">展开/精细限定子工具 (${tools.length})</button>`
                  : ""
              }
            </div>
            ${srv.description ? `<div style="font-size:11.5px;color:var(--text-muted);margin-top:3px;padding-left:22px;">${escapeHtml(srv.description)}</div>` : ""}
            ${
              tools.length
                ? `<div id="${subBoxId}" class="${hasAnySubChecked && !selTools.has(wholeVal) ? "" : "hidden"}" style="margin-top:8px;padding-top:8px;border-top:1px dashed var(--border);">
                     <div style="font-size:11.5px;color:var(--text-muted);margin-bottom:6px;">提示：若未勾选上方「整包授权」，可单独勾选允许访问的子工具：</div>
                     <div class="check-grid">
                       ${tools
                         .map(
                           (tl) => `<label class="check-card">
                             <input type="checkbox" class="${prefix}-tool-chk" value="${escapeHtml(tl.qualified_name)}" ${selTools.has(tl.qualified_name) ? "checked" : ""} />
                             <div><strong>${escapeHtml(tl.orig_name)}</strong> <span class="pill pill-${String(tl.risk_level || "l1").toLowerCase()}" style="font-size:10px;">${escapeHtml(tl.risk_level)}</span><div style="color:var(--text-muted);font-size:11px;">${escapeHtml(tl.description || tl.qualified_name)}</div></div>
                           </label>`
                         )
                         .join("")}
                     </div>
                   </div>`
                : ""
            }
          </div>`;
        })
        .join("")
    : `<div style="font-size:12px;color:var(--text-muted);">当前尚未纳管自定义 MCP 服务资产（可在「资产管理中心 -> 接入的 MCP 服务」中添加）</div>`;

  return `
    <div class="grant-pillar-box" style="border-color:var(--primary);">
      <div style="display:flex;gap:18px;flex-wrap:wrap;align-items:center;">
        <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer;">
          <input type="checkbox" class="${prefix}-asset-chk" value="*" ${selAssets.has("*") ? "checked" : ""} />
          <strong>全量放行所有业务系统 / 数据库 / 设备资产 (*)</strong>
        </label>
        <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer;">
          <input type="checkbox" class="${prefix}-tool-chk" value="*" ${selTools.has("*") ? "checked" : ""} />
          <strong>全量放行所有 MCP 服务资产 (*)</strong>
        </label>
      </div>
    </div>

    <div class="grant-pillar-box">
      <div class="grant-pillar-title"><span>1. 接入的业务系统资产 (${systems.length})</span><span style="font-weight:400;font-size:11.5px;color:var(--text-muted);">授权后员工登录个人门户即可看到业务系统卡片并访问</span></div>
      ${renderAssetCards(systems, "尚未纳管企业业务系统资产")}
    </div>

    <div class="grant-pillar-box">
      <div class="grant-pillar-title"><span>2. 接入的 MCP 服务资产 (${mcps.length})</span><span style="font-weight:400;font-size:11.5px;color:var(--text-muted);">支持整包授权或按需展开勾选单个子工具</span></div>
      ${mcpCardsHtml}
    </div>

    <div class="grant-pillar-box">
      <div class="grant-pillar-title"><span>3. 接入的数据库资产 (${databases.length})</span><span style="font-weight:400;font-size:11.5px;color:var(--text-muted);">勾选后自动匹配数据库受控查询/变更能力</span></div>
      ${renderAssetCards(databases, "尚未纳管关系型数据库资产")}
    </div>

    <div class="grant-pillar-box">
      <div class="grant-pillar-title"><span>4. 接入的设备资产 (${devices.length})</span><span style="font-weight:400;font-size:11.5px;color:var(--text-muted);">勾选后自动匹配 SSH / WinRM / Telnet 设备访问能力</span></div>
      ${renderAssetCards(devices, "尚未纳管服务器、网络或安全设备资产")}
    </div>
  `;
}

window.openDirectoryUserModal = async function (personId = null) {
  const catalog = await apiFetch("/api/assets/catalog");
  cachedAssetCatalog = catalog;
  cachedAssets = [...(catalog.devices || []), ...(catalog.databases || []), ...(catalog.systems || [])];
  cachedMcpHubServers = catalog.mcps || [];

  const p = personId ? cachedDirectoryUsers.find((x) => x.id === personId) : null;
  const isEdit = !!p;
  const selectedTools = new Set(p ? p.allowed_mcp_tools || [] : []);
  const selectedAssets = new Set((p ? p.allowed_asset_ids || [] : []).map(String));
  const zonesStr = (p ? p.allowed_zones || [] : []).join(", ");

  openModal(
    isEdit ? `配置员工资产访问权限: ${p.display_name} (${p.username})` : "新增企业人员与四大类资产授权",
    `
    <div class="login-arch-note" style="margin-top:0;margin-bottom:14px;">
      资产本位授权说明：管理员只需勾选该员工可访问的<strong>业务系统、MCP 服务、数据库与设备资产</strong>并设定风险等级，底层网关将自动匹配对应协议能力；员工登录个人门户后即可查看个人业务系统并自行创建 MCP 接入令牌。
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>员工账号标识（AD sAMAccountName / 自建账号）</label>
        <input type="text" id="du-username" value="${escapeHtml(p?.username || "")}" ${isEdit ? "readonly" : ""} placeholder="如 wangwei / liming" />
      </div>
      <div class="form-group">
        <label>员工姓名</label>
        <input type="text" id="du-disp" value="${escapeHtml(p?.display_name || "")}" placeholder="如 王伟" />
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>企业身份来源</label>
        <select id="du-source" ${isEdit && p?.identity_source === "ad" ? "disabled" : ""}>
          <option value="ad" ${p?.identity_source === "ad" ? "selected" : ""}>Active Directory 域控员工</option>
          <option value="manual" ${p?.identity_source === "manual" ? "selected" : ""}>手工录入预置人员</option>
        </select>
      </div>
      <div class="form-group">
        <label>所属部门${isEdit && p?.identity_source === "ad" ? "（由 AD 真实 OU 自动同步）" : ""}</label>
        <input type="text" id="du-dept" value="${escapeHtml(isEdit && p?.identity_source === "ad" ? (p?.dept_full_path || p?.department || "") : (p?.department || ""))}" ${isEdit && p?.identity_source === "ad" ? "disabled" : ""} placeholder="如 基础架构部 / DBA组" />
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>企业邮箱（用于飞书 MFA 查找与通知）</label>
        <input type="text" id="du-email" value="${escapeHtml(p?.email || "")}" placeholder="如 wangwei@example.com" />
      </div>
      <div class="form-group">
        <label>飞书 OpenID（可选，用于飞书私聊推送动态码）</label>
        <input type="text" id="du-open-id" value="${escapeHtml(p?.feishu_open_id || "")}" placeholder="如 ou_xxxxxxxxxxxxxxxx" class="mono" />
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>授予该员工的最高操作风险等级</label>
        <select id="du-risk">
          <option value="L1" ${(p?.max_risk_level || "L1") === "L1" ? "selected" : ""}>L1 — 仅限只读查询与状态巡检</option>
          <option value="L2" ${p?.max_risk_level === "L2" ? "selected" : ""}>L2 — 允许网络探测与中风险诊断</option>
          <option value="L3" ${p?.max_risk_level === "L3" ? "selected" : ""}>L3 — 允许提交生产变更（受四眼复核审批约束）</option>
        </select>
      </div>
      <div class="form-group">
        <label>个人 MCP 令牌调用时的身份核验策略</label>
        <select id="du-verify">
          <option value="none" ${(p?.verify_mode || "none") === "none" ? "selected" : ""}>免密信任本人自助创建的专属令牌</option>
          <option value="ad_password" ${p?.verify_mode === "ad_password" ? "selected" : ""}>实时核验员工 AD 域口令</option>
          <option value="feishu_otp" ${p?.verify_mode === "feishu_otp" ? "selected" : ""}>强制飞书机器人推送 6 位动态码本人确认</option>
        </select>
      </div>
    </div>

    ${buildUnifiedAssetGrantHtml("du", catalog, selectedAssets, selectedTools)}

    <div class="form-row">
      <div class="form-group">
        <label>或按安全域批量匹配授权（逗号分隔，如 prod-db, net-core；留空则按上方勾选资产）</label>
        <input type="text" id="du-zones" value="${escapeHtml(zonesStr)}" placeholder="可选安全域列表" />
      </div>
      <div class="form-group">
        <label>人员授权状态</label>
        <select id="du-enabled">
          <option value="true" ${p?.enabled !== false ? "selected" : ""}>启用授权</option>
          <option value="false" ${p?.enabled === false ? "selected" : ""}>禁用（立即冻结该员工门户登录与名下所有令牌）</option>
        </select>
      </div>
    </div>

    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitDirectoryUser(${isEdit ? p.id : "null"})">保存人员资产访问权限</button>
    </div>
    `,
    true
  );
};

window.submitDirectoryUser = async function (personId = null) {
  const checkedTools = Array.from(document.querySelectorAll(".du-tool-chk:checked")).map((el) => el.value);
  const checkedAssets = Array.from(document.querySelectorAll(".du-asset-chk:checked")).map((el) =>
    el.value === "*" ? "*" : Number(el.value)
  );
  const zones = document
    .getElementById("du-zones")
    .value.split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const deptInput = document.getElementById("du-dept");
  const srcInput = document.getElementById("du-source");
  const payload = {
    username: document.getElementById("du-username").value.trim(),
    display_name: document.getElementById("du-disp").value.trim(),
    email: document.getElementById("du-email").value.trim(),
    feishu_open_id: document.getElementById("du-open-id").value.trim(),
    max_risk_level: document.getElementById("du-risk").value,
    verify_mode: document.getElementById("du-verify").value,
    allowed_mcp_tools: checkedTools,
    allowed_asset_ids: checkedAssets,
    allowed_zones: zones,
    enabled: document.getElementById("du-enabled").value === "true",
  };
  if (!srcInput.disabled) payload.identity_source = srcInput.value;
  if (!deptInput.disabled) payload.department = deptInput.value.trim();

  try {
    if (personId) {
      await apiFetch(`/api/directory/users/${personId}`, { method: "PUT", body: JSON.stringify(payload) });
      showToast("员工 MCP 与设备授权范围已更新");
    } else {
      await apiFetch("/api/directory/users", { method: "POST", body: JSON.stringify(payload) });
      showToast("企业授权人员档案已创建");
    }
    closeModal();
    loadDirectoryCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.removeDirectoryUser = async function (id) {
  if (!confirm(`确定移除授权人员记录 #${id} 吗？`)) return;
  try {
    await apiFetch(`/api/directory/users/${id}`, { method: "DELETE" });
    showToast("授权人员记录已移除");
    loadDirectoryCenter();
  } catch (err) {
    showToast(err.message);
  }
};

function collectAdForm() {
  const mode = document.getElementById("ad-mode").value;
  const hint = document.getElementById("ad-domain-hint").value.trim();
  const serverUrl = document.getElementById("ad-server").value.trim();
  return {
    enabled: document.getElementById("ad-enabled").checked,
    config: {
      server_url: serverUrl,
      use_ssl: serverUrl.toLowerCase().startsWith("ldaps://"),
      auth_mode: mode,
      base_dn: document.getElementById("ad-basedn").value.trim(),
      sync_filter: document.getElementById("ad-sync-filter").value.trim() || "(&(objectClass=person)(objectClass=user))",
      upn_suffix: mode === "upn_direct" ? hint : "@example.com",
      ntlm_domain: mode === "ntlm_direct" ? hint : "",
      bind_dn: document.getElementById("ad-binddn").value.trim(),
      user_filter: document.getElementById("ad-filter").value.trim(),
      default_max_risk_level: document.getElementById("ad-default-risk").value,
    },
    bindPassword: document.getElementById("ad-bindpw").value,
  };
}

window.testAdSettings = async function () {
  const f = collectAdForm();
  showToast("正在连接 AD 人员目录服务器...");
  try {
    const res = await apiFetch("/api/iam/providers/ad/test", {
      method: "POST",
      body: JSON.stringify({ config: f.config, bind_password: f.bindPassword || null }),
    });
    openModal(
      "Active Directory 人员目录连通性测试结果",
      `<p style="margin-bottom:10px;">状态：${res.success ? '<span class="pill pill-l1">连接成功</span>' : '<span class="pill pill-blocked">连接失败</span>'} &nbsp; 耗时：<code>${res.duration_ms}ms</code></p>
       <pre class="code-block">${escapeHtml(res.message)}</pre>`
    );
  } catch (err) {
    showToast(err.message);
  }
};

window.saveAdSettings = async function () {
  const f = collectAdForm();
  try {
    await apiFetch("/api/iam/providers/ad", {
      method: "PUT",
      body: JSON.stringify({
        enabled: f.enabled,
        config: f.config,
        secrets: f.bindPassword ? { bind_password: f.bindPassword } : {},
      }),
    });
    showToast("Active Directory 身份源配置已保存");
    loadSettingsCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.syncAdDirectoryNow = async function () {
  showToast("正在保存最新 AD BaseDN 配置并同步组织架构 (OU) 与人员...");
  try {
    // Auto-save current form values (e.g. modified BaseDN / filter) before syncing
    if (document.getElementById("ad-basedn")) {
      const f = collectAdForm();
      await apiFetch("/api/iam/providers/ad", {
        method: "PUT",
        body: JSON.stringify({
          enabled: f.enabled,
          config: f.config,
          secrets: f.bindPassword ? { bind_password: f.bindPassword } : {},
        }),
      });
    }
    const res = await apiFetch("/api/directory/sync/ad", { method: "POST" });
    const remPart = res.removed ? `，清理越界/移除 ${res.removed} 人` : "";
    showToast(
      `AD 同步成功：组织节点 ${res.departments_synced ?? 1} 个，员工 ${res.synced_total} 人（新增 ${res.created}，更新 ${res.updated}${remPart}）`
    );
    if (!document.getElementById("tab-directory").classList.contains("hidden")) {
      loadDirectoryCenter();
    }
  } catch (err) {
    showToast(err.message);
  }
};

window.openVerifyAdEmployeeModal = function () {
  openModal(
    "在线核验 LDAP / AD 域员工凭据与授权匹配档案",
    `
    <div class="form-group"><label>AD 域员工账号 (sAMAccountName / UPN)</label><input type="text" id="vad-user" placeholder="如 wangwei" /></div>
    <div class="form-group"><label>员工 AD 域密码</label><input type="password" id="vad-pass" placeholder="仅用于实时绑定验证，不落盘" /></div>
    <div id="vad-result" class="hidden" style="margin-bottom:12px;"></div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">关闭</button>
      <button class="btn btn-primary" onclick="submitVerifyAdEmployee()">立即验证</button>
    </div>
    `
  );
};

window.submitVerifyAdEmployee = async function () {
  const resEl = document.getElementById("vad-result");
  try {
    const res = await apiFetch("/api/directory/verify-ad", {
      method: "POST",
      body: JSON.stringify({
        username: document.getElementById("vad-user").value.trim(),
        password: document.getElementById("vad-pass").value,
      }),
    });
    const u = res.directory_user;
    resEl.innerHTML = `<pre class="code-block">核验通过！匹配员工: ${escapeHtml(u.display_name)} (${escapeHtml(u.username)})\n授权工具: ${escapeHtml((u.allowed_mcp_tools || []).join(", "))}\n授权资产ID: ${escapeHtml((u.allowed_asset_ids || []).join(", "))}</pre>`;
    resEl.classList.remove("hidden");
  } catch (err) {
    resEl.innerHTML = `<div style="color:var(--danger);font-size:13px;">${escapeHtml(err.message)}</div>`;
    resEl.classList.remove("hidden");
  }
};

/* -------------------- Custom RBAC Roles, TOTP 2FA & Local Console Users -------------------- */
window.openManageTotpModal = async function () {
  const mMode = currentUser?.mfa_mode || (currentUser?.totp_enabled ? "totp" : "none");
  if (mMode === "feishu_bot") {
    openModal(
      "管理当前账号飞书机器人动态令牌 MFA（已启用）",
      `
      <div class="login-arch-note" style="margin-top:0;margin-bottom:14px;">
        当前账号 <strong>${escapeHtml(currentUser.username)}</strong> 已启用<strong>飞书应用机器人一对一动态令牌</strong>保护（关联飞书姓名/邮箱：<code>${escapeHtml(currentUser.feishu_target_name || currentUser.email || "-")}</code>）。
      </div>
      <div class="form-group">
        <label>更新关联的飞书真实姓名 / 企业邮箱</label>
        <input type="text" id="own-fs-target-name" value="${escapeHtml(currentUser.feishu_target_name || "")}" placeholder="如 张三" />
      </div>
      <div class="form-group">
        <label>当前账号登录密码（停用 MFA 时必填）</label>
        <input type="password" id="totp-dis-pass" placeholder="关闭 MFA 时需核验当前登录密码" />
      </div>
      <div class="modal-footer">
        <button class="btn btn-danger" onclick="submitDisableOwnTotp()">关闭双因子认证</button>
        <button class="btn btn-primary" onclick="submitBindOwnFeishuMfa()">更新飞书姓名</button>
      </div>
      `
    );
    return;
  }

  if (mMode === "totp") {
    openModal(
      "管理当前账号 TOTP 多因素认证（已启用）",
      `
      <div class="login-arch-note" style="margin-top:0;margin-bottom:14px;">
        当前账号 <strong>${escapeHtml(currentUser.username)}</strong> 已绑定 RFC 6238 TOTP 动态口令保护。如需解绑或改用飞书机器人动态令牌，请验证当前登录密码：
      </div>
      <div class="form-group"><label>当前账号登录密码</label><input type="password" id="totp-dis-pass" /></div>
      <div class="modal-footer">
        <button class="btn btn-secondary" onclick="closeModal()">取消</button>
        <button class="btn btn-danger" onclick="submitDisableOwnTotp()">确认解绑双因子</button>
      </div>
      `
    );
    return;
  }

  try {
    const setup = await apiFetch("/api/auth/totp/setup", { method: "POST" });
    openModal(
      "配置当前管控台账号登录双因子认证（飞书机器人动态令牌 / TOTP）",
      `
      <div class="panel-box" style="margin-bottom:14px;">
        <div class="panel-title"><span>方式一（推荐）：飞书机器人按姓名一对一私聊动态令牌</span></div>
        <p style="font-size:12.5px;color:var(--text-muted);margin-bottom:10px;">
          填写您在飞书中的真实姓名（或企业邮箱），下次登录输入密码后，堡垒机将自动在飞书中找到您并一对一私聊推送 6 位动态登录令牌。
        </p>
        <div style="display:flex;gap:8px;">
          <input type="text" id="own-fs-target-name" value="${escapeHtml(currentUser?.feishu_target_name || "")}" placeholder="请输入您的飞书真实姓名，如 张三" style="flex:1;" />
          <button type="button" class="btn btn-primary" onclick="submitBindOwnFeishuMfa()" style="white-space:nowrap;">启用飞书动态令牌</button>
        </div>
      </div>

      <div class="panel-box" style="margin-bottom:0;">
        <div class="panel-title"><span>方式二：离线 TOTP 手机身份验证器（RFC 6238）</span></div>
        <div class="form-row">
          <div class="form-group">
            <label>Base32 密钥（点击复制）</label>
            <input type="text" readonly value="${escapeHtml(setup.secret)}" onclick="this.select()" class="mono" style="color:var(--emerald);font-weight:700;" />
          </div>
          <div class="form-group">
            <label>输入验证器 6 位动态码激活</label>
            <div style="display:flex;gap:8px;">
              <input type="text" id="totp-en-code" maxlength="6" placeholder="000000" class="mono" style="flex:1;text-align:center;letter-spacing:3px;" />
              <button type="button" class="btn btn-secondary" onclick="submitEnableOwnTotp()" style="white-space:nowrap;">启用 TOTP</button>
            </div>
          </div>
        </div>
      </div>
      `,
      true
    );
  } catch (err) {
    showToast(err.message);
  }
};

window.submitBindOwnFeishuMfa = async function () {
  const nameVal = document.getElementById("own-fs-target-name")?.value.trim() || "";
  if (!nameVal) {
    showToast("请填写您在飞书中的真实姓名或企业邮箱");
    return;
  }
  try {
    await apiFetch("/api/auth/mfa/feishu-bind", {
      method: "PUT",
      body: JSON.stringify({ enabled: true, feishu_target_name: nameVal }),
    });
    closeModal();
    showToast(`已开启飞书机器人登录 MFA（关联姓名：${nameVal}）`);
    enterApp();
  } catch (err) {
    showToast(err.message);
  }
};

window.submitEnableOwnTotp = async function () {
  try {
    await apiFetch("/api/auth/totp/enable", {
      method: "POST",
      body: JSON.stringify({ totp_code: document.getElementById("totp-en-code").value.trim() }),
    });
    closeModal();
    showToast("TOTP 双因子认证已成功启用！下次登录将要求验证 6 位动态口令");
    enterApp();
  } catch (err) {
    showToast(err.message);
  }
};

window.submitDisableOwnTotp = async function () {
  try {
    await apiFetch("/api/auth/totp/disable", {
      method: "POST",
      body: JSON.stringify({ password: document.getElementById("totp-dis-pass").value }),
    });
    closeModal();
    showToast("已解绑 TOTP 双因子认证");
    enterApp();
  } catch (err) {
    showToast(err.message);
  }
};

window.openChangePasswordModal = function () {
  openModal(
    "修改当前本地账号密码",
    `
    <div class="form-group"><label>当前原密码</label><input type="password" id="cp-old" /></div>
    <div class="form-group"><label>新密码（不少于 6 位）</label><input type="password" id="cp-new" /></div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitChangePassword()">确认修改</button>
    </div>
    `
  );
};

window.submitChangePassword = async function () {
  try {
    await apiFetch("/api/auth/change-password", {
      method: "POST",
      body: JSON.stringify({
        old_password: document.getElementById("cp-old").value,
        new_password: document.getElementById("cp-new").value,
      }),
    });
    closeModal();
    showToast("密码已修改成功");
  } catch (err) {
    showToast(err.message);
  }
};

async function loadIamCenter() {
  try {
    const [users, roles, perms] = await Promise.all([
      apiFetch("/api/iam/users"),
      apiFetch("/api/rbac/roles"),
      apiFetch("/api/rbac/permissions"),
    ]);
    cachedUsers = users;
    cachedRbacRoles = roles;
    cachedPermissions = perms;

    const rolesTbody = document.getElementById("rbac-roles-tbody");
    if (rolesTbody) {
      rolesTbody.innerHTML = roles
        .map((r) => {
          const permDesc = r.permissions.includes("*")
            ? '<span class="pill pill-l3">全局超级权限 (*)</span>'
            : `<code>${r.permissions.length} 项细粒度权限</code>`;
          const actBtns =
            r.role_code === "admin"
              ? '<span style="font-size:12px;color:var(--text-muted);">系统锁定</span>'
              : `<button class="btn btn-secondary btn-sm" onclick="openRbacRoleModal('${escapeHtml(r.role_code)}')">配置权限</button>
                 ${!r.builtin ? `<button class="btn btn-danger btn-sm" onclick="removeRbacRole('${escapeHtml(r.role_code)}')">删除</button>` : ""}`;
          return `<tr>
            <td><code>${escapeHtml(r.role_code)}</code></td>
            <td><strong>${escapeHtml(r.name)}</strong><div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(r.description)}</div></td>
            <td>${r.builtin ? '<span class="pill pill-proto">预置三权角色</span>' : '<span class="pill pill-l1">自定义角色</span>'}</td>
            <td>${permDesc}</td>
            <td class="mono">${r.user_count || 0} 人</td>
            <td>${actBtns}</td>
          </tr>`;
        })
        .join("");
    }

    const tbody = document.getElementById("iam-users-tbody");
    tbody.innerHTML = users
      .map((u) => {
        const mMode = u.mfa_mode || (u.totp_enabled ? "totp" : "none");
        let mfaBadge = '<span class="pill pill-l2">未开启</span>';
        if (mMode === "feishu_bot") {
          mfaBadge = `<span class="pill pill-l1">飞书动态令牌</span><div style="font-size:11px;color:var(--text-muted);margin-top:2px;">姓名: ${escapeHtml(u.feishu_target_name || u.email || "-")}</div>`;
        } else if (mMode === "totp") {
          mfaBadge = '<span class="pill pill-l1">TOTP 已绑定</span>';
        }
        const hasMfa = mMode === "feishu_bot" || mMode === "totp";
        return `<tr>
          <td class="mono">#${u.id}</td>
          <td><code>${escapeHtml(u.username)}</code></td>
          <td><strong>${escapeHtml(u.display_name || "-")}</strong></td>
          <td style="font-size:12px;color:var(--text-muted);">${escapeHtml(u.email || "-")}</td>
          <td><span class="pill pill-proto">${escapeHtml(u.role)}</span></td>
          <td>${mfaBadge}</td>
          <td>${u.enabled ? '<span class="pill pill-l1">启用</span>' : '<span class="pill pill-blocked">禁用</span>'}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(u.last_login_at || "从未登录")}</td>
          <td>
            <button class="btn btn-secondary btn-sm" onclick="openEditUserModal(${u.id})">编辑/MFA</button>
            ${hasMfa ? `<button class="btn btn-secondary btn-sm" onclick="resetUserTotp(${u.id}, '${escapeHtml(u.username)}')">重置MFA</button>` : ""}
            <button class="btn btn-danger btn-sm" onclick="removeIamUser(${u.id})">删除</button>
          </td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

function collectMfaForm() {
  const secrets = {};
  const appSec = document.getElementById("mfa-appsecret")?.value.trim() || "";
  if (appSec) secrets.app_secret = appSec;

  return {
    enabled: !!document.getElementById("mfa-enabled")?.checked,
    config: {
      trigger_scope: document.getElementById("mfa-scope")?.value || "all_tools",
      verified_ttl_minutes: Number(document.getElementById("mfa-ttl")?.value || 0),
      bot_mode: "app_bot",
      feishu_base_url: document.getElementById("mfa-baseurl")?.value.trim() || "https://open.feishu.cn",
      otp_expire_seconds: Number(document.getElementById("mfa-exp")?.value || 300),
      app_id: document.getElementById("mfa-appid")?.value.trim() || "",
      default_recipient: document.getElementById("mfa-default-rec")?.value.trim() || "",
    },
    secrets,
  };
}

window.saveMfaSettingsForm = async function () {
  const f = collectMfaForm();
  try {
    await apiFetch("/api/iam/providers/mcp_mfa", {
      method: "PUT",
      body: JSON.stringify(f),
    });
    showToast(`飞书应用机器人一对一 MFA 已保存（当前状态：${f.enabled ? "已开启" : "已关闭"}）`);
    loadSettingsCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.syncFeishuMfaContactsNow = async function () {
  const f = collectMfaForm();
  showToast("正在从飞书同步全企业通讯录姓名索引库...");
  try {
    const res = await apiFetch("/api/iam/providers/mcp_mfa/sync-contacts", {
      method: "POST",
      body: JSON.stringify({ config: f.config, secrets: f.secrets, recipient: "" }),
    });
    renderMfaContactIndexStats(res.stats);
    showToast(`飞书姓名索引同步完成：共缓存 ${res.synced_contacts} 名飞书成员（扫描 ${res.departments_scanned} 个部门）`);
  } catch (err) {
    showToast(err.message);
  }
};

window.batchMatchAdFeishuUsers = async function () {
  showToast("正在按姓名与邮箱批量为 AD 人员预匹配飞书 OpenID...");
  try {
    const res = await apiFetch("/api/iam/providers/mcp_mfa/batch-match-ad", { method: "POST" });
    renderMfaContactIndexStats(res.stats);
    const ambHtml = (res.ambiguous_samples || []).length
      ? `<div style="margin-top:8px;font-size:12px;color:var(--amber);">重名待核实示例：${escapeHtml(res.ambiguous_samples.join("、"))}</div>`
      : "";
    openModal(
      "AD 人员批量预匹配飞书 OpenID 完成",
      `
      <div style="line-height:1.8;font-size:13.5px;">
        <div>扫描未绑定飞书的员工数：<strong>${res.scanned_unbound}</strong> 人</div>
        <div>成功唯一匹配并自动绑定飞书 OpenID：<strong style="color:var(--emerald);">${res.matched_count}</strong> 人</div>
        <div>同名无法区分（已开启安全阻断保护）：<strong style="color:var(--amber);">${res.ambiguous_count}</strong> 人</div>
        <div>飞书中暂未找到对应用户：<strong>${res.unmatched_count}</strong> 人</div>
        ${ambHtml}
      </div>
      <div class="modal-footer">
        <button class="btn btn-primary" onclick="closeModal()">确定</button>
      </div>
      `
    );
  } catch (err) {
    showToast(err.message);
  }
};

window.testMfaBotPush = async function () {
  const f = collectMfaForm();
  const testTarget =
    document.getElementById("mfa-test-recipient")?.value.trim() || f.config.default_recipient || "";
  if (!testTarget) {
    showToast("请先在「测试查人并推送动态码」输入框填写要查找的员工真实姓名（如 张三）");
    document.getElementById("mfa-test-recipient")?.focus();
    return;
  }
  showToast(`正在飞书中查找用户「${testTarget}」并一对一私聊推送测试动态码...`);
  try {
    const res = await apiFetch("/api/iam/providers/mcp_mfa/test", {
      method: "POST",
      body: JSON.stringify({
        config: f.config,
        secrets: f.secrets,
        recipient: testTarget,
      }),
    });
    if (res.contact_index) renderMfaContactIndexStats(res.contact_index);
    openModal(
      "飞书应用机器人按姓名一对一推码测试结果",
      `<p style="margin-bottom:10px;">测试目标：<code>${escapeHtml(testTarget)}</code> &nbsp; 状态：${res.success ? '<span class="pill pill-l1">一对一私聊推送成功</span>' : '<span class="pill pill-blocked">查人或推送失败</span>'}</p>
       <pre class="code-block">${escapeHtml(res.message)}</pre>
       <div class="modal-footer"><button class="btn btn-primary" onclick="closeModal()">确定</button></div>`
    );
  } catch (err) {
    showToast(err.message);
  }
};

window.revokeAllMfaSessions = async function () {
  if (!confirm("确定立即清空所有智能体当前的 MFA 已认证会话窗口吗？清空后下次调用需重新输入飞书动态码。")) return;
  try {
    const res = await apiFetch("/api/iam/providers/mcp_mfa/revoke-sessions", { method: "POST" });
    showToast(`已清空 ${res.revoked_count} 个有效 MFA 会话`);
  } catch (err) {
    showToast(err.message);
  }
};

window.openRbacRoleModal = async function (roleCode = null) {
  if (!cachedPermissions.length) {
    cachedPermissions = await apiFetch("/api/rbac/permissions");
  }
  const r = roleCode ? cachedRbacRoles.find((x) => x.role_code === roleCode) : null;
  const isEdit = !!r;
  const selected = new Set(r ? r.permissions || [] : ["dashboard:view", "audits:view"]);

  const permChecks = cachedPermissions
    .map(
      (p) => `<label class="check-card">
        <input type="checkbox" class="rbac-perm-chk" value="${escapeHtml(p.code)}" ${selected.has(p.code) ? "checked" : ""} />
        <div><strong>[${escapeHtml(p.group)}] ${escapeHtml(p.label)}</strong><div class="mono" style="color:var(--text-muted);">${escapeHtml(p.code)}</div></div>
      </label>`
    )
    .join("");

  openModal(
    isEdit ? `配置 RBAC 角色细粒度权限: ${r.name} (${r.role_code})` : "新建企业自定义 RBAC 角色",
    `
    <div class="form-row">
      <div class="form-group">
        <label>角色英文编码（唯一标识）</label>
        <input type="text" id="rb-code" value="${escapeHtml(r?.role_code || "")}" ${isEdit ? "readonly" : ""} placeholder="如 netops_reviewer / dba_auditor" class="mono" />
      </div>
      <div class="form-group">
        <label>角色中文名称</label>
        <input type="text" id="rb-name" value="${escapeHtml(r?.name || "")}" placeholder="如 网络变更复核岗" />
      </div>
    </div>
    <div class="form-group">
      <label>职责说明</label>
      <input type="text" id="rb-desc" value="${escapeHtml(r?.description || "")}" placeholder="描述该岗位角色的三权分立职责边界" />
    </div>
    <div class="form-group">
      <label>勾选授予该角色的细粒度权限项（共 ${cachedPermissions.length} 项权限控制点）</label>
      <div class="check-grid" style="max-height:260px;">${permChecks}</div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitRbacRole(${isEdit ? `'${escapeHtml(r.role_code)}'` : "null"})">保存 RBAC 角色</button>
    </div>
    `,
    true
  );
};

window.submitRbacRole = async function (editCode = null) {
  const permissions = Array.from(document.querySelectorAll(".rbac-perm-chk:checked")).map((el) => el.value);
  const name = document.getElementById("rb-name").value.trim();
  const description = document.getElementById("rb-desc").value.trim();
  try {
    if (editCode) {
      await apiFetch(`/api/rbac/roles/${encodeURIComponent(editCode)}`, {
        method: "PUT",
        body: JSON.stringify({ name, description, permissions }),
      });
      showToast("RBAC 角色权限已更新");
    } else {
      const role_code = document.getElementById("rb-code").value.trim();
      await apiFetch("/api/rbac/roles", {
        method: "POST",
        body: JSON.stringify({ role_code, name, description, permissions }),
      });
      showToast("自定义 RBAC 角色已创建");
    }
    closeModal();
    loadIamCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.removeRbacRole = async function (code) {
  if (!confirm(`确定删除自定义 RBAC 角色 [${code}] 吗？`)) return;
  try {
    await apiFetch(`/api/rbac/roles/${encodeURIComponent(code)}`, { method: "DELETE" });
    showToast("自定义角色已删除");
    loadIamCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.resetUserTotp = async function (id, uname) {
  if (!confirm(`确定重置账号 [${uname}] 的双因子 MFA（飞书动态令牌 / TOTP）绑定吗？`)) return;
  try {
    await apiFetch(`/api/iam/users/${id}/reset-totp`, { method: "POST" });
    showToast(`已重置 [${uname}] 的双因子 MFA 绑定`);
    loadIamCenter();
  } catch (err) {
    showToast(err.message);
  }
};

function _renderRoleOptionsHtml(selectedRole = "operator") {
  const roles = cachedRbacRoles.length
    ? cachedRbacRoles
    : [
        { role_code: "operator", name: "运维操作与初审员" },
        { role_code: "reviewer", name: "四眼复核终审官" },
        { role_code: "auditor", name: "等保合规审计员" },
        { role_code: "admin", name: "系统安全管理员" },
      ];
  return roles
    .map(
      (r) =>
        `<option value="${escapeHtml(r.role_code)}" ${selectedRole === r.role_code ? "selected" : ""}>${escapeHtml(r.role_code)} — ${escapeHtml(r.name)}</option>`
    )
    .join("");
}

window.openCreateUserModal = function () {
  openModal(
    "新建平台本地账号（绑定 RBAC 角色与飞书 MFA）",
    `
    <div class="form-row">
      <div class="form-group"><label>登录用户名</label><input type="text" id="u-name" placeholder="如 reviewer_li / ops_wang" /></div>
      <div class="form-group"><label>显示姓名</label><input type="text" id="u-disp" placeholder="如 李四" /></div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>企业邮箱（可选，辅助飞书重名消歧）</label><input type="text" id="u-mail" placeholder="如 si.li@example.com" /></div>
      <div class="form-group">
        <label>绑定 RBAC 角色（含自定义角色）</label>
        <select id="u-role">${_renderRoleOptionsHtml("operator")}</select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>登录二次认证 (MFA) 方式</label>
        <select id="u-mfa-mode">
          <option value="none">不强制开启（登录后可自行绑定）</option>
          <option value="feishu_bot">飞书机器人按姓名一对一动态令牌（推荐）</option>
        </select>
      </div>
      <div class="form-group">
        <label>关联飞书真实姓名（开启飞书 MFA 时必填）</label>
        <input type="text" id="u-fs-name" placeholder="如 李四" />
      </div>
    </div>
    <div class="form-group"><label>初始登录密码（不少于 6 位）</label><input type="password" id="u-pass" /></div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitCreateUser()">创建账号</button>
    </div>
    `
  );
};

window.submitCreateUser = async function () {
  try {
    await apiFetch("/api/iam/users", {
      method: "POST",
      body: JSON.stringify({
        username: document.getElementById("u-name").value.trim(),
        display_name: document.getElementById("u-disp").value.trim(),
        email: document.getElementById("u-mail").value.trim(),
        role: document.getElementById("u-role").value,
        mfa_mode: document.getElementById("u-mfa-mode").value,
        feishu_target_name: document.getElementById("u-fs-name").value.trim(),
        password: document.getElementById("u-pass").value,
        enabled: true,
      }),
    });
    closeModal();
    showToast("平台本地账号已创建");
    loadIamCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.openEditUserModal = function (id) {
  const u = cachedUsers.find((x) => x.id === id);
  if (!u) return;
  const curMfa = u.mfa_mode || (u.totp_enabled ? "totp" : "none");
  openModal(
    `编辑账号、RBAC 角色与飞书 MFA: ${u.username}`,
    `
    <div class="form-row">
      <div class="form-group"><label>显示姓名</label><input type="text" id="eu-disp" value="${escapeHtml(u.display_name)}" /></div>
      <div class="form-group"><label>企业邮箱（可选，辅助飞书消歧）</label><input type="text" id="eu-mail" value="${escapeHtml(u.email)}" /></div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>绑定 RBAC 角色（含预置与自定义角色）</label>
        <select id="eu-role">${_renderRoleOptionsHtml(u.role)}</select>
      </div>
      <div class="form-group">
        <label>账号状态</label>
        <select id="eu-enabled">
          <option value="true" ${u.enabled ? "selected" : ""}>启用 (允许登录)</option>
          <option value="false" ${!u.enabled ? "selected" : ""}>禁用 (立即吊销会话)</option>
        </select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>登录双因子 (MFA) 模式</label>
        <select id="eu-mfa-mode">
          <option value="none" ${curMfa === "none" ? "selected" : ""}>关闭双因子</option>
          <option value="feishu_bot" ${curMfa === "feishu_bot" ? "selected" : ""}>飞书机器人按姓名一对一动态令牌</option>
          ${u.totp_enabled ? `<option value="totp" ${curMfa === "totp" ? "selected" : ""}>离线 TOTP 验证器（已绑定）</option>` : ""}
        </select>
      </div>
      <div class="form-group">
        <label>关联飞书真实姓名（按此姓名去飞书查找推送动态码）</label>
        <input type="text" id="eu-fs-name" value="${escapeHtml(u.feishu_target_name || "")}" placeholder="如 张三" />
      </div>
    </div>
    ${
      u.auth_source === "local"
        ? `<div class="form-group"><label>重置本地密码（留空则不修改密码）</label><input type="password" id="eu-pass" placeholder="留空保持不变" /></div>`
        : ""
    }
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitEditUser(${u.id}, '${escapeHtml(u.auth_source)}')">保存变更</button>
    </div>
    `
  );
};

window.submitEditUser = async function (id, source) {
  const body = {
    display_name: document.getElementById("eu-disp").value.trim(),
    email: document.getElementById("eu-mail").value.trim(),
    role: document.getElementById("eu-role").value,
    mfa_mode: document.getElementById("eu-mfa-mode").value,
    feishu_target_name: document.getElementById("eu-fs-name").value.trim(),
    enabled: document.getElementById("eu-enabled").value === "true",
  };
  if (source === "local") {
    const pw = document.getElementById("eu-pass").value;
    if (pw) body.password = pw;
  }
  try {
    await apiFetch(`/api/iam/users/${id}`, { method: "PUT", body: JSON.stringify(body) });
    closeModal();
    showToast("用户角色与 MFA 配置已更新");
    loadIamCenter();
    if (currentUser && currentUser.id === id) {
      enterApp();
    }
  } catch (err) {
    showToast(err.message);
  }
};

window.removeIamUser = async function (id) {
  if (!confirm(`确定删除用户 #${id} 吗？`)) return;
  try {
    await apiFetch(`/api/iam/users/${id}`, { method: "DELETE" });
    showToast("用户已删除");
    loadIamCenter();
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- High-Risk Operation Interceptor (Danger Guardrails) -------------------- */
let cachedDangerRules = [];

async function loadDangerGuardrails() {
  try {
    const proto = document.getElementById("dg-proto-filter")?.value || "";
    const qs = proto ? `?protocol=${encodeURIComponent(proto)}` : "";
    const [overview, rules, lmSettings, assets] = await Promise.all([
      apiFetch("/api/guardrails/settings"),
      apiFetch(`/api/guardrails/rules${qs}`),
      apiFetch("/api/lateral-guard/settings"),
      cachedAssets.length ? Promise.resolve(cachedAssets) : apiFetch("/api/assets"),
    ]);
    cachedDangerRules = rules;
    cachedAssets = assets;

    document.getElementById("dg-enabled").checked = !!overview.enabled;
    const cfg = overview.config || {};
    document.getElementById("dg-block-l3").checked = !!cfg.block_all_l3;
    document.getElementById("dg-sql-nowhere").checked = cfg.block_sql_no_where !== false;
    document.getElementById("dg-sql-stacked").checked = cfg.block_sql_stacked !== false;
    document.getElementById("dg-notify-feishu").checked = !!cfg.notify_feishu_on_block;

    const st = overview.stats || {};
    document.getElementById("dg-stat-enabled").textContent = st.enabled_rules ?? 0;
    document.getElementById("dg-stat-builtin").textContent = st.builtin_rules ?? 0;
    document.getElementById("dg-stat-custom").textContent = st.custom_rules ?? 0;
    document.getElementById("dg-stat-hits").textContent = st.total_hits ?? 0;

    // Populate Lateral Movement Guard switch & sub-policies
    const lmCfg = lmSettings.config || {};
    document.getElementById("lm-enabled").checked = !!lmSettings.enabled;
    document.getElementById("lm-unauth-asset").checked = lmCfg.block_unauthorized_asset_targets !== false;
    document.getElementById("lm-jump-cmd").checked = lmCfg.block_jump_commands !== false;
    document.getElementById("lm-priv-ip").checked = lmCfg.block_unregistered_private_ip_targets !== false;
    document.getElementById("lm-scan-sock").checked = lmCfg.block_port_scan_and_raw_socket !== false;
    document.getElementById("lm-db-link").checked = lmCfg.block_db_cross_link !== false;
    document.getElementById("lm-upload-script").checked = lmCfg.inspect_uploaded_scripts !== false;
    document.getElementById("lm-stat-hits").textContent = `累计阻断跳板: ${lmCfg.total_intercepted || 0} 次`;

    const simSel = document.getElementById("lm-sim-asset");
    if (simSel) {
      simSel.innerHTML = assets.length
        ? assets.map((a) => `<option value="${a.id}">#${a.id} ${escapeHtml(a.name)} (${escapeHtml(a.host)})</option>`).join("")
        : `<option value="">请先纳管至少 1 台资产</option>`;
    }

    const canWriteGuard = userHasPerm("guardrails:write") || userHasPerm("iam:manage");
    document.getElementById("btn-save-dg").classList.toggle("hidden", !canWriteGuard);
    document.getElementById("btn-save-lm")?.classList.toggle("hidden", !canWriteGuard);
    document.getElementById("btn-add-danger-rule").classList.toggle("hidden", !canWriteGuard);

    const tbody = document.getElementById("dg-rules-tbody");
    tbody.innerHTML = rules
      .map((r) => {
        const actionBadge =
          r.action === "block"
            ? '<span class="pill pill-blocked">自动拦截</span>'
            : '<span class="pill pill-l3">强制审批</span>';
        const toggleBtn = isAdmin
          ? `<button class="btn btn-secondary btn-sm" onclick="toggleDangerRule(${r.id}, ${!r.enabled})">${r.enabled ? "禁用" : "启用"}</button>`
          : "";
        const delBtn = isAdmin && !r.builtin
          ? `<button class="btn btn-danger btn-sm" onclick="deleteDangerRule(${r.id})">删除</button>`
          : "";
        return `<tr>
          <td><code>${escapeHtml(r.rule_code)}</code> ${r.builtin ? '<span class="pill pill-proto">预置</span>' : '<span class="pill pill-l1">自定义</span>'}</td>
          <td><strong>${escapeHtml(r.name)}</strong><div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(r.reason)}</div></td>
          <td><span class="pill pill-proto">${escapeHtml(r.scope_protocol)}</span></td>
          <td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(r.pattern)}"><code>[${escapeHtml(r.match_type)}] ${escapeHtml(r.pattern)}</code></td>
          <td>${actionBadge}</td>
          <td class="mono">${r.hit_count} 次</td>
          <td>${r.enabled ? '<span class="pill pill-l1">生效中</span>' : '<span class="pill pill-l2">已停用</span>'}</td>
          <td>${toggleBtn} ${delBtn}</td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

window.saveDangerGuardSettings = async function () {
  const enabled = document.getElementById("dg-enabled").checked;
  const config = {
    block_all_l3: document.getElementById("dg-block-l3").checked,
    block_sql_no_where: document.getElementById("dg-sql-nowhere").checked,
    block_sql_stacked: document.getElementById("dg-sql-stacked").checked,
    notify_feishu_on_block: document.getElementById("dg-notify-feishu").checked,
  };
  try {
    await apiFetch("/api/guardrails/settings", {
      method: "PUT",
      body: JSON.stringify({ enabled, config }),
    });
    showToast(`高危操作自动拦截引擎已更新（当前状态：${enabled ? "开启" : "关闭"}）`);
    loadDangerGuardrails();
  } catch (err) {
    showToast(err.message);
  }
};

window.toggleDangerRule = async function (id, enableVal) {
  try {
    await apiFetch(`/api/guardrails/rules/${id}`, {
      method: "PUT",
      body: JSON.stringify({ enabled: enableVal }),
    });
    loadDangerGuardrails();
  } catch (err) {
    showToast(err.message);
  }
};

window.deleteDangerRule = async function (id) {
  if (!confirm(`确定删除自定义高危拦截规则 #${id} 吗？`)) return;
  try {
    await apiFetch(`/api/guardrails/rules/${id}`, { method: "DELETE" });
    showToast("自定义规则已删除");
    loadDangerGuardrails();
  } catch (err) {
    showToast(err.message);
  }
};

window.openCreateDangerRuleModal = function () {
  openModal(
    "新增企业自定义高危操作拦截规则",
    `
    <div class="form-row">
      <div class="form-group"><label>规则唯一编码</label><input type="text" id="dr-code" placeholder="如 CUS-ERP-001" /></div>
      <div class="form-group">
        <label>适用协议范围</label>
        <select id="dr-proto">
          <option value="*">*（全部协议通用）</option>
          <option value="ssh">SSH (Linux / 网络设备)</option>
          <option value="winrm">WinRM (Windows)</option>
          <option value="sql">SQL (MySQL/PG/MSSQL/Oracle)</option>
          <option value="api">REST API (云平台/安全设备)</option>
          <option value="telnet">Telnet</option>
        </select>
      </div>
    </div>
    <div class="form-group"><label>规则名称</label><input type="text" id="dr-name" placeholder="如 禁止重启核心交易中间件服务 / 禁止封禁核心内网网关" /></div>
    <div class="form-row">
      <div class="form-group">
        <label>匹配模式</label>
        <select id="dr-mtype">
          <option value="regex">正则表达式匹配 (Regex，忽略大小写)</option>
          <option value="keyword">子串关键字包含匹配 (Keyword)</option>
        </select>
      </div>
      <div class="form-group">
        <label>命中处置动作</label>
        <select id="dr-action">
          <option value="block">自动硬拦截阻断 (BLOCKED)</option>
          <option value="force_approval">强制升级转入 L3 人工审批</option>
        </select>
      </div>
    </div>
    <div class="form-group"><label>匹配表达式</label><input type="text" id="dr-pattern" placeholder="如 systemctl\\s+(stop|restart)\\s+payment-core" class="mono" /></div>
    <div class="form-group"><label>拦截提示说明</label><input type="text" id="dr-reason" placeholder="返回给智能体与审计日志的阻断说明" /></div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitCreateDangerRule()">保存并立即生效</button>
    </div>
    `
  );
};

window.submitCreateDangerRule = async function () {
  try {
    await apiFetch("/api/guardrails/rules", {
      method: "POST",
      body: JSON.stringify({
        rule_code: document.getElementById("dr-code").value.trim(),
        scope_protocol: document.getElementById("dr-proto").value,
        name: document.getElementById("dr-name").value.trim(),
        match_type: document.getElementById("dr-mtype").value,
        action: document.getElementById("dr-action").value,
        pattern: document.getElementById("dr-pattern").value,
        severity: "critical",
        reason: document.getElementById("dr-reason").value.trim(),
        enabled: true,
      }),
    });
    closeModal();
    showToast("自定义高危拦截规则已生效");
    loadDangerGuardrails();
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- AI-Native Defense, Global Kill-Switch, JIT Grants & Config Diff Snapshots -------------------- */
let globalKillSwitchActive = false;
let cachedConfigSnapshots = [];

function syncTopbarKillSwitchUi(isActive) {
  globalKillSwitchActive = !!isActive;
  const btn = document.getElementById("topbar-killswitch-btn");
  const dot = document.getElementById("topbar-pulse-dot");
  const txt = document.getElementById("topbar-gw-status");
  const pill = document.getElementById("af-kill-pill");

  if (btn) {
    btn.textContent = isActive ? "解除紧急熔断 (恢复智能体通道)" : "一键紧急熔断 (Kill-Switch)";
    btn.className = isActive ? "btn btn-success btn-sm" : "btn btn-danger btn-sm";
  }
  if (dot) {
    dot.style.background = isActive ? "var(--danger)" : "var(--emerald)";
  }
  if (txt) {
    txt.textContent = isActive ? "KILL-SWITCH LOCKDOWN (外部智能体已暂停)" : "MCP GATEWAY ONLINE";
    txt.style.color = isActive ? "var(--danger)" : "";
  }
  if (pill) {
    pill.textContent = isActive ? "紧急熔断冻结中" : "正常放行态";
    pill.className = isActive ? "pill pill-blocked" : "pill pill-l1";
  }
}

window.toggleGlobalKillSwitch = async function () {
  const target = !globalKillSwitchActive;
  const confirmMsg = target
    ? "确认立即激活【全局紧急熔断 (Kill-Switch)】？\n激活后所有外部智能体的 /mcp 与 /llm/v1 调用将立即被阻断（503），直至您手动解除。"
    : "确认解除全局紧急熔断，恢复外部智能体正常接入？";
  if (!confirm(confirmMsg)) return;
  try {
    const res = await apiFetch("/api/ai-defense/kill-switch", {
      method: "POST",
      body: JSON.stringify({ active: target, reason: target ? "控制台顶部栏人工触发紧急熔断" : "控制台人工解除紧急熔断" }),
    });
    syncTopbarKillSwitchUi(res.panic_kill_switch);
    showToast(res.panic_kill_switch ? "已激活全局紧急熔断，外部智能体通道已暂停！" : "已解除紧急熔断，网关恢复正常服务");
    if (!document.getElementById("tab-dashboard").classList.contains("hidden")) loadDashboard(true);
  } catch (err) {
    showToast(err.message);
  }
};

function populateAiDefenseForm(defRes) {
  if (!defRes) return;
  const cfg = defRes.config || {};
  syncTopbarKillSwitchUi(!!cfg.panic_kill_switch);
  const fwEl = document.getElementById("af-prompt-fw");
  if (!fwEl) return;
  fwEl.checked = cfg.prompt_firewall_enabled !== false;
  document.getElementById("af-indirect-clean").checked = cfg.sanitize_indirect_output !== false;
  document.getElementById("af-honeypot-freeze").checked = cfg.auto_freeze_on_honeypot !== false;
  document.getElementById("af-auto-breaker").checked = cfg.auto_breaker_enabled !== false;
  document.getElementById("af-breaker-thresh").value = cfg.auto_breaker_threshold || 6;
  document.getElementById("af-win-enabled").checked = !!cfg.change_window_enabled;
  document.getElementById("af-win-start").value = cfg.change_window_start_utc || "16:00";
  document.getElementById("af-win-end").value = cfg.change_window_end_utc || "22:00";
  document.getElementById("af-llm-url").value = cfg.llm_proxy_upstream_url || "https://api.openai.com/v1";
  document.getElementById("af-llm-key").value = "";
  document.getElementById("af-llm-key-hint").textContent = defRes.secret_summary?.has_llm_upstream_api_key ? "（已加密托管）" : "";
  document.getElementById("af-syslog-enabled").checked = !!cfg.syslog_enabled;
  document.getElementById("af-syslog-host").value = cfg.syslog_host || "siem.example.com";
  document.getElementById("af-syslog-port").value = cfg.syslog_port || 514;
  document.getElementById("af-syslog-proto").value = cfg.syslog_proto || "udp";
}

window.loadAiDefenseCenter = async function () {
  try {
    if (!cachedAssets.length) {
      cachedAssets = await apiFetch("/api/assets").catch(() => []);
    }
    await Promise.all([loadJitGrants(), loadConfigSnapshots()]);
  } catch (err) {
    showToast(err.message);
  }
};

window.saveAiDefenseForm = async function () {
  try {
    const secrets = {};
    const newKey = document.getElementById("af-llm-key").value.trim();
    if (newKey) secrets.llm_upstream_api_key = newKey;
    const res = await apiFetch("/api/ai-defense/settings", {
      method: "PUT",
      body: JSON.stringify({
        config: {
          prompt_firewall_enabled: document.getElementById("af-prompt-fw").checked,
          sanitize_indirect_output: document.getElementById("af-indirect-clean").checked,
          auto_freeze_on_honeypot: document.getElementById("af-honeypot-freeze").checked,
          auto_breaker_enabled: document.getElementById("af-auto-breaker").checked,
          auto_breaker_threshold: Number(document.getElementById("af-breaker-thresh").value) || 6,
          change_window_enabled: document.getElementById("af-win-enabled").checked,
          change_window_start_utc: document.getElementById("af-win-start").value.trim() || "16:00",
          change_window_end_utc: document.getElementById("af-win-end").value.trim() || "22:00",
          llm_proxy_upstream_url: document.getElementById("af-llm-url").value.trim() || "https://api.openai.com/v1",
          syslog_enabled: document.getElementById("af-syslog-enabled").checked,
          syslog_host: document.getElementById("af-syslog-host").value.trim(),
          syslog_port: Number(document.getElementById("af-syslog-port").value) || 514,
          syslog_proto: document.getElementById("af-syslog-proto").value,
        },
        secrets,
      }),
    });
    document.getElementById("af-llm-key").value = "";
    document.getElementById("af-llm-key-hint").textContent = res.secret_summary?.has_llm_upstream_api_key ? "（已加密托管）" : "";
    const sysLmChk = document.getElementById("sys-lm-enabled");
    if (sysLmChk) {
      await apiFetch("/api/lateral-guard/settings", {
        method: "PUT",
        body: JSON.stringify({ enabled: sysLmChk.checked, config: {} }),
      });
    }
    showToast("AI 原生防御、横向移动拦截与 /llm/v1 代理网关策略已保存生效");
  } catch (err) {
    showToast(err.message);
  }
};

window.loadJitGrants = async function () {
  try {
    const grants = await apiFetch("/api/jit-grants");
    const activeCnt = grants.filter((g) => g.status === "active").length;
    const badge = document.getElementById("jit-count-badge");
    if (badge) badge.textContent = `生效中: ${activeCnt} / 历史共 ${grants.length} 笔`;

    const tbody = document.getElementById("jit-grants-tbody");
    if (!grants.length) {
      tbody.innerHTML = `<tr><td colspan="10" style="text-align:center;color:var(--text-muted);">暂无 JIT 限时动态提权记录</td></tr>`;
      return;
    }
    tbody.innerHTML = grants
      .map((g) => {
        const assetText = (g.asset_ids || []).includes("*")
          ? "全部纳管资产 (*)"
          : (g.asset_ids || []).map((id) => `#${id}`).join(", ");
        const stPill =
          g.status === "active"
            ? `<span class="pill pill-l1">生效中</span>`
            : g.status === "revoked"
            ? `<span class="pill pill-blocked">已提前回收</span>`
            : `<span class="pill pill-l2">已到期失效</span>`;
        const remText =
          g.status === "active" && g.remaining_seconds
            ? ` (剩 ${Math.ceil(g.remaining_seconds / 60)} 分钟)`
            : "";
        return `<tr>
          <td class="mono">#${g.id} · <strong>${escapeHtml(g.ticket_no)}</strong></td>
          <td><code>${escapeHtml(g.grantee_type)}:${escapeHtml(g.grantee_ident)}</code></td>
          <td class="mono">${escapeHtml(assetText)}</td>
          <td>${riskPill(g.elevated_risk_level)}</td>
          <td>${g.bypass_change_window ? '<span class="pill pill-l3">豁免时间窗</span>' : "-"}</td>
          <td>${escapeHtml(g.reason)}</td>
          <td>${escapeHtml(g.granted_by)}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(g.expires_at)}${escapeHtml(remText)}</td>
          <td>${stPill}</td>
          <td>${
            g.status === "active"
              ? `<button class="btn btn-danger btn-sm" onclick="revokeJitNow(${g.id})">提前回收</button>`
              : "-"
          }</td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
};

window.openCreateJitModal = async function () {
  if (!cachedAssets.length) {
    cachedAssets = await apiFetch("/api/assets").catch(() => []);
  }
  const assetCheckboxes = cachedAssets
    .map(
      (a) => `<label style="display:inline-flex;align-items:center;gap:5px;margin-right:10px;font-size:12.5px;cursor:pointer;">
        <input type="checkbox" class="jit-asset-chk" value="${a.id}" /> #${a.id} ${escapeHtml(a.name)}
      </label>`
    )
    .join("");

  openModal(
    "签发 JIT 限时动态提权工单（到期自动回收权限）",
    `
    <div class="form-row">
      <div class="form-group">
        <label>关联变更/抢修工单号（留空自动生成）</label>
        <input type="text" id="jit-ticket" placeholder="如 INC-20261203-01" class="mono" />
      </div>
      <div class="form-group">
        <label>授权对象类型</label>
        <select id="jit-gtype">
          <option value="user">企业目录员工账号 (AD / 自建 Username)</option>
          <option value="agent">对外智能体 ID (Agent ID)</option>
        </select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>被授权员工账号 或 智能体数字 ID</label>
        <input type="text" id="jit-ident" placeholder="如 liming 或 1" />
      </div>
      <div class="form-group">
        <label>临时提权风险上限与有效时长（分钟）</label>
        <div style="display:flex;gap:8px;">
          <select id="jit-risk" style="flex:1;">
            <option value="L2">L2 — 允许探测与文件读取</option>
            <option value="L3">L3 — 允许生产变更（仍受四眼审批保护）</option>
            <option value="L1">L1 — 仅临时开放只读资产</option>
          </select>
          <input type="number" id="jit-mins" value="30" min="1" max="1440" style="width:110px;" />
        </div>
      </div>
    </div>
    <div class="form-group">
      <label>临时放行目标资产（不勾选默认放行全部资产 *）</label>
      <div style="background:var(--bg-hover);padding:8px 10px;border-radius:var(--radius-sm);max-height:110px;overflow:auto;">
        ${assetCheckboxes || '<span style="color:var(--text-muted);font-size:12px;">全部资产 (*)</span>'}
      </div>
    </div>
    <div class="form-group">
      <label style="display:flex;align-items:center;gap:7px;cursor:pointer;">
        <input type="checkbox" id="jit-bypass-win" checked /> 同时豁免「生产变更维护时间窗」限制（适用于非窗口期紧急故障抢修）
      </label>
    </div>
    <div class="form-group">
      <label>签发提权原因说明（记入等保 2.0 哈希链审计）</label>
      <input type="text" id="jit-reason" placeholder="如 核心数据库慢查询紧急排障临时授权 30 分钟" />
    </div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitCreateJitGrant()">立即签发限时授权</button>
    </div>
    `
  );
};

window.submitCreateJitGrant = async function () {
  const checkedIds = Array.from(document.querySelectorAll(".jit-asset-chk:checked")).map((el) => Number(el.value));
  try {
    await apiFetch("/api/jit-grants", {
      method: "POST",
      body: JSON.stringify({
        ticket_no: document.getElementById("jit-ticket").value.trim(),
        grantee_type: document.getElementById("jit-gtype").value,
        grantee_ident: document.getElementById("jit-ident").value.trim(),
        asset_ids: checkedIds.length ? checkedIds : ["*"],
        elevated_risk_level: document.getElementById("jit-risk").value,
        duration_minutes: Number(document.getElementById("jit-mins").value) || 30,
        bypass_change_window: document.getElementById("jit-bypass-win").checked,
        reason: document.getElementById("jit-reason").value.trim(),
      }),
    });
    closeModal();
    showToast("JIT 限时动态授权已签发生效");
    loadJitGrants();
  } catch (err) {
    showToast(err.message);
  }
};

window.revokeJitNow = async function (id) {
  if (!confirm(`确认立即提前回收 JIT 临时授权 #${id}？回收后该员工/智能体的临时权限将秒级失效。`)) return;
  try {
    await apiFetch(`/api/jit-grants/${id}/revoke`, { method: "POST" });
    showToast(`JIT 授权 #${id} 已提前回收`);
    loadJitGrants();
  } catch (err) {
    showToast(err.message);
  }
};

window.loadConfigSnapshots = async function () {
  try {
    cachedConfigSnapshots = await apiFetch("/api/config-snapshots");
    const tbody = document.getElementById("config-snapshots-tbody");
    if (!tbody) return;
    if (!cachedConfigSnapshots.length) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);">暂无文件变更前后快照记录（智能体通过受控文件上传修改配置时自动生成 Unified Diff）</td></tr>`;
      return;
    }
    tbody.innerHTML = cachedConfigSnapshots
      .map(
        (s) => `<tr>
          <td class="mono">#${s.id}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(s.created_at)}</td>
          <td><strong>${escapeHtml(s.asset_name)}</strong> (#${s.asset_id})</td>
          <td class="mono">${escapeHtml(s.target_path)}</td>
          <td class="mono">${s.approval_id ? `工单 #${s.approval_id}` : "-"} ${s.session_id ? `· ${escapeHtml(s.session_id.slice(0, 12))}` : ""}</td>
          <td class="mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml((s.unified_diff || "").slice(0, 90))}</td>
          <td><button class="btn btn-secondary btn-sm" onclick="inspectSnapshotDiff(${s.id})">查看 Diff 对比</button></td>
        </tr>`
      )
      .join("");
  } catch (err) {
    showToast(err.message);
  }
};

window.inspectSnapshotDiff = function (id) {
  const s = cachedConfigSnapshots.find((x) => x.id === id);
  if (!s) return;
  openModal(
    `配置文件变更前后 Unified Diff 快照 #${s.id} — ${s.asset_name}`,
    `
    <div style="font-size:12.5px;color:var(--text-muted);margin-bottom:10px;">
      目标路径：<code class="mono">${escapeHtml(s.target_path)}</code> · 采集时间：<span class="mono">${escapeHtml(s.created_at)}</span>
    </div>
    <div class="form-group">
      <label>Unified Diff 变更行级对比</label>
      <pre class="mono" style="background:var(--bg-main);border:1px solid var(--border);padding:12px;border-radius:var(--radius-sm);max-height:260px;overflow:auto;font-size:12px;white-space:pre-wrap;">${escapeHtml(s.unified_diff || "(无差异)")}</pre>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>变更前原始基线备份 (可用于一键回滚恢复)</label>
        <textarea readonly rows="7" class="mono" style="font-size:12px;">${escapeHtml(s.before_content || "(新创建文件，无旧基线)")}</textarea>
      </div>
      <div class="form-group">
        <label>变更后写入内容</label>
        <textarea readonly rows="7" class="mono" style="font-size:12px;">${escapeHtml(s.after_content || "")}</textarea>
      </div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-primary" onclick="closeModal()">关闭</button>
    </div>
    `,
    true
  );
};

/* -------------------- Unified System Configuration Center (系统配置中心) -------------------- */
let currentSettingsSubtab = ["general", "identity", "theme", "about"].includes(localStorage.getItem("bastion_settings_subtab"))
  ? localStorage.getItem("bastion_settings_subtab")
  : "general";

window.openSettingsSubtab = function (subtab) {
  currentSettingsSubtab = subtab || "general";
  localStorage.setItem("bastion_settings_subtab", currentSettingsSubtab);
  if (document.getElementById("tab-settings")?.classList.contains("hidden")) {
    switchTabProgrammatically("settings");
  }
  document.querySelectorAll(".settings-tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.subtab === currentSettingsSubtab);
  });
  document.querySelectorAll(".settings-subpane").forEach((pane) => {
    pane.classList.toggle("hidden", pane.id !== `settings-pane-${currentSettingsSubtab}`);
  });
  applyTheme(currentTheme);
};

window.loadSettingsCenter = async function () {
  try {
    const canIam = userHasPerm("iam:manage");
    document.getElementById("subtab-btn-identity")?.classList.toggle("hidden", !canIam);
    if (!canIam && currentSettingsSubtab === "identity") {
      currentSettingsSubtab = "theme";
    }

    document.querySelectorAll(".settings-tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.subtab === currentSettingsSubtab);
    });
    document.querySelectorAll(".settings-subpane").forEach((pane) => {
      pane.classList.toggle("hidden", pane.id !== `settings-pane-${currentSettingsSubtab}`);
    });
    applyTheme(currentTheme);

    const tasks = [
      apiFetch("/api/security/policies"),
      apiFetch("/api/ai-defense/settings"),
      apiFetch("/api/lateral-guard/settings"),
      apiFetch("/api/system/about"),
    ];
    if (canIam) {
      tasks.push(apiFetch("/api/iam/providers"));
    }

    const [secPol, aiDef, lmSet, aboutInfo, prov] = await Promise.all(tasks);

    // 1. General security policies + AI defense + Lateral Guard toggle
    if (secPol) {
      document.getElementById("sys-pol-four-eyes").checked = !!secPol.four_eyes_enabled;
      document.getElementById("sys-pol-totp").checked = !!secPol.enforce_console_totp;
      document.getElementById("sys-pol-retention").value = secPol.audit_retention_days || 180;
    }
    if (lmSet && document.getElementById("sys-lm-enabled")) {
      document.getElementById("sys-lm-enabled").checked = !!lmSet.enabled;
    }
    populateAiDefenseForm(aiDef);

    // 2. Identity sources (AD / Feishu / MCP MFA Bot)
    if (prov) {
      populateIdentityProviderForms(prov);
    }

    // 3. About & Release Notes
    renderSystemAbout(aboutInfo);
  } catch (err) {
    showToast(err.message);
  }
};

window.saveSystemSecurityPolicyForm = async function () {
  try {
    const res = await apiFetch("/api/security/policies", {
      method: "PUT",
      body: JSON.stringify({
        four_eyes_enabled: document.getElementById("sys-pol-four-eyes").checked,
        enforce_console_totp: document.getElementById("sys-pol-totp").checked,
        audit_retention_days: Number(document.getElementById("sys-pol-retention").value) || 180,
      }),
    });
    const apprChk = document.getElementById("pol-four-eyes");
    if (apprChk) apprChk.checked = !!res.four_eyes_enabled;
    showToast("平台安全合规基线与留存策略已保存生效");
  } catch (err) {
    showToast(err.message);
  }
};

function renderSystemAbout(info) {
  if (!info) return;
  const tagEl = document.getElementById("about-version-tag");
  if (tagEl) tagEl.textContent = info.tag || "v1.1.0";
  const descEl = document.getElementById("about-desc");
  if (descEl) descEl.textContent = info.description || "";

  const metaBox = document.getElementById("about-meta-cards");
  if (metaBox) {
    const ep = info.endpoints || {};
    const sec = info.security_summary || {};
    metaBox.innerHTML = `
      <div class="stat-card">
        <span class="stat-label">当前系统版本</span>
        <div class="stat-value" style="font-size:21px;color:var(--primary);">${escapeHtml(info.tag || "v1.1.0")}</div>
        <div class="stat-sub">语义化版本规范 vX.Y.Z</div>
      </div>
      <div class="stat-card">
        <span class="stat-label">多协议连接引擎</span>
        <div class="stat-value" style="font-size:21px;">${(info.protocols || []).length} 大协议</div>
        <div class="stat-sub">SSH · WinRM · SQL · API · Telnet</div>
      </div>
      <div class="stat-card">
        <span class="stat-label">标准接入端点</span>
        <div class="stat-value mono" style="font-size:15px;margin-top:11px;">${escapeHtml(ep.mcp_streamable_http || "/mcp")} · ${escapeHtml(ep.llm_transparent_proxy || "/llm/v1")}</div>
        <div class="stat-sub">支持 Streamable HTTP / SSE / LLM 代理</div>
      </div>
      <div class="stat-card">
        <span class="stat-label">等保 2.0 审计合规</span>
        <div class="stat-value" style="font-size:21px;color:var(--emerald);">WORM 激活</div>
        <div class="stat-sub">留存期 ≥ ${sec.audit_retention_days || 180} 天 · 四眼复核: ${sec.four_eyes_enabled ? "开启" : "关闭"}</div>
      </div>
    `;
  }

  const relBox = document.getElementById("about-releases-container");
  if (relBox) {
    relBox.innerHTML = (info.release_notes || [])
      .map(
        (r) => `
        <div class="release-card">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <div>
              <span class="pill pill-proto mono" style="margin-right:8px;">${escapeHtml(r.version)}</span>
              <strong>${escapeHtml(r.title)}</strong>
            </div>
            <span class="mono" style="font-size:12px;color:var(--text-muted);">${escapeHtml(r.type)} · ${escapeHtml(r.date)}</span>
          </div>
          <ul>
            ${(r.highlights || []).map((h) => `<li>${escapeHtml(h)}</li>`).join("")}
          </ul>
        </div>
      `
      )
      .join("");
  }
}

window.saveLateralGuardSettings = async function () {
  try {
    const enabled = document.getElementById("lm-enabled").checked;
    const res = await apiFetch("/api/lateral-guard/settings", {
      method: "PUT",
      body: JSON.stringify({
        enabled,
        config: {
          block_unauthorized_asset_targets: document.getElementById("lm-unauth-asset").checked,
          block_jump_commands: document.getElementById("lm-jump-cmd").checked,
          block_unregistered_private_ip_targets: document.getElementById("lm-priv-ip").checked,
          block_port_scan_and_raw_socket: document.getElementById("lm-scan-sock").checked,
          block_db_cross_link: document.getElementById("lm-db-link").checked,
          inspect_uploaded_scripts: document.getElementById("lm-upload-script").checked,
        },
      }),
    });
    const sysLmChk = document.getElementById("sys-lm-enabled");
    if (sysLmChk) sysLmChk.checked = !!res.enabled;
    showToast(`智能体跳板横向移动拦截已${res.enabled ? "开启" : "关闭"}并保存子策略`);
    loadDangerGuardrails();
  } catch (err) {
    showToast(err.message);
  }
};

window.runLateralGuardSim = async function () {
  const aid = Number(document.getElementById("lm-sim-asset")?.value || 0);
  if (!aid) {
    showToast("请先选择一台源跳板资产");
    return;
  }
  const box = document.getElementById("lm-sim-result");
  try {
    const res = await apiFetch("/api/lateral-guard/simulate", {
      method: "POST",
      body: JSON.stringify({
        source_asset_id: aid,
        operator_user: document.getElementById("lm-sim-user")?.value.trim() || "",
        command: document.getElementById("lm-sim-cmd")?.value || "",
      }),
    });
    box.innerHTML = res.blocked
      ? `<span class="pill pill-blocked">拦截 [${escapeHtml(res.rule_code)}]</span> &nbsp; <strong>${escapeHtml(res.vector)}</strong>：<span>${escapeHtml(res.reason)}</span>`
      : `<span class="pill pill-l1">允许通过</span> &nbsp; <span>${escapeHtml(res.reason)}</span>`;
    box.classList.remove("hidden");
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- v1.3.0: Dual-Role Login & Employee Self-Service Portal -------------------- */
let currentPortalUser = null;
let cachedPortalGrants = null;
let cachedPortalTokens = [];

async function portalFetch(path, options = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
  if (portalToken) {
    headers["Authorization"] = `Bearer ${portalToken}`;
  }
  const resp = await fetch(path, Object.assign({}, options, { headers }));
  if (resp.status === 401 && !path.startsWith("/api/portal/auth/")) {
    logoutPortal(false);
    throw new Error("员工工作台会话已过期，请重新登录");
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || `请求失败 (${resp.status})`);
  }
  return data;
}

window.switchLoginRole = function (role) {
  const isPortal = role !== "console";
  document.getElementById("role-tab-portal")?.classList.toggle("active", isPortal);
  document.getElementById("role-tab-console")?.classList.toggle("active", !isPortal);
  document.getElementById("portal-login-box")?.classList.toggle("hidden", !isPortal);
  document.getElementById("console-login-box")?.classList.toggle("hidden", isPortal);
  const subEl = document.getElementById("login-role-subtitle");
  if (subEl) {
    subEl.textContent = isPortal
      ? "AI 时代的运维堡垒机 · 普通用户（员工）个人自助工作台"
      : "AI 时代的运维堡垒机 · 平台管理员本地管控台登录";
  }
};

window.onPortalLoginModeChange = function () {
  const mode = document.getElementById("portal-login-mode")?.value || "auto";
  const isOtp = mode === "feishu_otp";
  document.getElementById("portal-pass-group")?.classList.toggle("hidden", isOtp);
  document.getElementById("portal-otp-group")?.classList.toggle("hidden", !isOtp);
};

window.sendPortalFeishuOtp = async function () {
  const ident = document.getElementById("portal-login-user")?.value.trim() || "";
  const errEl = document.getElementById("portal-login-error");
  errEl?.classList.add("hidden");
  if (!ident) {
    if (errEl) {
      errEl.textContent = "请先输入您的员工真实姓名、AD 域账号或企业邮箱";
      errEl.classList.remove("hidden");
    }
    return;
  }
  const btn = document.getElementById("portal-send-otp-btn");
  if (btn) btn.disabled = true;
  try {
    const res = await portalFetch("/api/portal/auth/feishu-send-code", {
      method: "POST",
      body: JSON.stringify({ identifier: ident }),
    });
    showToast(res.message || "飞书 6 位动态验证码已发送");
    document.getElementById("portal-login-otp")?.focus();
  } catch (err) {
    if (errEl) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  } finally {
    if (btn) btn.disabled = false;
  }
};

document.getElementById("portal-login-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("portal-login-error");
  errEl?.classList.add("hidden");
  try {
    const login_mode = document.getElementById("portal-login-mode").value;
    const username = document.getElementById("portal-login-user").value.trim();
    const password = document.getElementById("portal-login-pass").value;
    const otp_code = document.getElementById("portal-login-otp").value.trim();
    const res = await portalFetch("/api/portal/auth/login", {
      method: "POST",
      body: JSON.stringify({ login_mode, username, password, otp_code }),
    });
    portalToken = res.access_token;
    localStorage.setItem("bastion_portal_jwt", portalToken);
    document.getElementById("portal-login-pass").value = "";
    document.getElementById("portal-login-otp").value = "";
    await enterPortal();
  } catch (err) {
    if (errEl) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  }
});

window.logoutPortal = function (notifyServer = false) {
  if (notifyServer && portalToken) {
    fetch("/api/portal/auth/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${portalToken}` },
    }).catch(() => {});
  }
  portalToken = "";
  currentPortalUser = null;
  cachedPortalGrants = null;
  cachedPortalTokens = [];
  localStorage.removeItem("bastion_portal_jwt");
  document.getElementById("portal-view")?.classList.add("hidden");
  document.getElementById("app-view")?.classList.add("hidden");
  document.getElementById("login-view")?.classList.remove("hidden");
  window.switchLoginRole("portal");
};

let currentPortalAssetCat = "all";
let cachedPortalLogs = [];

window.switchPortalTab = function (ptab) {
  const validPtab = ["systems", "tokens", "logs"].includes(ptab) ? ptab : "systems";
  localStorage.setItem("bastion_portal_tab", validPtab);
  document.querySelectorAll(".portal-subtab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.ptab === validPtab);
  });
  document.querySelectorAll(".portal-pane").forEach((p) => p.classList.add("hidden"));
  document.getElementById(`pt-pane-${validPtab}`)?.classList.remove("hidden");
  if (validPtab === "logs") {
    loadPortalMyLogs();
  }
};

window.setPortalAssetCategoryFilter = function (cat) {
  currentPortalAssetCat = cat || "all";
  document.querySelectorAll("#pt-asset-cat-pills .asset-group-pill").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.pcat === currentPortalAssetCat);
  });
  filterPortalAssets();
};

window.filterPortalAssets = function () {
  const cat = currentPortalAssetCat || "all";
  const secSys = document.getElementById("pt-sec-system");
  const secMcp = document.getElementById("pt-sec-mcp");
  const secInfra = document.getElementById("pt-sec-infra");
  if (secSys) secSys.classList.toggle("hidden", cat !== "all" && cat !== "system");
  if (secMcp) secMcp.classList.toggle("hidden", cat !== "all" && cat !== "mcp");
  if (secInfra) secInfra.classList.toggle("hidden", cat !== "all" && cat !== "database" && cat !== "device");
  renderPortalBusinessSystems();
  renderPortalMcpServers();
  renderPortalAssetsTable();
};

async function enterPortal() {
  try {
    currentPortalUser = await portalFetch("/api/portal/me");
  } catch (_e) {
    return;
  }
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("portal-view").classList.remove("hidden");
  await loadPortalDashboard();
  const savedPortalTab = localStorage.getItem("bastion_portal_tab") || "systems";
  if (savedPortalTab && savedPortalTab !== "systems") {
    switchPortalTab(savedPortalTab);
  }
}

window.loadPortalDashboard = async function () {
  try {
    const [grants, tokens] = await Promise.all([
      portalFetch("/api/portal/my-grants"),
      portalFetch("/api/portal/tokens"),
    ]);
    cachedPortalGrants = grants;
    cachedPortalTokens = tokens;
    currentPortalUser = grants.user || currentPortalUser;

    const u = currentPortalUser || {};
    document.getElementById("pt-user-title").textContent = `${u.display_name || u.username} (${u.username})`;
    document.getElementById("pt-user-source").textContent = `身份源: ${String(u.identity_source || "manual").toUpperCase()}`;
    const riskVal = u.effective_max_risk_level || u.max_risk_level || "L1";
    const riskEl = document.getElementById("pt-user-risk");
    riskEl.textContent = `获批最高等级: ${riskVal}`;
    riskEl.className = `pill pill-${String(riskVal).toLowerCase()}`;

    const verifyMap = {
      none: "调用核验: 免密信任个人专属令牌",
      ad_password: "调用核验: 实时核验 AD 口令",
      feishu_otp: "调用核验: 飞书动态码本人确认",
    };
    document.getElementById("pt-user-verify").textContent = verifyMap[u.verify_mode] || verifyMap.none;

    const deptStr = u.dept_full_path || u.department || "未分配部门";
    const inhStr = (u.inherited_depts || []).length ? ` · 继承部门权限: ${(u.inherited_depts || []).join("/")}` : "";
    document.getElementById("pt-user-meta").textContent = `组织架构：${deptStr} · 企业邮箱：${u.email || "-"}${inhStr}`;

    const s = grants.summary || {};
    const sysEl = document.getElementById("pt-kpi-systems");
    if (sysEl) sysEl.textContent = s.business_systems_count ?? 0;
    document.getElementById("pt-kpi-assets").textContent = s.total_unified_assets_count ?? s.assets_count ?? 0;
    document.getElementById("pt-kpi-jit-sub").textContent = `MCP 服务: ${s.mcp_servers_count ?? 0} · 数据库: ${s.databases_count ?? 0} · 设备: ${s.devices_count ?? 0}`;
    document.getElementById("pt-kpi-tools").textContent = s.mcp_tools_count ?? 0;
    document.getElementById("pt-kpi-skills").textContent = s.skills_count ?? 0;
    document.getElementById("pt-kpi-tokens").textContent = tokens.length;
    document.getElementById("pt-kpi-tokens-sub").textContent = `个人自助签发配额上限: ${s.max_personal_tokens ?? 10} 个`;

    renderPortalBusinessSystems();
    renderPortalMcpServers();
    renderPortalAssetsTable();
    renderPortalTokensTable();
    filterPortalAssets();
  } catch (err) {
    showToast(err.message);
  }
};

function _portalGrantSourcePill(gType, inheritedDepts, jitTicket, jitExpires) {
  if (gType === "permanent") {
    return '<span class="pill pill-l1">个人授权</span>';
  }
  if (gType === "department_inherited") {
    return `<span class="pill pill-proto">部门继承 (${escapeHtml((inheritedDepts || []).join("/") || "所属部门")})</span>`;
  }
  return `<span class="pill pill-l2">JIT 临时授权 (${escapeHtml(jitTicket || "")} 至 ${escapeHtml(jitExpires || "")})</span>`;
}

function _portalBoundTokensPills(assetId, mcpSlug) {
  const explicit = mcpSlug
    ? cachedPortalGrants?.mcp_token_bindings?.[mcpSlug] || []
    : cachedPortalGrants?.asset_token_bindings?.[String(assetId)] || [];
  const inherited = cachedPortalGrants?.all_scope_tokens || [];
  const combined = [...explicit];
  inherited.forEach((t) => {
    if (!combined.some((x) => x.id === t.id)) combined.push(t);
  });
  if (!combined.length) {
    return '<span style="font-size:11px;color:var(--text-muted);">暂未绑定个人令牌</span>';
  }
  return combined
    .slice(0, 3)
    .map((t) => {
      const icon = t.principal_type === "human" ? "👤" : "🤖";
      return `<span class="pill ${t.enabled ? "pill-l1" : "pill-blocked"}" style="font-size:10.5px;">${icon} ${escapeHtml(t.name)}</span>`;
    })
    .join(" ") + (combined.length > 3 ? ` <span class="org-count-pill">+${combined.length - 3}</span>` : "");
}

function renderPortalBusinessSystems() {
  const grid = document.getElementById("pt-systems-grid");
  if (!grid) return;
  const kw = (document.getElementById("pt-asset-search")?.value || "").trim().toLowerCase();
  const systems = (cachedPortalGrants?.authorized_business_systems || []).filter((sys) => {
    if (!kw) return true;
    return [sys.name, sys.system_type, sys.portal_url, sys.description, sys.zone].some((v) =>
      String(v || "").toLowerCase().includes(kw)
    );
  });
  if (!systems.length) {
    grid.innerHTML = `
      <div style="grid-column:1 / -1;text-align:center;color:var(--text-muted);padding:24px;border:1px dashed var(--border);border-radius:var(--radius-sm);">
        ${kw ? "没有匹配的个人业务系统。" : "当前暂无分配给您的企业业务系统。请联系管理员在「组织架构与人员授权」中为您或所属部门开通对应业务系统访问权限。"}
      </div>
    `;
    return;
  }

  grid.innerHTML = systems
    .map((sys) => {
      const targetUrl = sys.portal_url || `https://${sys.host}`;
      const typeTag = sys.system_type || sys.category || "业务系统";
      const apiBadge = sys.api_enabled
        ? '<span class="pill pill-l1" style="font-size:10.5px;">支持 MCP API 接入</span>'
        : '<span class="pill pill-proto" style="font-size:10.5px;">Web 门户系统</span>';
      return `
        <div class="biz-sys-card">
          <div>
            <div class="biz-sys-card-header">
              <div>
                <div class="biz-sys-card-title">${escapeHtml(sys.name)}</div>
                <div style="display:flex;gap:5px;flex-wrap:wrap;margin-top:4px;">
                  <span class="pill pill-proto" style="font-size:10.5px;">${escapeHtml(typeTag)}</span>
                  ${apiBadge}
                  ${_portalGrantSourcePill(sys.grant_type, sys.inherited_depts, sys.jit_ticket, sys.jit_expires_at)}
                </div>
              </div>
            </div>
            <div style="font-size:12.5px;color:var(--text-muted);margin-top:10px;line-height:1.5;">
              ${escapeHtml(sys.description || "管理员授权您访问的企业内部业务系统")}
            </div>
            <div class="mono" style="font-size:11.5px;color:var(--text-muted);margin-top:6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
              ${escapeHtml(targetUrl)}
            </div>
            ${
              sys.api_enabled
                ? `<div style="margin-top:8px;display:flex;gap:4px;flex-wrap:wrap;align-items:center;">${_portalBoundTokensPills(sys.id, null)}</div>`
                : ""
            }
          </div>
          <div class="biz-sys-card-footer">
            <a href="${escapeHtml(targetUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm" style="text-decoration:none;">
              进入业务系统 ↗
            </a>
            ${
              sys.api_enabled
                ? `<button type="button" class="btn btn-secondary btn-sm" onclick="openCreatePersonalTokenModal({assetId: ${sys.id}, suggestedName: '${escapeHtml(sys.name)}专属令牌'})">⚡ 签发 1:1 令牌</button>`
                : `<span class="mono" style="font-size:11px;color:var(--text-muted);">安全域: ${escapeHtml(sys.zone)}</span>`
            }
          </div>
        </div>
      `;
    })
    .join("");
}

function renderPortalMcpServers() {
  const grid = document.getElementById("pt-mcp-servers-grid");
  if (!grid) return;
  const kw = (document.getElementById("pt-asset-search")?.value || "").trim().toLowerCase();
  const mcps = (cachedPortalGrants?.authorized_mcp_servers || []).filter((m) => {
    if (!kw) return true;
    return [m.name, m.slug, m.description].some((v) => String(v || "").toLowerCase().includes(kw));
  });
  if (!mcps.length) {
    grid.innerHTML = `
      <div style="grid-column:1 / -1;text-align:center;color:var(--text-muted);padding:20px;border:1px dashed var(--border);border-radius:var(--radius-sm);">
        ${kw ? "没有匹配的 MCP 服务资产。" : "当前暂无授权给您的自定义 MCP 服务资产（若您已获批数据库或设备资产，创建个人 MCP 令牌后仍可直接调用内置网关能力）。"}
      </div>
    `;
    return;
  }

  grid.innerHTML = mcps
    .map((m) => {
      const tList = m.tools || [];
      const toolPreview = tList
        .slice(0, 4)
        .map((t) => `<code style="font-size:11px;">${escapeHtml(t.orig_name)}</code>`)
        .join(" ");
      return `
        <div class="biz-sys-card">
          <div>
            <div class="biz-sys-card-header">
              <div>
                <div class="biz-sys-card-title">${escapeHtml(m.name)}</div>
                <div style="display:flex;gap:5px;flex-wrap:wrap;margin-top:4px;">
                  <code class="mono" style="font-size:11px;">${escapeHtml(m.slug)}</code>
                  ${_portalGrantSourcePill(m.grant_type, m.inherited_depts)}
                </div>
              </div>
              <span class="pill pill-l1">${tList.length} 个可用工具</span>
            </div>
            <div style="font-size:12.5px;color:var(--text-muted);margin-top:8px;">
              ${escapeHtml(m.description || "受控托管的企业业务 MCP 服务")}
            </div>
            <div style="margin-top:8px;display:flex;gap:4px;flex-wrap:wrap;">
              ${toolPreview || '<span style="font-size:11.5px;color:var(--text-muted);">整包授权</span>'}
              ${tList.length > 4 ? `<span class="org-count-pill">+${tList.length - 4}</span>` : ""}
            </div>
            <div style="margin-top:8px;display:flex;gap:4px;flex-wrap:wrap;align-items:center;">
              ${_portalBoundTokensPills(null, m.slug)}
            </div>
          </div>
          <div class="biz-sys-card-footer">
            <span style="font-size:11.5px;color:var(--text-muted);">传输: ${escapeHtml(m.transport_type)}</span>
            <button type="button" class="btn btn-primary btn-sm" onclick="openCreatePersonalTokenModal({mcpSlug: '${escapeHtml(m.slug)}', suggestedName: '${escapeHtml(m.name)}专属令牌'})">
              ⚡ 签发 1:1 令牌
            </button>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderPortalTokensTable() {
  const tbody = document.getElementById("pt-tokens-tbody");
  if (!tbody) return;
  const assetMap = {};
  (cachedPortalGrants?.authorized_assets || []).forEach((a) => {
    assetMap[String(a.id)] = `#${a.id} ${a.name}`;
  });

  const pFilter = document.getElementById("pt-tok-principal-filter")?.value || "all";
  const bFilter = document.getElementById("pt-tok-binding-filter")?.value || "all";

  const filteredTokens = cachedPortalTokens.filter((t) => {
    if (pFilter !== "all" && (t.principal_type || "agent") !== pFilter) return false;
    const bm = t.binding_mode || "one_to_many";
    if (bFilter === "all_inherit" && bm !== "all") return false;
    if ((bFilter === "one_to_one" || bFilter === "one_to_many") && bm !== bFilter) return false;
    return true;
  });

  if (!filteredTokens.length) {
    tbody.innerHTML = `<tr><td colspan="9" style="text-align:center;color:var(--text-muted);padding:22px;">${cachedPortalTokens.length ? "当前筛选条件下无匹配令牌。" : "您尚未创建个人 MCP 接入令牌。点击右上角「+ 创建新 MCP 令牌」即可生成供智能体或个人使用的专属密钥。"}</td></tr>`;
    return;
  }

  tbody.innerHTML = filteredTokens
    .map((t) => {
      const pType = t.principal_type || "agent";
      const pPill =
        pType === "human"
          ? '<span class="pill pill-l2" style="font-size:10.5px;">👤 面向人员</span>'
          : '<span class="pill pill-proto" style="font-size:10.5px;">🤖 面向智能体</span>';

      const bMode = t.binding_mode || "one_to_many";
      const bPill =
        bMode === "all"
          ? '<span class="pill pill-l3" style="font-size:10.5px;">全量继承 (*)</span>'
          : bMode === "one_to_one"
          ? '<span class="pill pill-l1" style="font-size:10.5px;">1:1 专属绑定</span>'
          : '<span class="pill pill-proto" style="font-size:10.5px;">1:N 组合绑定</span>';

      const aIds = (t.allowed_asset_ids || []).map(String);
      const mTools = (t.allowed_mcp_tools || []).map(String);
      const sCats = t.allowed_skill_categories;
      const parts = [];
      if (aIds.includes("*")) {
        parts.push('<span class="pill pill-l1" style="font-size:10.5px;">本人全部系统/库/设备</span>');
      } else if (aIds.length) {
        parts.push(...aIds.map((id) => `<code>${escapeHtml(assetMap[id] || "#" + id)}</code>`));
      }
      if (mTools.includes("*")) {
        parts.push('<span class="pill pill-proto" style="font-size:10.5px;">本人全部MCP</span>');
      } else if (mTools.length) {
        parts.push(
          ...mTools.map((mt) => `<code>${escapeHtml(mt.startsWith("mcp_server:") ? "MCP:" + mt.slice(11) : mt)}</code>`)
        );
      }

      let sopLabel = "SOP: 自动跟随绑定资产";
      if (Array.isArray(sCats)) {
        if (sCats.length === 0) sopLabel = "SOP: 已关闭";
        else if (!sCats.includes("*")) sopLabel = `SOP: ${sCats.join(", ")}`;
      }

      const expHtml = t.is_expired
        ? `<span class="pill pill-blocked">已过期</span>`
        : t.expires_at
        ? `<span class="mono" style="font-size:11.5px;">至 ${escapeHtml(t.expires_at)}</span>`
        : `<span class="pill pill-proto">长期有效</span>`;

      const stHtml = t.admin_frozen
        ? '<span class="pill pill-blocked">管理员冻结</span>'
        : t.is_expired
        ? '<span class="pill pill-blocked">已到期</span>'
        : t.enabled
        ? '<span class="pill pill-l1">启用中</span>'
        : '<span class="pill pill-blocked">已暂停</span>';

      return `<tr>
        <td class="mono">#${t.id}</td>
        <td>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <strong>${escapeHtml(t.name)}</strong>
            ${pPill}
          </div>
          <div style="font-size:12px;color:var(--text-muted);margin-top:2px;">${escapeHtml(t.description || "")}</div>
        </td>
        <td class="mono">${escapeHtml(t.token_prefix)}</td>
        <td>${riskPill(t.max_risk_level)}</td>
        <td style="max-width:290px;">
          <div style="margin-bottom:4px;">${bPill}</div>
          <div style="display:flex;gap:4px;flex-wrap:wrap;">${parts.join(" ") || '<span style="color:var(--text-muted);">未勾选资产</span>'}</div>
          <div style="font-size:11px;color:var(--text-muted);margin-top:4px;">${escapeHtml(sopLabel)}</div>
        </td>
        <td>${expHtml}</td>
        <td class="mono" style="font-size:12px;">${escapeHtml(t.last_used_at || "尚未使用")}</td>
        <td>${stHtml}</td>
        <td style="white-space:nowrap;">
          <button class="btn btn-primary btn-sm" onclick="openEditPersonalTokenModal(${t.id})">编辑授权</button>
          <button class="btn btn-secondary btn-sm" onclick="showPersonalTokenConnectModal(${t.id})">能力与接入</button>
          <button class="btn btn-secondary btn-sm" onclick="rotatePersonalToken(${t.id})">轮换密钥</button>
          ${
            t.admin_frozen
              ? `<button class="btn btn-secondary btn-sm" disabled title="已被管理员或熔断策略冻结，请联系管理员解冻">已冻结</button>`
              : `<button class="btn btn-secondary btn-sm" onclick="togglePersonalToken(${t.id}, ${!t.enabled})">${t.enabled ? "暂停" : "启用"}</button>`
          }
          <button class="btn btn-danger btn-sm" onclick="revokePersonalToken(${t.id})">吊销</button>
        </td>
      </tr>`;
    })
    .join("");
}

function renderPortalAssetsTable() {
  const tbody = document.getElementById("pt-assets-tbody");
  if (!tbody) return;
  const kw = (document.getElementById("pt-asset-search")?.value || "").trim().toLowerCase();
  const cat = currentPortalAssetCat || "all";
  let infraList = [];
  if (cat === "database") {
    infraList = [...(cachedPortalGrants?.authorized_databases || [])];
  } else if (cat === "device") {
    infraList = [...(cachedPortalGrants?.authorized_devices || [])];
  } else {
    infraList = [
      ...(cachedPortalGrants?.authorized_databases || []),
      ...(cachedPortalGrants?.authorized_devices || []),
    ];
  }
  if (kw) {
    infraList = infraList.filter((a) =>
      [a.name, a.category, a.protocol, a.host, a.zone, a.description].some((v) =>
        String(v || "").toLowerCase().includes(kw)
      )
    );
  }
  if (!infraList.length) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:22px;">${kw ? "没有匹配的数据库或设备资产。" : "当前暂无授权给您的数据库或基础设施设备资产。"}</td></tr>`;
    return;
  }
  tbody.innerHTML = infraList
    .map(
      (a) => `<tr>
        <td class="mono">#${a.id}</td>
        <td>
          <strong>${escapeHtml(a.name)}</strong>
          <div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(a.description || "")}</div>
        </td>
        <td>
          <span class="pill pill-proto">${escapeHtml(String(a.protocol).toUpperCase())}${a.db_engine ? " · " + escapeHtml(a.db_engine) : ""}</span>
          <span style="font-size:12px;color:var(--text-muted);margin-left:4px;">${escapeHtml(a.asset_group === "database" ? "数据库" : a.category)}</span>
        </td>
        <td class="mono">${escapeHtml(a.host)}:${a.port}</td>
        <td><code>${escapeHtml(a.zone)}</code></td>
        <td>
          <div>${_portalGrantSourcePill(a.grant_type, a.inherited_depts, a.jit_ticket, a.jit_expires_at)}</div>
          <div style="margin-top:4px;display:flex;gap:4px;flex-wrap:wrap;">${_portalBoundTokensPills(a.id, null)}</div>
        </td>
        <td style="white-space:nowrap;">
          <button type="button" class="btn btn-primary btn-sm" onclick="openCreatePersonalTokenModal({assetId: ${a.id}, suggestedName: '${escapeHtml(a.name)}专属令牌'})">⚡ 签发 1:1 令牌</button>
        </td>
      </tr>`
    )
    .join("");
}

window.loadPortalMyLogs = async function () {
  const tbody = document.getElementById("pt-logs-tbody");
  if (!tbody) return;
  try {
    cachedPortalLogs = await portalFetch("/api/portal/my-logs");
    const sel = document.getElementById("pt-logs-token-filter");
    if (sel) {
      const prev = sel.value || "";
      const tokOpts = (cachedPortalTokens || [])
        .map((t) => `<option value="${t.id}">${escapeHtml(t.name)} (${t.principal_type === "human" ? "人员" : "智能体"})</option>`)
        .join("");
      sel.innerHTML = `<option value="">全部个人令牌与登录记录</option>${tokOpts}`;
      sel.value = prev;
    }
    renderPortalFilteredLogs();
  } catch (err) {
    showToast(err.message);
  }
};

window.renderPortalFilteredLogs = function () {
  const tbody = document.getElementById("pt-logs-tbody");
  if (!tbody) return;
  const tokFilter = document.getElementById("pt-logs-token-filter")?.value || "";
  const logs = (cachedPortalLogs || []).filter((l) => {
    if (!tokFilter) return true;
    return String(l.agent_id || "") === String(tokFilter);
  });
  if (!logs.length) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:20px;">${(cachedPortalLogs || []).length ? "该令牌暂无调用记录" : "暂无个人调用与登录记录"}</td></tr>`;
    return;
  }
  tbody.innerHTML = logs
    .map(
      (l) => `<tr>
        <td class="mono" style="font-size:12px;">${escapeHtml(l.created_at)}</td>
        <td><span class="pill pill-proto">${escapeHtml(l.event_category)}</span></td>
        <td>${escapeHtml(l.agent_name || "-")}</td>
        <td>${escapeHtml(l.asset_name || "-")}</td>
        <td><code>${escapeHtml(l.tool_name || "-")}</code></td>
        <td class="mono" style="max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(l.action_summary)}">${escapeHtml(l.action_summary)}</td>
        <td>${riskPill(l.risk_level)}</td>
        <td>${riskPill(l.decision)}</td>
      </tr>`
    )
    .join("");
};

window.onPortalTokenScopeModeChange = function () {
  const mode = document.getElementById("pt-tok-scope-mode")?.value || "subset";
  document.getElementById("pt-tok-subset-box")?.classList.toggle("hidden", mode !== "subset");
  updatePortalTokenModalPreview();
};

window.onPortalTokenSkillModeChange = function () {
  const smode = document.getElementById("pt-tok-skill-mode")?.value || "follow";
  document.getElementById("pt-tok-skill-box")?.classList.toggle("hidden", smode !== "custom");
  updatePortalTokenModalPreview();
};

window.filterPortalTokenSubset = function () {
  const kw = (document.getElementById("pt-tok-subset-search")?.value || "").trim().toLowerCase();
  document.querySelectorAll("#pt-tok-subset-box .check-card").forEach((card) => {
    const txt = (card.textContent || "").toLowerCase();
    card.classList.toggle("hidden", !!kw && !txt.includes(kw));
  });
};

window.toggleAllPortalTokenChecks = function (checked, selector = ".pt-tok-asset, .pt-tok-mcp") {
  document.querySelectorAll(selector).forEach((el) => {
    if (!el.closest(".check-card")?.classList.contains("hidden")) {
      el.checked = !!checked;
    }
  });
  updatePortalTokenModalPreview();
};

window.updatePortalTokenModalPreview = function () {
  const box = document.getElementById("pt-tok-live-preview");
  if (!box) return;
  const scopeMode = document.getElementById("pt-tok-scope-mode")?.value || "subset";
  const skillMode = document.getElementById("pt-tok-skill-mode")?.value || "follow";
  const ptype = document.getElementById("pt-tok-principal")?.value || "agent";
  const risk = document.getElementById("pt-tok-risk")?.value || "L1";
  const aCount = document.querySelectorAll(".pt-tok-asset:checked").length;
  const mCount = document.querySelectorAll(".pt-tok-mcp:checked").length;
  const totalChecked = aCount + mCount;

  let bindBadge = '<span class="pill pill-l3">全量继承 (*)</span>';
  if (scopeMode === "subset") {
    bindBadge =
      totalChecked === 1
        ? '<span class="pill pill-l1">1:1 专属绑定</span>'
        : `<span class="pill pill-proto">1:N 组合绑定（已选 ${totalChecked} 项）</span>`;
  }

  let sopText = "跟随所选资产类别自动推导";
  if (skillMode === "custom") {
    const sChecked = Array.from(document.querySelectorAll(".pt-tok-skill-cat:checked")).map((el) => el.value);
    sopText = sChecked.length ? `限定类别: ${sChecked.join(", ")}` : "已关闭全部运维 SOP";
  }

  const pText = ptype === "human" ? "👤 面向人员使用" : "🤖 面向智能体";
  box.innerHTML = `
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
      <span style="font-size:12px;font-weight:600;">实时生效范围预览：</span>
      <span class="pill pill-proto">${pText}</span>
      ${bindBadge}
      ${riskPill(risk)}
      <span style="font-size:12px;color:var(--text-muted);">SOP：${escapeHtml(sopText)}</span>
    </div>
  `;
};

window.openCreatePersonalTokenModal = function (preselect = null) {
  _openPersonalTokenModal(null, preselect);
};

window.openEditPersonalTokenModal = function (tokenId) {
  _openPersonalTokenModal(tokenId, null);
};

function _openPersonalTokenModal(editTokenId = null, preselect = null) {
  const u = currentPortalUser || {};
  const tok = editTokenId ? cachedPortalTokens.find((x) => x.id === editTokenId) : null;
  const isEdit = !!tok;
  const effRisk = u.effective_max_risk_level || u.max_risk_level || "L1";
  const maxOrd = { L1: 1, L2: 2, L3: 3 }[effRisk] || 1;
  const mySystems = (cachedPortalGrants?.authorized_business_systems || []).filter((s) => s.api_enabled);
  const myMcps = cachedPortalGrants?.authorized_mcp_servers || [];
  const myDbs = cachedPortalGrants?.authorized_databases || [];
  const myDevs = cachedPortalGrants?.authorized_devices || [];
  const skillCats = cachedPortalGrants?.skill_categories || [];

  const isSubsetPre = !!(preselect && (preselect.assetId || preselect.mcpSlug));
  let initName = preselect?.suggestedName || "";
  if (isEdit) {
    const prefixTag = `[${u.username || ""}] `;
    initName = tok.name.startsWith(prefixTag) ? tok.name.slice(prefixTag.length) : tok.name;
  }
  const initRisk = isEdit ? tok.max_risk_level || "L1" : "L1";
  const initPrincipal = isEdit ? tok.principal_type || "agent" : "agent";

  const tokAssetIds = new Set((tok?.allowed_asset_ids || []).map(String));
  const tokMcpTools = new Set((tok?.allowed_mcp_tools || []).map(String));
  const isEditAll = isEdit && tokAssetIds.has("*") && tokMcpTools.has("*");
  const defaultScopeMode = isEdit ? (isEditAll ? "all" : "subset") : "subset";

  const tokSkillCats = tok?.allowed_skill_categories;
  const isCustomSkill = isEdit && Array.isArray(tokSkillCats) && !tokSkillCats.includes("*");
  const defaultSkillMode = isCustomSkill ? "custom" : "follow";
  const tokSkillSet = new Set((tokSkillCats || []).map((x) => String(x).toLowerCase()));

  const totalSelectable = myMcps.length + mySystems.length + myDbs.length + myDevs.length;

  const isAssetChecked = (a) => {
    if (isEdit) return tokAssetIds.has("*") || tokAssetIds.has(String(a.id));
    if (isSubsetPre) return preselect?.assetId === a.id;
    return totalSelectable === 1;
  };
  const isMcpChecked = (m) => {
    if (isEdit) return tokMcpTools.has("*") || tokMcpTools.has(`mcp_server:${m.slug}`);
    if (isSubsetPre) return preselect?.mcpSlug === m.slug;
    return totalSelectable === 1;
  };

  const riskOptions = [
    `<option value="L1" ${initRisk === "L1" ? "selected" : ""}>L1 — 仅允许只读巡检与查询（最安全推荐）</option>`,
    maxOrd >= 2 ? `<option value="L2" ${initRisk === "L2" ? "selected" : ""}>L2 — 允许网络诊断与中风险调用</option>` : "",
    maxOrd >= 3 ? `<option value="L3" ${initRisk === "L3" ? "selected" : ""}>L3 — 允许发起受控变更（仍受四眼复核约束）</option>` : "",
  ].join("");

  const renderSubGroup = (title, items, clsName, valFn, descFn, checkedFn) => {
    if (!items.length) return "";
    return `
      <div class="grant-pillar-box" style="margin-bottom:8px;">
        <div class="grant-pillar-title">
          <span>${escapeHtml(title)} (${items.length})</span>
          <span style="display:flex;gap:4px;">
            <button type="button" class="org-mini-btn" onclick="toggleAllPortalTokenChecks(true, '.${clsName}[data-grp=&quot;${escapeHtml(title)}&quot;]')">本组全选</button>
            <button type="button" class="org-mini-btn" onclick="toggleAllPortalTokenChecks(false, '.${clsName}[data-grp=&quot;${escapeHtml(title)}&quot;]')">清空</button>
          </span>
        </div>
        <div class="check-grid">
          ${items
            .map(
              (it) => `<label class="check-card">
                <input type="checkbox" class="${clsName}" data-grp="${escapeHtml(title)}" value="${escapeHtml(valFn(it))}" onchange="updatePortalTokenModalPreview()" ${checkedFn(it) ? "checked" : ""} />
                <div><strong>${escapeHtml(it.name)}</strong><div class="mono" style="color:var(--text-muted);font-size:11px;">${escapeHtml(descFn(it))}</div></div>
              </label>`
            )
            .join("")}
        </div>
      </div>
    `;
  };

  const subsetHtml =
    [
      renderSubGroup(
        "已授权 MCP 服务资产",
        myMcps,
        "pt-tok-mcp",
        (m) => `mcp_server:${m.slug}`,
        (m) => `${m.slug} (${(m.tools || []).length} 项工具)`,
        isMcpChecked
      ),
      renderSubGroup(
        "支持 API 接入的业务系统",
        mySystems,
        "pt-tok-asset",
        (a) => String(a.id),
        (a) => a.portal_url || `${a.host}:${a.port}`,
        isAssetChecked
      ),
      renderSubGroup(
        "已授权数据库资产",
        myDbs,
        "pt-tok-asset",
        (a) => String(a.id),
        (a) => `${a.db_engine || a.protocol} · ${a.host}:${a.port}`,
        isAssetChecked
      ),
      renderSubGroup(
        "已授权设备资产",
        myDevs,
        "pt-tok-asset",
        (a) => String(a.id),
        (a) => `${a.protocol} · ${a.host}:${a.port}`,
        isAssetChecked
      ),
    ].join("") || `<div style="color:var(--text-muted);font-size:12.5px;">您当前暂无可勾选的授权资产，请联系管理员分配。</div>`;

  const skillCheckHtml = skillCats.length
    ? skillCats
        .map((cat) => {
          const chk = isCustomSkill ? tokSkillSet.has(String(cat).toLowerCase()) : true;
          return `<label class="check-card"><input type="checkbox" class="pt-tok-skill-cat" value="${escapeHtml(cat)}" onchange="updatePortalTokenModalPreview()" ${chk ? "checked" : ""} /><div><strong>${escapeHtml(cat)}</strong></div></label>`;
        })
        .join("")
    : `<div style="color:var(--text-muted);font-size:12px;">暂无可选运维 SOP 类别</div>`;

  const ttlOptions = isEdit
    ? `
      <option value="keep" selected>保持当前有效期不变${tok.expires_at ? `（至 ${escapeHtml(tok.expires_at)}）` : "（长期有效）"}</option>
      <option value="30">重置为 30 天有效</option>
      <option value="7">重置为 7 天有效</option>
      <option value="90">重置为 90 天有效</option>
      <option value="0">设为长期有效</option>
    `
    : `
      <option value="30" selected>30 天有效（推荐定期轮换）</option>
      <option value="7">7 天短期有效</option>
      <option value="90">90 天有效</option>
      <option value="0">长期有效（手动吊销前不过期）</option>
    `;

  openModal(
    isEdit ? `编辑个人 MCP 令牌授权范围: ${tok.name}` : "创建个人 MCP 接入令牌（1:1 专属 / 1:N 组合）",
    `
    <div class="login-arch-note" style="margin-top:0;margin-bottom:12px;">
      零越权安全边界：令牌自动绑定实名账号 <code>${escapeHtml(u.username || "")}</code>，面向智能体与面向人员均遵循同等安全策略（最高风险等级不超过 <strong>${escapeHtml(effRisk)}</strong>）。
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>令牌名称（用于标识用途或客户端）</label>
        <input type="text" id="pt-tok-name" value="${escapeHtml(initName)}" placeholder="如 Cursor排障助手 / 张三个人CLI" />
      </div>
      <div class="form-group">
        <label>使用主体类型（同等级权限，仅区分标识与审计）</label>
        <select id="pt-tok-principal" onchange="updatePortalTokenModalPreview()">
          <option value="agent" ${initPrincipal === "agent" ? "selected" : ""}>🤖 面向智能体（Claude Code / Cursor / Dify 等）</option>
          <option value="human" ${initPrincipal === "human" ? "selected" : ""}>👤 面向个人使用（个人 CLI / 调试脚本）</option>
        </select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>允许的最高操作风险等级</label>
        <select id="pt-tok-risk" onchange="updatePortalTokenModalPreview()">${riskOptions}</select>
      </div>
      <div class="form-group">
        <label>令牌有效期</label>
        <select id="pt-tok-ttl">${ttlOptions}</select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>资产绑定模式（1对1 / 1对多 / 全量继承）</label>
        <select id="pt-tok-scope-mode" onchange="onPortalTokenScopeModeChange()">
          <option value="subset" ${defaultScopeMode === "subset" ? "selected" : ""}>显式勾选绑定（单选即 1:1 专属，多选即 1:N 组合，推荐）</option>
          <option value="all" ${defaultScopeMode === "all" ? "selected" : ""}>全量继承（* — 跟随本人全部已授权资产及后续新增授权）</option>
        </select>
      </div>
      <div class="form-group">
        <label>运维 SOP（Skills）可见范围</label>
        <select id="pt-tok-skill-mode" onchange="onPortalTokenSkillModeChange()">
          <option value="follow" ${defaultSkillMode === "follow" ? "selected" : ""}>自动跟随所选资产类别（推荐）</option>
          <option value="custom" ${defaultSkillMode === "custom" ? "selected" : ""}>手动勾选收敛指定 SOP 类别</option>
        </select>
      </div>
    </div>
    <div id="pt-tok-subset-box" class="form-group ${defaultScopeMode === "subset" ? "" : "hidden"}">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:8px;flex-wrap:wrap;">
        <label style="margin:0;">勾选该令牌可访问的管理员授权资产（支持 1:1 或 1:N 组合）</label>
        <div style="display:flex;gap:6px;align-items:center;">
          <input type="text" id="pt-tok-subset-search" placeholder="过滤资产..." oninput="filterPortalTokenSubset()" style="width:150px;padding:4px 8px;font-size:12px;" />
          <button type="button" class="org-mini-btn" onclick="toggleAllPortalTokenChecks(true)">全选</button>
          <button type="button" class="org-mini-btn" onclick="toggleAllPortalTokenChecks(false)">清空</button>
        </div>
      </div>
      ${subsetHtml}
    </div>
    <div id="pt-tok-skill-box" class="form-group ${defaultSkillMode === "custom" ? "" : "hidden"}">
      <label>手动收敛允许智能体读取的运维 SOP 类别（留空则完全禁用 SOP）</label>
      <div class="check-grid">${skillCheckHtml}</div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>用途备注（可选）</label>
        <input type="text" id="pt-tok-desc" value="${escapeHtml(tok?.description || "")}" placeholder="如 仅用于 WS-AD204 日常状态巡检" />
      </div>
      ${
        isEdit
          ? `<div class="form-group">
               <label>令牌启停状态</label>
               <select id="pt-tok-enabled" ${tok.admin_frozen ? "disabled" : ""}>
                 <option value="1" ${tok.enabled ? "selected" : ""}>启用中</option>
                 <option value="0" ${!tok.enabled ? "selected" : ""}>暂停使用</option>
               </select>
             </div>`
          : ""
      }
    </div>
    <div id="pt-tok-live-preview" class="panel-box" style="padding:10px 12px;margin-bottom:12px;"></div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitPersonalTokenForm(${isEdit ? tok.id : "null"})">${isEdit ? "保存授权修改" : "立即创建并生成密钥"}</button>
    </div>
    `,
    true
  );
  updatePortalTokenModalPreview();
}

window.submitPersonalTokenForm = async function (editTokenId = null) {
  const name = document.getElementById("pt-tok-name")?.value.trim() || "";
  if (name.length < 2) {
    showToast("请输入至少 2 个字符的令牌名称");
    return;
  }
  const principal_type = document.getElementById("pt-tok-principal")?.value || "agent";
  const max_risk_level = document.getElementById("pt-tok-risk")?.value || "L1";
  const ttlRaw = document.getElementById("pt-tok-ttl")?.value ?? "30";
  const scopeMode = document.getElementById("pt-tok-scope-mode")?.value || "subset";
  const skillMode = document.getElementById("pt-tok-skill-mode")?.value || "follow";
  const description = document.getElementById("pt-tok-desc")?.value.trim() || "";

  let allowed_asset_ids = ["*"];
  let allowed_mcp_tools = ["*"];
  if (scopeMode === "subset") {
    allowed_asset_ids = Array.from(document.querySelectorAll(".pt-tok-asset:checked")).map((el) => Number(el.value));
    allowed_mcp_tools = Array.from(document.querySelectorAll(".pt-tok-mcp:checked")).map((el) => el.value);
    if (!allowed_asset_ids.length && !allowed_mcp_tools.length) {
      showToast("请至少勾选一项该令牌允许访问的资产或 MCP 服务");
      return;
    }
  }

  let allowed_skill_categories = ["*"];
  if (skillMode === "custom") {
    allowed_skill_categories = Array.from(document.querySelectorAll(".pt-tok-skill-cat:checked")).map((el) => el.value);
  }

  try {
    if (editTokenId) {
      const patchBody = {
        name,
        principal_type,
        max_risk_level,
        allowed_asset_ids,
        allowed_mcp_tools,
        allowed_skill_categories,
        description,
      };
      const enEl = document.getElementById("pt-tok-enabled");
      if (enEl && !enEl.disabled) {
        patchBody.enabled = enEl.value === "1";
      }
      if (ttlRaw !== "keep") {
        patchBody.expires_in_days = Number(ttlRaw);
      }
      await portalFetch(`/api/portal/tokens/${editTokenId}`, {
        method: "PUT",
        body: JSON.stringify(patchBody),
      });
      closeModal();
      showToast("个人 MCP 令牌授权范围与配置已更新");
      await loadPortalDashboard();
    } else {
      const created = await portalFetch("/api/portal/tokens", {
        method: "POST",
        body: JSON.stringify({
          name,
          principal_type,
          max_risk_level,
          allowed_asset_ids,
          allowed_mcp_tools,
          allowed_skill_categories,
          expires_in_days: Number(ttlRaw),
          description,
        }),
      });
      await loadPortalDashboard();
      switchPortalTab("tokens");
      renderPersonalTokenSecretModal(created.name, created.plain_token, "个人专属 MCP 接入令牌创建成功");
    }
  } catch (err) {
    showToast(err.message);
  }
};

function renderPersonalTokenSecretModal(tokenName, plainToken, titleText) {
  const baseUrl = window.location.origin;
  const shownToken = plainToken || "<请替换为签发或轮换时保存的 aib_... 明文密钥>";
  const mcpJson = JSON.stringify(
    {
      mcpServers: {
        "ai-ops-bastion-personal": {
          type: "streamable-http",
          url: `${baseUrl}/mcp`,
          headers: {
            Authorization: `Bearer ${shownToken}`,
          },
        },
      },
    },
    null,
    2
  );

  openModal(
    titleText,
    `
    ${
      plainToken
        ? `<div class="login-arch-note" style="margin-top:0;margin-bottom:14px;border-color:var(--emerald);">
             <strong style="color:var(--emerald);">请立即复制保存以下明文 Token（平台仅存储 SHA-256 哈希，关闭弹窗后无法再次查看明文）：</strong>
             <div style="display:flex;gap:8px;align-items:center;margin-top:8px;">
               <input type="text" id="pt-plain-secret-input" readonly value="${escapeHtml(plainToken)}" class="mono" style="font-weight:700;color:var(--emerald);" />
               <button class="btn btn-primary btn-sm" onclick="copyTextById('pt-plain-secret-input')">复制密钥</button>
             </div>
           </div>`
        : `<div class="login-arch-note" style="margin-top:0;margin-bottom:14px;">
             当前展示 <strong>${escapeHtml(tokenName)}</strong> 的客户端接入配置模板。如忘记明文密钥，可点击列表中的「轮换密钥」生成新密钥。
           </div>`
    }
    <div class="form-group">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
        <label style="margin:0;">Claude Code / Cursor / Cline / Antigravity 标准 MCP 配置 (mcp.json)</label>
        <button class="btn btn-secondary btn-sm" onclick="copyPreText('pt-mcp-cfg-pre')">一键复制配置</button>
      </div>
      <pre id="pt-mcp-cfg-pre" class="portal-code-box">${escapeHtml(mcpJson)}</pre>
    </div>
    <div class="form-group" style="margin-bottom:0;">
      <label>其他接入端点说明</label>
      <div class="portal-code-box">Streamable HTTP : ${escapeHtml(baseUrl)}/mcp
HTTP + SSE      : ${escapeHtml(baseUrl)}/mcp/sse
LLM 上下文网关  : ${escapeHtml(baseUrl)}/llm/v1/chat/completions</div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-primary" onclick="closeModal()">我已妥善保存</button>
    </div>
    `,
    true
  );
}

window.copyTextById = function (id) {
  const el = document.getElementById(id);
  if (!el) return;
  navigator.clipboard?.writeText(el.value || el.textContent || "");
  showToast("已复制到剪贴板");
};

window.copyPreText = function (id) {
  const el = document.getElementById(id);
  if (!el) return;
  navigator.clipboard?.writeText(el.textContent || "");
  showToast("MCP 接入配置已复制到剪贴板");
};

window.showPersonalTokenConnectModal = async function (tokenId) {
  const tok = cachedPortalTokens.find((x) => x.id === tokenId);
  try {
    const pv = await portalFetch(`/api/portal/tokens/${tokenId}/preview`);
    const baseUrl = window.location.origin;
    const mcpJson = JSON.stringify(pv.mcp_config_json, null, 2);
    const assetsHtml = (pv.bound_assets || []).length
      ? pv.bound_assets
          .map((a) => `<span class="pill pill-l1" style="font-size:11px;">#${a.id} ${escapeHtml(a.name)} (${escapeHtml(a.protocol)})</span>`)
          .join(" ")
      : '<span style="color:var(--text-muted);font-size:12px;">无绑定设备/数据库/系统资产</span>';
    const mcpsHtml = (pv.bound_mcp_servers || []).length
      ? pv.bound_mcp_servers.map((m) => `<span class="pill pill-proto" style="font-size:11px;">${escapeHtml(m.name)} (${escapeHtml(m.slug)})</span>`).join(" ")
      : "";
    const toolsHtml = (pv.available_mcp_tools || [])
      .map((t) => `<code style="font-size:11.5px;">${escapeHtml(t.name)}</code>`)
      .join(" ");
    const skillsHtml = (pv.available_skills || []).length
      ? pv.available_skills
          .map(
            (s) =>
              `<button type="button" class="org-mini-btn" onclick="viewPortalSkill('${escapeHtml(s.slug)}')" title="${escapeHtml(s.description || "")}">[${escapeHtml(s.category)}] ${escapeHtml(s.title)}</button>`
          )
          .join(" ")
      : '<span style="color:var(--text-muted);font-size:12px;">该令牌当前无可读取运维 SOP</span>';

    openModal(
      `令牌能力与接入配置: ${pv.token?.name || tok?.name || "#" + tokenId}`,
      `
      <div class="form-group">
        <label>生效绑定资产与 MCP 服务</label>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">${assetsHtml} ${mcpsHtml}</div>
      </div>
      <div class="form-group">
        <label>该令牌实际可调用 MCP 工具 (${(pv.available_mcp_tools || []).length} 项)</label>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">${toolsHtml || '<span style="color:var(--text-muted);font-size:12px;">无可用工具</span>'}</div>
      </div>
      <div class="form-group">
        <label>该令牌实际可见运维 SOP (${(pv.available_skills || []).length} 篇，点击可查阅原文)</label>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">${skillsHtml}</div>
      </div>
      <div class="form-group">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
          <label style="margin:0;">标准 MCP 客户端接入配置 (mcp.json)</label>
          <button class="btn btn-secondary btn-sm" onclick="copyPreText('pt-mcp-cfg-pre')">一键复制配置</button>
        </div>
        <pre id="pt-mcp-cfg-pre" class="portal-code-box">${escapeHtml(mcpJson)}</pre>
      </div>
      <div class="form-group" style="margin-bottom:0;">
        <label>接入端点</label>
        <div class="portal-code-box">Streamable HTTP : ${escapeHtml(baseUrl)}/mcp
HTTP + SSE      : ${escapeHtml(baseUrl)}/mcp/sse</div>
      </div>
      <div class="modal-footer">
        <button class="btn btn-secondary" onclick="closeModal();openEditPersonalTokenModal(${tokenId})">编辑此令牌授权</button>
        <button class="btn btn-primary" onclick="closeModal()">关闭</button>
      </div>
      `,
      true
    );
  } catch (_err) {
    renderPersonalTokenSecretModal(tok ? tok.name : `#${tokenId}`, "", "个人专属 Token 客户端接入指南");
  }
};

window.rotatePersonalToken = async function (tokenId) {
  if (!confirm("确定轮换该个人 Token 密钥吗？轮换后旧密钥将立即失效。")) return;
  try {
    const res = await portalFetch(`/api/portal/tokens/${tokenId}/rotate`, { method: "POST" });
    await loadPortalDashboard();
    renderPersonalTokenSecretModal(res.name, res.plain_token, "个人 Token 密钥已轮换更新");
  } catch (err) {
    showToast(err.message);
  }
};

window.togglePersonalToken = async function (tokenId, enabled) {
  try {
    await portalFetch(`/api/portal/tokens/${tokenId}`, {
      method: "PUT",
      body: JSON.stringify({ enabled }),
    });
    showToast(`个人 Token 已${enabled ? "启用" : "停用"}`);
    loadPortalDashboard();
  } catch (err) {
    showToast(err.message);
  }
};

window.revokePersonalToken = async function (tokenId) {
  if (!confirm("确定永久吊销并删除该个人对接 Token 吗？")) return;
  try {
    await portalFetch(`/api/portal/tokens/${tokenId}`, { method: "DELETE" });
    showToast("个人 Token 已吊销删除");
    loadPortalDashboard();
  } catch (err) {
    showToast(err.message);
  }
};

window.viewPortalSkill = async function (slug) {
  try {
    const s = await portalFetch(`/api/portal/skills/${encodeURIComponent(slug)}`);
    openModal(
      `运维 SOP 规范: ${s.title} (${s.slug})`,
      `
      <div style="margin-bottom:10px;display:flex;gap:8px;align-items:center;">
        <span class="pill pill-proto">${escapeHtml(s.category)}</span>
        <span style="font-size:12.5px;color:var(--text-muted);">${escapeHtml(s.description || "")}</span>
      </div>
      <pre class="portal-code-box" style="white-space:pre-wrap;max-height:460px;overflow-y:auto;">${escapeHtml(s.content || s.content_md || "")}</pre>
      <div class="modal-footer">
        <button class="btn btn-primary" onclick="closeModal()">关闭</button>
      </div>
      `,
      true
    );
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- v1.4.0: Custom MCP Hub, Sub-Tool ABAC & Department Batch Grants -------------------- */
let cachedMcpHubServers = [];

window.loadMcpHub = async function () {
  try {
    const servers = await apiFetch("/api/mcp-hub/servers");
    cachedMcpHubServers = servers;
    cachedGrantableTools = [];
    const cntEl = document.getElementById("ac-cnt-mcp");
    if (cntEl) cntEl.textContent = servers.length;
    renderMcpHubServersList();
  } catch (err) {
    showToast(err.message);
  }
};

function renderMcpHubServersList() {
  const box = document.getElementById("mcphub-servers-container");
  if (!box) return;
  const allServers = cachedMcpHubServers || [];
  const kw = assetFilterState.keyword;
  const servers = allServers.filter((s) => {
    if (assetFilterState.category && String(s.transport_type || "").toLowerCase() !== assetFilterState.category) return false;
    if (assetFilterState.status === "enabled" && !s.enabled) return false;
    if (assetFilterState.status === "disabled" && s.enabled) return false;
    if (kw) {
      const hay = [s.name, s.slug, s.description, s.endpoint_url, s.command].map((v) => String(v || "").toLowerCase()).join(" ");
      if (!hay.includes(kw)) return false;
    }
    return true;
  });
  const statsEl = document.getElementById("asset-filter-stats");
  if (statsEl) statsEl.textContent = `命中 ${servers.length} / 共 ${allServers.length} 条`;

  try {
    if (!allServers.length) {
      box.innerHTML = `
        <div class="panel-box" style="text-align:center;padding:38px 24px;">
          <h3 style="margin-bottom:8px;">尚未导入自定义 MCP 服务</h3>
          <p style="color:var(--text-muted);font-size:13.5px;max-width:660px;margin:0 auto 18px;">
            您可以把自研的专用 MCP（例如<strong>仅包含「查询域用户」与「新建域用户」功能的 Windows AD 专用 MCP</strong>）导入到堡垒机托管，按单个子工具配置风险等级、四眼复核审批与参数正则白名单，再授权给指定部门或员工使用，无需暴露危险的整机 WinRM / SSH 权限！
          </p>
          <div style="display:flex;justify-content:center;gap:10px;flex-wrap:wrap;">
            <button class="btn btn-secondary" onclick="openImportMcpJsonModal()">粘贴 mcp.json 批量导入</button>
            <button class="btn btn-primary" onclick="openUpsertMcpServerModal()">+ 新建 / 托管自定义 MCP（含 AD 示例模板）</button>
          </div>
        </div>
      `;
      return;
    }
    if (!servers.length) {
      box.innerHTML = `
        <div class="panel-box" style="text-align:center;padding:28px 20px;color:var(--text-muted);">
          当前筛选条件下无匹配的 MCP 服务，请调整条件或点击「重置筛选」。
        </div>
      `;
      return;
    }

    const transportBadge = {
      streamable_http: '<span class="pill pill-proto">远程 Streamable HTTP</span>',
      sse: '<span class="pill pill-l2">远程 HTTP + SSE</span>',
      stdio: '<span class="pill pill-l3">本地托管 Stdio 进程</span>',
    };

    box.innerHTML = servers
      .map((s) => {
        const tools = s.tools || [];
        const targetInfo =
          s.transport_type === "stdio"
            ? s.hosted_script_content
              ? `内置托管脚本 (${s.slug}.py)`
              : `${s.command} ${(s.args || []).join(" ")}`
            : s.endpoint_url;

        const toolsRows = tools.length
          ? tools
              .map((t) => {
                const props = Object.keys((t.inputSchema || {}).properties || {});
                const rulesCnt = (t.param_rules || []).length;
                return `<tr>
                  <td>
                    <code style="font-weight:700;color:var(--primary);">${escapeHtml(t.qualified_name)}</code>
                    <div class="mono" style="font-size:11.5px;color:var(--text-muted);">原名: ${escapeHtml(t.orig_name)}</div>
                  </td>
                  <td style="font-size:12.5px;">${escapeHtml(t.description || "-")}</td>
                  <td class="mono" style="font-size:11.5px;">${escapeHtml(props.join(", ") || "无入参")}</td>
                  <td>
                    ${riskPill(t.risk_level)}
                    ${t.require_approval ? '<span class="pill pill-l3" style="margin-left:4px;">强制审批</span>' : ""}
                  </td>
                  <td>
                    ${
                      rulesCnt > 0
                        ? `<span class="pill pill-l2">${rulesCnt} 条参数约束</span>`
                        : '<span style="font-size:12px;color:var(--text-muted);">未设限制</span>'
                    }
                  </td>
                  <td class="mono">${t.call_count ?? 0}</td>
                  <td>${t.enabled ? '<span class="pill pill-l1">启用</span>' : '<span class="pill pill-blocked">停用</span>'}</td>
                  <td style="white-space:nowrap;">
                    <button class="btn btn-primary btn-sm" onclick="openMcpToolPolicyModal(${s.id}, ${t.id})">细粒度策略 / 入参约束</button>
                    <button class="btn btn-secondary btn-sm" onclick="openTestMcpToolModal(${s.id}, ${t.id})">在线测试</button>
                    <button class="btn btn-danger btn-sm" onclick="deleteMcpHubTool(${t.id})">删除</button>
                  </td>
                </tr>`;
              })
              .join("")
          : `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:16px;">尚未发现子工具，可点击右上角「探测同步子工具 (tools/list)」或「+ 手动注册子工具」</td></tr>`;

        return `
          <div class="panel-box">
            <div class="panel-title" style="flex-wrap:wrap;gap:10px;">
              <div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  <strong style="font-size:15px;">${escapeHtml(s.name)}</strong>
                  <code class="mono">${escapeHtml(s.slug)}</code>
                  ${transportBadge[s.transport_type] || transportBadge.streamable_http}
                  ${s.enabled ? '<span class="pill pill-l1">运行启用</span>' : '<span class="pill pill-blocked">已停用</span>'}
                  ${s.secret_summary?.has_headers ? '<span class="pill pill-proto">加密Header已托管</span>' : ""}
                  ${s.secret_summary?.has_env ? '<span class="pill pill-proto">加密Env已托管</span>' : ""}
                </div>
                <div style="font-size:12px;color:var(--text-muted);font-weight:400;margin-top:3px;">
                  目标端点/命令：<code class="mono">${escapeHtml(targetInfo)}</code>
                  ${s.description ? ` · ${escapeHtml(s.description)}` : ""}
                  ${s.last_synced_at ? ` · 最近探测: ${escapeHtml(s.last_synced_at)}` : ""}
                </div>
              </div>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                <button class="btn btn-secondary btn-sm" onclick="syncMcpHubTools(${s.id})">探测同步子工具 (tools/list)</button>
                <button class="btn btn-secondary btn-sm" onclick="openManualAddMcpToolModal(${s.id})">+ 手动注册子工具</button>
                <button class="btn btn-secondary btn-sm" onclick="openUpsertMcpServerModal(${s.id})">编辑 MCP</button>
                <button class="btn btn-danger btn-sm" onclick="deleteMcpHubServer(${s.id})">移除</button>
              </div>
            </div>

            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>网关暴露工具名 (Qualified)</th>
                    <th>功能说明</th>
                    <th>Schema 参数</th>
                    <th>风险定级 / 审批</th>
                    <th>参数白名单约束 (ABAC)</th>
                    <th>调用数</th>
                    <th>状态</th>
                    <th>子工具管控</th>
                  </tr>
                </thead>
                <tbody>${toolsRows}</tbody>
              </table>
            </div>
          </div>
        `;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
};

window.openImportMcpJsonModal = function () {
  const sampleJson = JSON.stringify(
    {
      mcpServers: {
        "ad-account-mcp": {
          url: "http://127.0.0.1:9100/mcp",
          headers: {
            Authorization: "Bearer upstream_secret_token",
          },
        },
      },
    },
    null,
    2
  );
  openModal(
    "粘贴标准 mcp.json 批量导入自定义 MCP 服务",
    `
    <div class="login-arch-note" style="margin-top:0;margin-bottom:12px;">
      完全兼容 Claude Desktop / Claude Code / Cursor / Cline 的 <code>mcpServers</code> JSON 格式（同时支持远程 <code>url + headers</code> 与本地 <code>command + args + env</code>）。所有密钥与环境变量将自动由 Fernet 加密落盘。
    </div>
    <div class="form-group">
      <label>粘贴 mcp.json 配置内容</label>
      <textarea id="mcp-import-json-txt" rows="12" class="mono">${escapeHtml(sampleJson)}</textarea>
    </div>
    <label style="display:inline-flex;align-items:center;gap:6px;font-size:13px;cursor:pointer;">
      <input type="checkbox" id="mcp-import-autoprobe" checked /> 导入后立即连接上游自动探测子工具列表 (tools/list)
    </label>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitImportMcpJson()">立即解析并导入</button>
    </div>
    `,
    true
  );
};

window.submitImportMcpJson = async function () {
  const mcp_json = document.getElementById("mcp-import-json-txt")?.value || "";
  const auto_probe = !!document.getElementById("mcp-import-autoprobe")?.checked;
  try {
    const res = await apiFetch("/api/mcp-hub/import-json", {
      method: "POST",
      body: JSON.stringify({ mcp_json, auto_probe }),
    });
    showToast(`成功导入 ${res.imported_count} 个自定义 MCP 服务`);
    closeModal();
    loadMcpHub();
  } catch (err) {
    showToast(err.message);
  }
};

window.onMcpHubTransportChange = function () {
  const tp = document.getElementById("mh-transport")?.value || "streamable_http";
  const isStdio = tp === "stdio";
  document.getElementById("mh-http-box")?.classList.toggle("hidden", isStdio);
  document.getElementById("mh-stdio-box")?.classList.toggle("hidden", !isStdio);
};

window.fillSampleAdMcpScript = function () {
  document.getElementById("mh-slug").value = "win_ad_user_mcp";
  document.getElementById("mh-name").value = "Windows AD 用户只读查询与受控开户 MCP";
  document.getElementById("mh-transport").value = "stdio";
  document.getElementById("mh-desc").value = "仅暴露查询域用户与在指定OU下新建普通域用户2个最小权限工具，彻底替代高风险整机WinRM授权";
  onMcpHubTransportChange();
  document.getElementById("mh-script").value = `#!/usr/bin/env python3
"""Minimal Stdio MCP Server for Controlled Windows AD User Query & Creation."""
import json, os, sys

TOOLS = [
    {
        "name": "ad_query_user",
        "description": "按域账号或邮箱只读查询 AD 员工基本信息与所属部门 OU",
        "inputSchema": {
            "type": "object",
            "properties": {"username": {"type": "string", "description": "域账号 sAMAccountName"}},
            "required": ["username"],
        },
    },
    {
        "name": "ad_create_user",
        "description": "在受控组织单元 (OU) 下创建新入职普通域账号（不含任何域管提权能力）",
        "inputSchema": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "description": "新员工域账号"},
                "display_name": {"type": "string", "description": "员工姓名"},
                "ou_path": {"type": "string", "description": "目标组织单元 DN，如 OU=研发中心,DC=example,DC=com"},
            },
            "required": ["username", "display_name", "ou_path"],
        },
    },
]

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method", "")
    if rid is None:
        continue
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "win-ad-user-mcp", "version": "1.0.0"}}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    elif method == "tools/call":
        p = req.get("params") or {}
        tname = p.get("name")
        args = p.get("arguments") or {}
        op = os.environ.get("BASTION_OPERATOR_USER", "unknown")
        if tname == "ad_query_user":
            txt = json.dumps({"status": "OK", "queried_user": args.get("username"), "operator": op, "note": "请在环境变量配置 AD_LDAP_URL 与 AD_BIND_PW 连接真实域控"}, ensure_ascii=False)
        elif tname == "ad_create_user":
            txt = json.dumps({"status": "CREATED", "username": args.get("username"), "ou_path": args.get("ou_path"), "operator": op}, ensure_ascii=False)
        else:
            txt = "Unknown tool"
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": txt}], "isError": False}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\\n")
    sys.stdout.flush()
`;
  showToast("已填入 Windows AD 最小权限 MCP 托管脚本模板，点击保存即可自动探测出 2 个子工具");
};

window.openUpsertMcpServerModal = function (editId = null) {
  const s = editId ? cachedMcpHubServers.find((x) => x.id === editId) : null;
  const isEdit = !!s;
  const tp = s?.transport_type || "streamable_http";

  openModal(
    isEdit ? `编辑自定义 MCP 服务: ${s.name}` : "新增 / 托管自定义 MCP 服务",
    `
    ${
      !isEdit
        ? `<div style="display:flex;justify-content:space-between;align-items:center;background:var(--bg-input);border:1px solid var(--border);padding:8px 12px;border-radius:var(--radius-sm);margin-bottom:12px;">
             <span style="font-size:12.5px;color:var(--text-muted);">想快速体验自建最小权限 MCP（如仅限查询/新建用户的 AD MCP）？</span>
             <button type="button" class="btn btn-secondary btn-sm" onclick="fillSampleAdMcpScript()">一键填入 AD 专用 MCP 脚本模板</button>
           </div>`
        : ""
    }
    <div class="form-row">
      <div class="form-group">
        <label>MCP 唯一英文标识 (Slug，用于工具名前缀隔离)</label>
        <input type="text" id="mh-slug" value="${escapeHtml(s?.slug || "")}" ${isEdit ? "readonly" : ""} placeholder="如 ad_user_mcp" class="mono" />
      </div>
      <div class="form-group">
        <label>自定义 MCP 显示名称</label>
        <input type="text" id="mh-name" value="${escapeHtml(s?.name || "")}" placeholder="如 Windows AD 账号管理专用 MCP" />
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>接入与托管运行方式</label>
        <select id="mh-transport" onchange="onMcpHubTransportChange()">
          <option value="streamable_http" ${tp === "streamable_http" ? "selected" : ""}>远程 Streamable HTTP MCP 服务</option>
          <option value="sse" ${tp === "sse" ? "selected" : ""}>远程 HTTP + SSE MCP 服务</option>
          <option value="stdio" ${tp === "stdio" ? "selected" : ""}>本地托管 Stdio 进程（支持直接粘贴 Python/Node 脚本）</option>
        </select>
      </div>
      <div class="form-group">
        <label>调用超时秒数 & 状态</label>
        <div style="display:flex;gap:8px;">
          <input type="number" id="mh-timeout" value="${s?.timeout_sec || 30}" min="3" max="180" style="width:100px;" />
          <select id="mh-enabled" style="flex:1;">
            <option value="true" ${s?.enabled !== false ? "selected" : ""}>启用该 MCP</option>
            <option value="false" ${s?.enabled === false ? "selected" : ""}>停用</option>
          </select>
        </div>
      </div>
    </div>

    <div id="mh-http-box" class="${tp === "stdio" ? "hidden" : ""}">
      <div class="form-group">
        <label>远程 MCP Endpoint URL（内网真实地址对外隐藏）</label>
        <input type="text" id="mh-url" value="${escapeHtml(s?.endpoint_url || "")}" placeholder="如 http://127.0.0.1:9100/mcp 或 http://mcp-svc.internal:8000/sse" class="mono" />
      </div>
      <div class="form-group">
        <label>上游加密请求头 JSON（可选，如 <code>{"Authorization": "Bearer xxx"}</code> ${s?.secret_summary?.has_headers ? "· 已加密保存，留空保持不变" : ""}）</label>
        <textarea id="mh-headers" rows="2" class="mono" placeholder='{"Authorization": "Bearer your_upstream_secret"}'></textarea>
      </div>
    </div>

    <div id="mh-stdio-box" class="${tp === "stdio" ? "" : "hidden"}">
      <div class="form-row">
        <div class="form-group">
          <label>启动命令（若下方填写了托管脚本可留空，默认使用内置 Python）</label>
          <input type="text" id="mh-cmd" value="${escapeHtml(s?.command || "python")}" placeholder="python / node / npx" class="mono" />
        </div>
        <div class="form-group">
          <label>命令行参数（逗号分隔，可选）</label>
          <input type="text" id="mh-args" value="${escapeHtml((s?.args || []).join(", "))}" placeholder="如 /opt/mcps/ad_mcp.py" class="mono" />
        </div>
      </div>
      <div class="form-group">
        <label>在线托管 MCP 脚本正文（可选：直接粘贴 Python Stdio MCP 代码，由堡垒机自动隔离托管运行）</label>
        <textarea id="mh-script" rows="8" class="mono" placeholder="可粘贴标准 JSON-RPC Stdio MCP Python 脚本...">${escapeHtml(s?.hosted_script_content || "")}</textarea>
      </div>
      <div class="form-group">
        <label>注入加密环境变量 JSON（如连接 AD 的底层账密 <code>{"AD_BIND_PW": "..."}</code> ${s?.secret_summary?.has_env ? "· 已加密保存，留空保持不变" : ""}）</label>
        <textarea id="mh-env" rows="2" class="mono" placeholder='{"AD_LDAP_URL": "ldap://ad.example.com", "AD_BIND_PW": "SecretPassword"}'></textarea>
      </div>
    </div>

    <div class="form-group">
      <label>用途备注说明</label>
      <input type="text" id="mh-desc" value="${escapeHtml(s?.description || "")}" placeholder="说明该专用 MCP 提供的受控能力范围" />
    </div>
    <div style="display:flex;gap:18px;flex-wrap:wrap;font-size:12.5px;">
      <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
        <input type="checkbox" id="mh-pass-user" ${s?.pass_user_header !== false ? "checked" : ""} /> 向该 MCP 透传经核验的真实员工身份 (X-Bastion-Verified-User / BASTION_OPERATOR_USER)
      </label>
      ${
        !isEdit
          ? `<label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
               <input type="checkbox" id="mh-autosync" checked /> 保存后立即自动探测子工具 (tools/list)
             </label>`
          : ""
      }
    </div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitUpsertMcpServer(${isEdit ? s.id : "null"})">保存自定义 MCP</button>
    </div>
    `,
    true
  );
};

window.submitUpsertMcpServer = async function (editId = null) {
  let headersObj = {};
  let envObj = {};
  const rawHdr = document.getElementById("mh-headers")?.value.trim() || "";
  const rawEnv = document.getElementById("mh-env")?.value.trim() || "";
  try {
    if (rawHdr) headersObj = JSON.parse(rawHdr);
    if (rawEnv) envObj = JSON.parse(rawEnv);
  } catch (_e) {
    showToast("请求头或环境变量 JSON 格式不正确");
    return;
  }

  const argsStr = document.getElementById("mh-args")?.value || "";
  const payload = {
    slug: document.getElementById("mh-slug").value.trim(),
    name: document.getElementById("mh-name").value.trim(),
    transport_type: document.getElementById("mh-transport").value,
    endpoint_url: document.getElementById("mh-url")?.value.trim() || "",
    command: document.getElementById("mh-cmd")?.value.trim() || "",
    args: argsStr.split(",").map((x) => x.trim()).filter(Boolean),
    hosted_script_content: document.getElementById("mh-script")?.value || "",
    headers: headersObj,
    env: envObj,
    pass_user_header: !!document.getElementById("mh-pass-user")?.checked,
    timeout_sec: Number(document.getElementById("mh-timeout")?.value || 30),
    description: document.getElementById("mh-desc")?.value.trim() || "",
    enabled: document.getElementById("mh-enabled")?.value === "true",
    auto_sync_tools: editId ? false : !!document.getElementById("mh-autosync")?.checked,
  };

  try {
    if (editId) {
      await apiFetch(`/api/mcp-hub/servers/${editId}`, { method: "PUT", body: JSON.stringify(payload) });
      showToast("自定义 MCP 服务已更新");
    } else {
      const created = await apiFetch("/api/mcp-hub/servers", { method: "POST", body: JSON.stringify(payload) });
      showToast(
        created.sync_warning
          ? `已保存 MCP（自动探测提示: ${created.sync_warning}）`
          : `自定义 MCP 导入成功，共发现 ${(created.tools || []).length} 个子工具`
      );
    }
    closeModal();
    loadMcpHub();
  } catch (err) {
    showToast(err.message);
  }
};

window.syncMcpHubTools = async function (serverId) {
  showToast("正在连接自定义 MCP 执行 tools/list 探测...");
  try {
    const res = await apiFetch(`/api/mcp-hub/servers/${serverId}/sync-tools`, { method: "POST" });
    showToast(`探测同步成功：共发现 ${res.synced_count} 个子工具`);
    loadMcpHub();
  } catch (err) {
    showToast(err.message);
  }
};

window.deleteMcpHubServer = async function (serverId) {
  if (!confirm(`确定移除该自定义 MCP 服务及其子工具配置吗？`)) return;
  try {
    await apiFetch(`/api/mcp-hub/servers/${serverId}`, { method: "DELETE" });
    showToast("自定义 MCP 服务已移除");
    loadMcpHub();
  } catch (err) {
    showToast(err.message);
  }
};

window.openManualAddMcpToolModal = function (serverId) {
  openModal(
    "手动注册自定义 MCP 子工具",
    `
    <div class="form-row">
      <div class="form-group">
        <label>上游原始工具名 (orig_name)</label>
        <input type="text" id="mt-orig-name" placeholder="如 ad_create_user" class="mono" />
      </div>
      <div class="form-group">
        <label>初始风险定级</label>
        <select id="mt-risk">
          <option value="L1">L1 — 只读查询自动放行</option>
          <option value="L2">L2 — 中风险受控操作</option>
          <option value="L3">L3 — 生产变更（可绑定四眼复核）</option>
          <option value="BLOCKED">BLOCKED — 严禁调用</option>
        </select>
      </div>
    </div>
    <div class="form-group">
      <label>功能说明</label>
      <input type="text" id="mt-desc" placeholder="如 在指定 OU 下新建普通域用户" />
    </div>
    <div class="form-group">
      <label>参数 JSON Schema</label>
      <textarea id="mt-schema" rows="5" class="mono">{"type": "object", "properties": {"username": {"type": "string"}, "ou_path": {"type": "string"}}, "required": ["username", "ou_path"]}</textarea>
    </div>
    <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
      <input type="checkbox" id="mt-appr" /> 强制触发人工四眼复核审批
    </label>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitManualAddMcpTool(${serverId})">保存子工具</button>
    </div>
    `,
    true
  );
};

window.submitManualAddMcpTool = async function (serverId) {
  let input_schema = {};
  try {
    input_schema = JSON.parse(document.getElementById("mt-schema").value || "{}");
  } catch (_e) {
    showToast("JSON Schema 格式错误");
    return;
  }
  try {
    await apiFetch(`/api/mcp-hub/servers/${serverId}/tools`, {
      method: "POST",
      body: JSON.stringify({
        orig_name: document.getElementById("mt-orig-name").value.trim(),
        description: document.getElementById("mt-desc").value.trim(),
        risk_level: document.getElementById("mt-risk").value,
        require_approval: document.getElementById("mt-appr").checked,
        input_schema,
      }),
    });
    showToast("子工具已注册");
    closeModal();
    loadMcpHub();
  } catch (err) {
    showToast(err.message);
  }
};

function _renderParamRuleRowHtml(r = {}) {
  const rt = r.rule_type || "regex_allow";
  const pat = r.rule_type === "enum_allow" && Array.isArray(r.values) ? r.values.join(", ") : r.pattern || "";
  return `
    <div class="param-rule-row" style="display:grid;grid-template-columns:130px 155px 1fr 1fr auto;gap:6px;margin-bottom:6px;align-items:center;">
      <input type="text" class="pr-param mono" value="${escapeHtml(r.param || "")}" placeholder="参数名 如 ou_path" />
      <select class="pr-type">
        <option value="regex_allow" ${rt === "regex_allow" ? "selected" : ""}>正则白名单 (允许)</option>
        <option value="enum_allow" ${rt === "enum_allow" ? "selected" : ""}>枚举值列表 (允许)</option>
        <option value="regex_deny" ${rt === "regex_deny" ? "selected" : ""}>高危正则 (禁止)</option>
        <option value="required" ${rt === "required" ? "selected" : ""}>必填非空检查</option>
      </select>
      <input type="text" class="pr-pattern mono" value="${escapeHtml(pat)}" placeholder="如 ^OU=研发中心,.* 或 研发部,测试部" />
      <input type="text" class="pr-reason" value="${escapeHtml(r.reason || "")}" placeholder="拦截提示原因（可选）" />
      <button type="button" class="btn btn-danger btn-sm" onclick="this.parentElement.remove()">删</button>
    </div>
  `;
}

window.addParamRuleRow = function () {
  const wrap = document.getElementById("tp-rules-list");
  if (!wrap) return;
  wrap.insertAdjacentHTML("beforeend", _renderParamRuleRowHtml({}));
};

window.openMcpToolPolicyModal = function (serverId, toolId) {
  const srv = cachedMcpHubServers.find((x) => x.id === serverId);
  const t = (srv?.tools || []).find((x) => x.id === toolId);
  if (!t) return;
  const props = Object.keys((t.inputSchema || {}).properties || {});
  const rulesHtml = (t.param_rules || []).map((r) => _renderParamRuleRowHtml(r)).join("");

  openModal(
    `子工具细粒度策略与入参约束: ${t.qualified_name}`,
    `
    <div class="login-arch-note" style="margin-top:0;margin-bottom:12px;">
      支持对单个子工具独立配置风险等级、绑定双人四眼复核审批，并针对其 Schema 参数（<code>${escapeHtml(props.join(", ") || "任意参数")}</code>）设置正则/枚举白名单边界。
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>子工具风险定级</label>
        <select id="tp-risk">
          <option value="L1" ${t.risk_level === "L1" ? "selected" : ""}>L1 — 只读查询（满足权限直接放行）</option>
          <option value="L2" ${t.risk_level === "L2" ? "selected" : ""}>L2 — 中风险诊断操作</option>
          <option value="L3" ${t.risk_level === "L3" ? "selected" : ""}>L3 — 生产写/变更操作</option>
          <option value="BLOCKED" ${t.risk_level === "BLOCKED" ? "selected" : ""}>BLOCKED — 绝对红线禁止调用</option>
        </select>
      </div>
      <div class="form-group">
        <label>启用状态 & 人工四眼复核</label>
        <div style="display:flex;gap:12px;align-items:center;height:38px;">
          <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer;">
            <input type="checkbox" id="tp-enabled" ${t.enabled ? "checked" : ""} /> 启用该子工具
          </label>
          <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer;color:var(--primary);font-weight:600;">
            <input type="checkbox" id="tp-appr" ${t.require_approval ? "checked" : ""} /> 调用时强制进入四眼复核审批
          </label>
        </div>
      </div>
    </div>
    <div class="form-group">
      <label>工具功能说明</label>
      <input type="text" id="tp-desc" value="${escapeHtml(t.description || "")}" />
    </div>
    <div class="form-group">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
        <label style="margin:0;">参数级白名单与安全边界规则 (Parameter-Level ABAC)</label>
        <button type="button" class="btn btn-secondary btn-sm" onclick="addParamRuleRow()">+ 新增参数约束规则</button>
      </div>
      <div id="tp-rules-list">${rulesHtml}</div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitMcpToolPolicy(${t.id})">保存子工具策略</button>
    </div>
    `,
    true
  );
};

window.submitMcpToolPolicy = async function (toolId) {
  const param_rules = [];
  document.querySelectorAll("#tp-rules-list .param-rule-row").forEach((row) => {
    const param = row.querySelector(".pr-param")?.value.trim() || "";
    const rule_type = row.querySelector(".pr-type")?.value || "regex_allow";
    const rawPat = row.querySelector(".pr-pattern")?.value.trim() || "";
    const reason = row.querySelector(".pr-reason")?.value.trim() || "";
    if (!param) return;
    if (rule_type === "enum_allow") {
      param_rules.push({
        param,
        rule_type,
        values: rawPat.split(",").map((s) => s.trim()).filter(Boolean),
        reason,
      });
    } else {
      param_rules.push({ param, rule_type, pattern: rawPat, reason });
    }
  });

  try {
    await apiFetch(`/api/mcp-hub/tools/${toolId}`, {
      method: "PUT",
      body: JSON.stringify({
        risk_level: document.getElementById("tp-risk").value,
        enabled: document.getElementById("tp-enabled").checked,
        require_approval: document.getElementById("tp-appr").checked,
        description: document.getElementById("tp-desc").value.trim(),
        param_rules,
      }),
    });
    showToast("子工具策略与参数约束已保存");
    closeModal();
    loadMcpHub();
  } catch (err) {
    showToast(err.message);
  }
};

window.openTestMcpToolModal = function (serverId, toolId) {
  const srv = cachedMcpHubServers.find((x) => x.id === serverId);
  const t = (srv?.tools || []).find((x) => x.id === toolId);
  if (!t) return;
  const sampleArgs = {};
  Object.keys((t.inputSchema || {}).properties || {}).forEach((k) => {
    sampleArgs[k] = "";
  });
  openModal(
    `在线测试自定义 MCP 工具: ${t.qualified_name}`,
    `
    <div class="form-group">
      <label>测试调用入参 JSON（将先执行入参白名单校验，再转发上游自定义 MCP）</label>
      <textarea id="mt-test-args" rows="6" class="mono">${escapeHtml(JSON.stringify(sampleArgs, null, 2))}</textarea>
    </div>
    <div id="mt-test-result" class="hidden" style="margin-bottom:12px;"></div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">关闭</button>
      <button class="btn btn-primary" onclick="submitTestMcpTool(${t.id})">发送测试调用</button>
    </div>
    `,
    true
  );
};

window.submitTestMcpTool = async function (toolId) {
  let args = {};
  try {
    args = JSON.parse(document.getElementById("mt-test-args").value || "{}");
  } catch (_e) {
    showToast("入参 JSON 格式不正确");
    return;
  }
  const resBox = document.getElementById("mt-test-result");
  try {
    const res = await apiFetch(`/api/mcp-hub/tools/${toolId}/test`, {
      method: "POST",
      body: JSON.stringify({ arguments: args }),
    });
    resBox.innerHTML = `
      <div style="margin-bottom:6px;">
        ${
          res.blocked_by_param_guard
            ? `<span class="pill pill-blocked">入参白名单拦截 [${escapeHtml(res.rule_code)}]</span>`
            : res.success
            ? `<span class="pill pill-l1">调用成功 (${res.duration_ms}ms)</span>`
            : `<span class="pill pill-blocked">调用失败 (${res.duration_ms}ms)</span>`
        }
      </div>
      <pre class="portal-code-box" style="white-space:pre-wrap;max-height:240px;overflow-y:auto;">${escapeHtml(res.output || "")}</pre>
    `;
    resBox.classList.remove("hidden");
  } catch (err) {
    showToast(err.message);
  }
};

window.deleteMcpHubTool = async function (toolId) {
  if (!confirm("确定删除该子工具记录吗？")) return;
  try {
    await apiFetch(`/api/mcp-hub/tools/${toolId}`, { method: "DELETE" });
    showToast("子工具已删除");
    loadMcpHub();
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- Department-Level Batch Inheritance Grant Modal -------------------- */
window.openDepartmentGrantModal = async function () {
  if (!selectedOrgDeptKey) {
    showToast("请先在左侧组织架构树中点击选择一个具体的部门节点");
    return;
  }
  const src = window._selectedOrgNodeSource || selectedOrgSource || selectedOrgDeptKey.split(":")[0] || "ad";
  try {
    const [deptGrant, catalog] = await Promise.all([
      apiFetch(`/api/directory/departments/grant?source=${encodeURIComponent(src)}&dept_key=${encodeURIComponent(selectedOrgDeptKey)}`),
      apiFetch("/api/assets/catalog"),
    ]);
    cachedAssetCatalog = catalog;
    cachedAssets = [...(catalog.devices || []), ...(catalog.databases || []), ...(catalog.systems || [])];
    cachedMcpHubServers = catalog.mcps || [];

    const selTools = new Set(deptGrant.allowed_mcp_tools || []);
    const selAssets = new Set((deptGrant.allowed_asset_ids || []).map(String));
    const zonesStr = (deptGrant.allowed_zones || []).join(", ");
    const curRisk = deptGrant.max_risk_level || "";

    openModal(
      `配置部门级四大类资产继承授权: ${deptGrant.full_path}`,
      `
      <div class="login-arch-note" style="margin-top:0;margin-bottom:14px;">
        <strong>递归继承规则：</strong>在当前部门节点勾选的<strong>业务系统、MCP 服务、数据库与设备资产</strong>及风险等级，将自动向下递归继承给<strong>「${escapeHtml(deptGrant.name)}」及旗下所有子孙部门的全部员工</strong>；员工登录个人门户即可看到个人业务系统并自行创建 MCP 令牌！
      </div>
      <input type="hidden" id="dg-dept-src" value="${escapeHtml(src)}" />
      <input type="hidden" id="dg-dept-key" value="${escapeHtml(selectedOrgDeptKey)}" />
      <div class="form-row">
        <div class="form-group">
          <label>部门继承风险等级上限（取部门与员工个人等级的较高值）</label>
          <select id="dg-dept-risk">
            <option value="" ${curRisk === "" ? "selected" : ""}>不覆盖（保持员工个人默认等级 L1）</option>
            <option value="L1" ${curRisk === "L1" ? "selected" : ""}>L1 — 只读查询</option>
            <option value="L2" ${curRisk === "L2" ? "selected" : ""}>L2 — 允许中风险探测操作</option>
            <option value="L3" ${curRisk === "L3" ? "selected" : ""}>L3 — 允许提交受控生产变更（受审批约束）</option>
          </select>
        </div>
        <div class="form-group">
          <label>按安全域批量授权该部门（逗号分隔，可选）</label>
          <input type="text" id="dg-dept-zones" value="${escapeHtml(zonesStr)}" placeholder="如 test-zone, dev-db" />
        </div>
      </div>
      ${buildUnifiedAssetGrantHtml("dg-dept", catalog, selAssets, selTools)}
      <div class="modal-footer">
        <button class="btn btn-secondary" onclick="closeModal()">取消</button>
        <button class="btn btn-primary" onclick="submitDepartmentGrant()">保存部门级资产授权</button>
      </div>
      `,
      true
    );
  } catch (err) {
    showToast(err.message);
  }
};

window.submitDepartmentGrant = async function () {
  const identity_source = document.getElementById("dg-dept-src").value;
  const dept_key = document.getElementById("dg-dept-key").value;
  const max_risk_level = document.getElementById("dg-dept-risk").value;
  const allowed_mcp_tools = Array.from(document.querySelectorAll(".dg-dept-tool-chk:checked")).map((el) => el.value);
  const allowed_asset_ids = Array.from(document.querySelectorAll(".dg-dept-asset-chk:checked")).map((el) =>
    el.value === "*" ? "*" : Number(el.value)
  );
  const allowed_zones = (document.getElementById("dg-dept-zones").value || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  try {
    await apiFetch("/api/directory/departments/grant", {
      method: "PUT",
      body: JSON.stringify({
        identity_source,
        dept_key,
        allowed_mcp_tools,
        allowed_asset_ids,
        allowed_zones,
        max_risk_level,
      }),
    });
    showToast("部门级批量继承授权已保存，旗下员工已自动生效");
    closeModal();
    loadDirectoryCenter();
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- Universal Table Resizer & Pagination Engine (v2.3.0) -------------------- */
const ENHANCED_TABLE_STATE = {};

function _applyTableSavedDimensions(tbodyId, table, wrap) {
  const prefs = _getTablePrefs(tbodyId);
  if (prefs.heightPx && wrap) {
    const h = Math.max(160, Math.min(1200, Number(prefs.heightPx)));
    wrap.style.height = `${h}px`;
    wrap.style.maxHeight = `${h}px`;
  } else if (wrap) {
    wrap.style.height = "";
    wrap.style.maxHeight = "";
  }

  const ths = Array.from(table.querySelectorAll("thead th"));
  if (Array.isArray(prefs.colWidths) && prefs.colWidths.length === ths.length) {
    table.classList.add("is-col-resized");
    let totalW = 0;
    ths.forEach((th, idx) => {
      const w = Math.max(56, Number(prefs.colWidths[idx]) || 120);
      th.style.width = `${w}px`;
      th.style.minWidth = `${w}px`;
      totalW += w;
    });
    table.style.width = `${totalW}px`;
  } else {
    table.classList.remove("is-col-resized");
    table.style.width = "";
    ths.forEach((th) => {
      th.style.width = "";
      th.style.minWidth = "";
    });
  }
}

window.resetTableLayoutPrefs = function (tbodyId) {
  const cur = _getTablePrefs(tbodyId);
  _saveTablePrefs(tbodyId, { colWidths: null, heightPx: null, pageSize: cur.pageSize || 20 });
  const tbody = document.getElementById(tbodyId);
  const table = tbody?.closest("table");
  const wrap = table?.closest(".table-wrap");
  if (table && wrap) {
    _applyTableSavedDimensions(tbodyId, table, wrap);
  }
  showToast("表格列宽与高度已恢复默认");
};

function _attachColumnResizers(tbodyId, table) {
  const ths = Array.from(table.querySelectorAll("thead th"));
  ths.forEach((th, colIdx) => {
    if (th.querySelector(".col-resize-handle")) return;
    const handle = document.createElement("div");
    handle.className = "col-resize-handle";
    handle.title = "左右拖拽调整列宽";
    th.appendChild(handle);

    handle.addEventListener("mousedown", (e) => {
      e.preventDefault();
      e.stopPropagation();
      handle.classList.add("active");

      // Snapshot current rendered widths of ALL columns before locking table-layout: fixed
      const widths = ths.map((cell) => Math.max(56, Math.round(cell.getBoundingClientRect().width)));
      table.classList.add("is-col-resized");
      ths.forEach((cell, i) => {
        cell.style.width = `${widths[i]}px`;
        cell.style.minWidth = `${widths[i]}px`;
      });

      const startX = e.clientX;
      const startColW = widths[colIdx];

      const onMove = (ev) => {
        const delta = ev.clientX - startX;
        const nextW = Math.max(56, startColW + delta);
        widths[colIdx] = nextW;
        th.style.width = `${nextW}px`;
        th.style.minWidth = `${nextW}px`;
        const totalW = widths.reduce((acc, v) => acc + v, 0);
        table.style.width = `${totalW}px`;
      };

      const onUp = () => {
        handle.classList.remove("active");
        document.removeEventListener("mousemove", onMove);
        document.removeEventListener("mouseup", onUp);
        _saveTablePrefs(tbodyId, { colWidths: widths });
      };

      document.addEventListener("mousemove", onMove);
      document.addEventListener("mouseup", onUp);
    });
  });
}

function _attachHeightResizer(tbodyId, wrap) {
  if (wrap.nextElementSibling?.classList.contains("table-height-resizer")) {
    return wrap.nextElementSibling;
  }
  const resizer = document.createElement("div");
  resizer.className = "table-height-resizer";
  resizer.title = "上下拖拽调整表格显示高度";
  wrap.insertAdjacentElement("afterend", resizer);

  resizer.addEventListener("mousedown", (e) => {
    e.preventDefault();
    resizer.classList.add("active");
    const startY = e.clientY;
    const startH = Math.max(160, Math.round(wrap.getBoundingClientRect().height));

    const onMove = (ev) => {
      const nextH = Math.max(160, Math.min(1200, startH + (ev.clientY - startY)));
      wrap.style.height = `${nextH}px`;
      wrap.style.maxHeight = `${nextH}px`;
    };

    const onUp = () => {
      resizer.classList.remove("active");
      document.removeEventListener("mousemove", onMove);
      document.removeEventListener("mouseup", onUp);
      const finalH = Math.max(160, Math.round(wrap.getBoundingClientRect().height));
      _saveTablePrefs(tbodyId, { heightPx: finalH });
    };

    document.addEventListener("mousemove", onMove);
    document.addEventListener("mouseup", onUp);
  });
  return resizer;
}

window.setEnhancedTablePage = function (tbodyId, nextPage) {
  const st = ENHANCED_TABLE_STATE[tbodyId];
  if (!st) return;
  st.page = Math.max(1, Number(nextPage) || 1);
  _renderEnhancedTablePage(tbodyId);
};

window.setEnhancedTablePageSize = function (tbodyId, nextSize) {
  const st = ENHANCED_TABLE_STATE[tbodyId];
  if (!st) return;
  const ps = [10, 20, 50, 100].includes(Number(nextSize)) ? Number(nextSize) : 20;
  st.pageSize = ps;
  st.page = 1;
  _saveTablePrefs(tbodyId, { pageSize: ps });
  _renderEnhancedTablePage(tbodyId);
};

function _isEmptyPlaceholderRow(tr) {
  const tds = tr.children;
  return tds.length === 1 && Number(tds[0].getAttribute("colspan") || "1") > 1;
}

function _renderEnhancedTablePage(tbodyId) {
  const st = ENHANCED_TABLE_STATE[tbodyId];
  if (!st) return;
  const { tbody, pagerEl } = st;
  const allRows = Array.from(tbody.children).filter((el) => el.tagName === "TR");
  const isPlaceholderOnly = allRows.length === 1 && _isEmptyPlaceholderRow(allRows[0]);
  const dataRows = isPlaceholderOnly ? [] : allRows;
  const total = dataRows.length;

  const pageSize = st.pageSize || 20;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  if (st.page > totalPages) st.page = totalPages;
  if (st.page < 1) st.page = 1;

  if (!isPlaceholderOnly) {
    const startIdx = (st.page - 1) * pageSize;
    const endIdx = startIdx + pageSize;
    dataRows.forEach((tr, idx) => {
      tr.style.display = idx >= startIdx && idx < endIdx ? "" : "none";
    });
  } else {
    allRows[0].style.display = "";
  }

  if (!pagerEl) return;
  const showStart = total ? (st.page - 1) * pageSize + 1 : 0;
  const showEnd = total ? Math.min(total, st.page * pageSize) : 0;
  const nums = _buildPageNumbers(st.page, totalPages)
    .map((p) =>
      p === "..."
        ? `<span style="padding:0 4px;">...</span>`
        : `<button type="button" class="table-page-num-btn ${p === st.page ? "active" : ""}" onclick="setEnhancedTablePage('${tbodyId}', ${p})">${p}</button>`
    )
    .join("");

  pagerEl.innerHTML = `
    <div>${total ? `显示第 <strong class="mono">${showStart} - ${showEnd}</strong> 条 · ` : ""}共 <strong class="mono">${total}</strong> 条 · 第 <strong class="mono">${st.page} / ${totalPages}</strong> 页</div>
    <div class="table-pager-controls">
      <select class="table-pager-size" onchange="setEnhancedTablePageSize('${tbodyId}', this.value)" aria-label="每页显示条数">
        <option value="10" ${pageSize === 10 ? "selected" : ""}>10 条 / 页</option>
        <option value="20" ${pageSize === 20 ? "selected" : ""}>20 条 / 页</option>
        <option value="50" ${pageSize === 50 ? "selected" : ""}>50 条 / 页</option>
        <option value="100" ${pageSize === 100 ? "selected" : ""}>100 条 / 页</option>
      </select>
      <button type="button" class="btn btn-secondary btn-sm" ${st.page <= 1 ? "disabled" : ""} onclick="setEnhancedTablePage('${tbodyId}', 1)">首页</button>
      <button type="button" class="btn btn-secondary btn-sm" ${st.page <= 1 ? "disabled" : ""} onclick="setEnhancedTablePage('${tbodyId}', ${st.page - 1})">上一页</button>
      ${nums}
      <button type="button" class="btn btn-secondary btn-sm" ${st.page >= totalPages ? "disabled" : ""} onclick="setEnhancedTablePage('${tbodyId}', ${st.page + 1})">下一页</button>
      <button type="button" class="btn btn-secondary btn-sm" ${st.page >= totalPages ? "disabled" : ""} onclick="setEnhancedTablePage('${tbodyId}', ${totalPages})">末页</button>
      <span style="display:inline-flex;align-items:center;gap:4px;">
        跳至 <input type="number" min="1" max="${totalPages}" value="${st.page}" class="table-pager-jump" onkeydown="if(event.key==='Enter'){setEnhancedTablePage('${tbodyId}', this.value)}" /> 页
      </span>
      <button type="button" class="btn btn-secondary btn-sm" onclick="resetTableLayoutPrefs('${tbodyId}')">重置列宽/高度</button>
    </div>
  `;
}

window.initAllEnhancedTables = function () {
  document.querySelectorAll(".table-wrap > table").forEach((table) => {
    const tbody = table.querySelector("tbody[id]");
    if (!tbody) return;
    const tbodyId = tbody.id;
    const wrap = table.closest(".table-wrap");
    if (!wrap || table.dataset.enhanced === "1") return;
    table.dataset.enhanced = "1";

    _attachColumnResizers(tbodyId, table);
    const heightResizer = _attachHeightResizer(tbodyId, wrap);
    _applyTableSavedDimensions(tbodyId, table, wrap);

    // `dir-users-tbody` uses server-side pagination (`#dir-pagination-bar`)
    if (tbodyId === "dir-users-tbody") return;

    const prefs = _getTablePrefs(tbodyId);
    const initPageSize = [10, 20, 50, 100].includes(Number(prefs.pageSize)) ? Number(prefs.pageSize) : 20;

    let pagerEl = heightResizer.nextElementSibling;
    if (!pagerEl || !pagerEl.classList.contains("table-pager-bar")) {
      pagerEl = document.createElement("div");
      pagerEl.className = "table-pager-bar";
      heightResizer.insertAdjacentElement("afterend", pagerEl);
    }

    ENHANCED_TABLE_STATE[tbodyId] = {
      tbody,
      pagerEl,
      page: 1,
      pageSize: initPageSize,
    };

    const obs = new MutationObserver(() => {
      _renderEnhancedTablePage(tbodyId);
    });
    obs.observe(tbody, { childList: true });
    _renderEnhancedTablePage(tbodyId);
  });
};

/* Boot */
initAllEnhancedTables();
if (authToken) {
  enterApp();
} else if (portalToken) {
  enterPortal();
}
