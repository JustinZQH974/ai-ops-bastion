/* Frontend Control Plane, Multi-Theme UI Engine & AD/Feishu User-Asset Matching for AI Ops Bastion v0.8.0 */

let authToken = localStorage.getItem("bastion_jwt") || "";
let currentTheme = localStorage.getItem("bastion_ui_theme") || "tactical-dark";
let currentUser = null;
let cachedAssets = [];
let cachedSkills = [];
let cachedUsers = [];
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

function logout() {
  stopReplayTimer();
  if (dashboardTimer) {
    clearInterval(dashboardTimer);
    dashboardTimer = null;
  }
  authToken = "";
  localStorage.removeItem("bastion_jwt");
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
}

document.getElementById("logout-btn").addEventListener("click", logout);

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
    authToken = res.access_token;
    localStorage.setItem("bastion_jwt", authToken);
    document.getElementById("login-pass").value = "";
    enterApp();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

window.switchTabProgrammatically = function (tab) {
  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tab);
  });
  document.querySelectorAll(".tab-section").forEach((sec) => sec.classList.add("hidden"));
  document.getElementById(`tab-${tab}`)?.classList.remove("hidden");
  if (tab === "dashboard") loadDashboard();
  if (tab === "overview") loadOverview();
  if (tab === "assets") loadAssets();
  if (tab === "directory") loadDirectoryCenter();
  if (tab === "agents") loadAgents();
  if (tab === "guardrails") loadDangerGuardrails();
  if (tab === "skills") loadSkills();
  if (tab === "approvals") loadApprovals();
  if (tab === "replays") loadSessions();
  if (tab === "audits") loadAudits();
  if (tab === "iam") loadIamCenter();
};

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchTabProgrammatically(btn.dataset.tab));
});

function riskPill(level) {
  const cls = "pill-" + String(level || "").toLowerCase();
  return `<span class="pill ${escapeHtml(cls)}">${escapeHtml(level)}</span>`;
}

async function enterApp() {
  try {
    currentUser = await apiFetch("/api/auth/me");
  } catch (_e) {
    return;
  }
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");

  document.getElementById("cu-name").textContent = currentUser.display_name || currentUser.username;
  document.getElementById("cu-role").textContent = currentUser.role;
  document.getElementById("cu-source").textContent = String(currentUser.auth_source || "local").toUpperCase();
  document.getElementById("cu-pwd-link").classList.toggle("hidden", currentUser.auth_source !== "local");
  document.getElementById("nav-iam-item").classList.toggle("hidden", currentUser.role !== "admin");

  await loadDashboard();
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
    document.getElementById("sidebar-version").textContent = d.version || "v0.8.0";
    document.getElementById("topbar-updated-at").textContent = `更新于 ${d.generated_at}`;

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
      name: "高危操作自动拦截引擎",
      sub: `${kpis.enabled_danger_rules || 0} 条生效规则` + (posture.block_all_l3 ? " · 封网模式开启" : ""),
      on: !!posture.danger_guard_enabled,
      tab: "guardrails",
    },
    {
      name: "飞书机器人动态 MFA 认证",
      sub: posture.mcp_mfa_enabled ? "调用前动态 OTP 验证中" : "当前关闭（按需开启）",
      on: !!posture.mcp_mfa_enabled,
      tab: "iam",
    },
    {
      name: "AD 域人员与资产匹配目录",
      sub: posture.ad_dir_enabled ? "已对接 AD 同步员工与域口令核验" : "未开启 AD 人员目录同步",
      on: !!posture.ad_dir_enabled,
      tab: "directory",
    },
    {
      name: "飞书通讯录人员与资产匹配",
      sub: posture.feishu_dir_enabled ? "已对接飞书成员与设备授权匹配" : "未开启飞书人员目录同步",
      on: !!posture.feishu_dir_enabled,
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

/* -------------------- Multi-Protocol & SQL Assets -------------------- */
async function loadAssets() {
  try {
    cachedAssets = await apiFetch("/api/assets");
    const tbody = document.getElementById("assets-tbody");
    if (!cachedAssets.length) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);">尚未纳管任何基础设施资产，请点击右上角按钮添加</td></tr>`;
      return;
    }
    tbody.innerHTML = cachedAssets
      .map((a) => {
        const cs = a.credential_summary || {};
        const credDesc = cs.has_private_key
          ? "SSH私钥已加密"
          : cs.has_password
          ? `账号(${escapeHtml(cs.username || "-")})口令已加密`
          : cs.has_token || cs.has_api_key
          ? `API凭据(${escapeHtml(cs.auth_type || "token")})已加密`
          : "未配置密钥";
        const protoBadge =
          a.protocol === "sql" && a.extra_config && a.extra_config.db_engine
            ? `sql · ${a.extra_config.db_engine}`
            : a.protocol;
        return `<tr>
          <td class="mono">#${a.id}</td>
          <td><strong>${escapeHtml(a.name)}</strong><div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(a.description)}</div></td>
          <td>${escapeHtml(a.category)}</td>
          <td><span class="pill pill-proto">${escapeHtml(protoBadge)}</span></td>
          <td class="mono">${escapeHtml(a.host)}:${a.port}</td>
          <td><code>${escapeHtml(a.zone)}</code></td>
          <td style="color:#34d399;font-size:12px;">${credDesc}</td>
          <td>
            <button class="btn btn-secondary btn-sm" onclick="testAsset(${a.id})">连通探测</button>
            <button class="btn btn-danger btn-sm" onclick="removeAsset(${a.id})">移除</button>
          </td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

function renderProtoFields(proto) {
  if (proto === "ssh") {
    return `
      <div class="form-row">
        <div class="form-group"><label>SSH 用户名</label><input type="text" id="f-user" value="root" /></div>
        <div class="form-group"><label>SSH 密码（或留空改用私钥）</label><input type="password" id="f-pass" /></div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label>通道模式</label>
          <select id="f-ssh-mode">
            <option value="exec">Linux 标准 Exec 模式</option>
            <option value="shell">网络/安全设备交互式 Shell 模式</option>
          </select>
        </div>
        <div class="form-group">
          <label>设备去分页指令（仅交互 Shell 可选）</label>
          <input type="text" id="f-paging" placeholder="如 screen-length 0 temporary 或 terminal length 0" />
        </div>
      </div>
      <div class="form-group"><label>SSH 私钥 PEM（可选）</label><textarea id="f-pkey" rows="3" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></div>
    `;
  }
  if (proto === "winrm") {
    return `
      <div class="form-row">
        <div class="form-group"><label>Windows 管理员用户名</label><input type="text" id="f-user" value="Administrator" /></div>
        <div class="form-group"><label>密码</label><input type="password" id="f-pass" /></div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label>WinRM 认证协议</label>
          <select id="f-transport">
            <option value="ntlm">NTLM（推荐）</option>
            <option value="basic">Basic</option>
          </select>
        </div>
        <div class="form-group">
          <label>HTTPS 加密通道</label>
          <select id="f-ssl"><option value="false">HTTP (5985)</option><option value="true">HTTPS (5986)</option></select>
        </div>
      </div>
    `;
  }
  if (proto === "telnet") {
    return `
      <div class="form-row">
        <div class="form-group"><label>登录用户名（可选）</label><input type="text" id="f-user" /></div>
        <div class="form-group"><label>登录密码</label><input type="password" id="f-pass" /></div>
      </div>
      <div class="form-group">
        <label>去分页指令（可选）</label>
        <input type="text" id="f-paging" placeholder="如 terminal length 0" />
      </div>
    `;
  }
  if (proto === "sql") {
    return `
      <div class="form-row">
        <div class="form-group">
          <label>数据库引擎类型</label>
          <select id="f-db-engine" onchange="onSqlEngineChange()">
            <option value="postgresql">PostgreSQL (5432)</option>
            <option value="mysql">MySQL / MariaDB (3306)</option>
            <option value="sqlserver">SQL Server (1433)</option>
            <option value="oracle">Oracle Database (1521)</option>
          </select>
        </div>
        <div class="form-group">
          <label>默认数据库名 / Oracle Service Name</label>
          <input type="text" id="f-dbname" placeholder="如 postgres / mydb / ORCL" />
        </div>
      </div>
      <div class="form-row">
        <div class="form-group"><label>数据库账号</label><input type="text" id="f-user" placeholder="建议配置最小权限只读或运维账号" /></div>
        <div class="form-group"><label>数据库密码</label><input type="password" id="f-pass" /></div>
      </div>
      <div class="form-group">
        <label>Oracle SID（仅老版本 Oracle 按 SID 连接时选填，Service Name 留空即可）</label>
        <input type="text" id="f-ora-sid" placeholder="可选，默认留空使用 Service Name" />
      </div>
    `;
  }
  return `
    <div class="form-row">
      <div class="form-group">
        <label>协议头 (Scheme)</label>
        <select id="f-scheme"><option value="https">HTTPS</option><option value="http">HTTP</option></select>
      </div>
      <div class="form-group">
        <label>认证注入类型</label>
        <select id="f-auth-type">
          <option value="bearer">Bearer Token</option>
          <option value="api_key_header">自定义 Header API-Key</option>
          <option value="basic">HTTP Basic Auth</option>
        </select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>Token / API Key / Basic密码</label><input type="password" id="f-token" /></div>
      <div class="form-group"><label>Header 名称 或 Basic 用户名</label><input type="text" id="f-header-user" placeholder="如 X-API-Key 或 admin" /></div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>基础路径前缀 (可选)</label><input type="text" id="f-basepath" placeholder="如 /api/v1" /></div>
      <div class="form-group"><label>连通探测路径</label><input type="text" id="f-healthpath" value="/" /></div>
    </div>
  `;
}

function openAssetModal() {
  openModal(
    "纳管基础设施设备 / 数据库 / 云平台资产",
    `
    <div class="form-row">
      <div class="form-group"><label>资产名称</label><input type="text" id="a-name" placeholder="如 prod-linux-01 / prod-pg-db01" /></div>
      <div class="form-group">
        <label>设备/系统类别</label>
        <select id="a-cat">
          <option value="linux">Linux 服务器</option>
          <option value="windows">Windows 服务器</option>
          <option value="database">数据库系统 (MySQL/PG/SQL Server/Oracle)</option>
          <option value="network">网络设备 (交换机/路由器)</option>
          <option value="security">安全设备 (防火墙/WAF/态势)</option>
          <option value="cloud">云平台 API 网关</option>
          <option value="virtualization">虚拟化平台 (vCenter/PVE/KVM)</option>
        </select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>对接协议</label>
        <select id="a-proto" onchange="onProtoChange()">
          <option value="ssh">SSH (Linux / 网络安全 CLI)</option>
          <option value="winrm">WinRM (Windows PowerShell)</option>
          <option value="sql">SQL 数据库直连 (MySQL / PG / MSSQL / Oracle)</option>
          <option value="api">REST API (云平台 / 安全设备)</option>
          <option value="telnet">Telnet (传统网络终端)</option>
        </select>
      </div>
      <div class="form-group"><label>所属安全域 (Zone)</label><input type="text" id="a-zone" value="prod-core" /></div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>主机 IP 或域名</label><input type="text" id="a-host" placeholder="example.internal 或 IP" /></div>
      <div class="form-group"><label>端口</label><input type="number" id="a-port" value="22" /></div>
    </div>
    <div id="proto-dynamic-fields">${renderProtoFields("ssh")}</div>
    <div class="form-group"><label>用途备注</label><input type="text" id="a-desc" placeholder="承载核心业务说明" /></div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitAsset()">加密保存资产</button>
    </div>
  `
  );
}

window.onProtoChange = function () {
  const proto = document.getElementById("a-proto").value;
  const portMap = { ssh: 22, winrm: 5985, sql: 5432, api: 443, telnet: 23 };
  document.getElementById("a-port").value = portMap[proto] || 22;
  if (proto === "sql") document.getElementById("a-cat").value = "database";
  document.getElementById("proto-dynamic-fields").innerHTML = renderProtoFields(proto);
};

window.onSqlEngineChange = function () {
  const eng = document.getElementById("f-db-engine")?.value;
  const dbPorts = { postgresql: 5432, mysql: 3306, sqlserver: 1433, oracle: 1521 };
  if (eng && dbPorts[eng]) document.getElementById("a-port").value = dbPorts[eng];
};

window.submitAsset = async function () {
  const proto = document.getElementById("a-proto").value;
  let credentials = {};
  let extra_config = {};

  if (proto === "ssh") {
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
      scheme: document.getElementById("f-scheme").value,
      base_path: document.getElementById("f-basepath").value.trim(),
      health_path: document.getElementById("f-healthpath").value.trim() || "/",
      verify_ssl: false,
    };
  }

  try {
    await apiFetch("/api/assets", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("a-name").value.trim(),
        category: document.getElementById("a-cat").value,
        protocol: proto,
        host: document.getElementById("a-host").value.trim(),
        port: Number(document.getElementById("a-port").value),
        zone: document.getElementById("a-zone").value.trim() || "default",
        description: document.getElementById("a-desc").value.trim(),
        credentials,
        extra_config,
      }),
    });
    closeModal();
    showToast("资产已加密纳管");
    loadAssets();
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

/* -------------------- MCP Agents Authorization -------------------- */
async function loadAgents() {
  try {
    const [list, dirUsers] = await Promise.all([apiFetch("/api/agents"), apiFetch("/api/directory/users")]);
    cachedAgents = list;
    cachedDirectoryUsers = dirUsers;
    const tbody = document.getElementById("agents-tbody");
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="10" style="text-align:center;color:var(--text-muted);">尚未创建对外智能体授权，请点击右上角签发 MCP Token</td></tr>`;
      return;
    }
    const mfaLabelMap = {
      inherit: '<span class="pill pill-proto">跟随全局</span>',
      always: '<span class="pill pill-l3">强制开启</span>',
      disabled: '<span class="pill pill-l2">豁免关闭</span>',
    };
    tbody.innerHTML = list
      .map((ag) => {
        let userMatchBadge = '<span class="pill pill-l2">共享通道</span>';
        if (ag.bound_user_summary) {
          const bu = ag.bound_user_summary;
          userMatchBadge = `<span class="pill pill-l1">专属绑定: ${escapeHtml(bu.display_name || bu.username)} (${escapeHtml(String(bu.identity_source).toUpperCase())})</span>`;
        } else if (ag.require_user_match) {
          userMatchBadge = '<span class="pill pill-l3">强制按人员匹配</span>';
        }
        return `<tr>
          <td class="mono">#${ag.id}</td>
          <td><strong>${escapeHtml(ag.name)}</strong><div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(ag.description || ag.last_used_at || "")}</div></td>
          <td><code>${escapeHtml(ag.token_prefix)}</code></td>
          <td>${userMatchBadge}</td>
          <td>${riskPill(ag.max_risk_level)}</td>
          <td>${ag.require_l3_approval ? '<span class="pill pill-l1">强制审批</span>' : '<span class="pill pill-l2">自动放行</span>'}</td>
          <td>${mfaLabelMap[ag.mfa_policy || "inherit"] || mfaLabelMap.inherit}${ag.mfa_recipient ? `<div class="mono" style="font-size:11px;color:var(--text-muted);">${escapeHtml(ag.mfa_recipient)}</div>` : ""}</td>
          <td><code>${escapeHtml((ag.allowed_zones || []).join(", "))}</code></td>
          <td class="mono">${ag.rate_limit_per_min}/min</td>
          <td>
            <button class="btn btn-secondary btn-sm" onclick="openAgentModal(${ag.id})">编辑策略</button>
            <button class="btn btn-secondary btn-sm" onclick="showMcpGuide('${escapeHtml(ag.name)}', '<YOUR_AGENT_TOKEN>')">接入配置</button>
            <button class="btn btn-secondary btn-sm" onclick="rotateToken(${ag.id}, '${escapeHtml(ag.name)}')">轮换</button>
            <button class="btn btn-danger btn-sm" onclick="removeAgent(${ag.id})">吊销</button>
          </td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

window.onAgentMatchModeChange = function () {
  const m = document.getElementById("ag-match-mode")?.value || "require_match";
  document.getElementById("ag-bound-user-wrap")?.classList.toggle("hidden", m !== "bound_user");
};

window.openAgentModal = async function (editId = null) {
  if (!cachedDirectoryUsers.length) {
    try {
      cachedDirectoryUsers = await apiFetch("/api/directory/users");
    } catch (_e) {}
  }
  const ag = editId ? cachedAgents.find((x) => x.id === editId) : null;
  const isEdit = !!ag;
  const initMode = ag
    ? ag.bound_user_id
      ? "bound_user"
      : ag.require_user_match
      ? "require_match"
      : "agent_only"
    : "require_match";

  const userOptions = cachedDirectoryUsers.length
    ? cachedDirectoryUsers
        .map(
          (u) =>
            `<option value="${u.id}" ${ag?.bound_user_id === u.id ? "selected" : ""}>[${escapeHtml(u.identity_source.toUpperCase())}] ${escapeHtml(u.display_name)} (${escapeHtml(u.username)})</option>`
        )
        .join("")
    : `<option value="">尚未同步或录入企业授权人员，请先前往「人员与资产授权匹配」添加</option>`;

  openModal(
    isEdit ? `编辑智能体授权策略: ${ag.name}` : "签发外部智能体 MCP 接入授权",
    `
    <div class="form-group"><label>智能体标识名称</label><input type="text" id="ag-name" value="${escapeHtml(ag?.name || "")}" placeholder="如 noc-巡检智能体 / 飞书运维助手" /></div>
    <div class="form-row">
      <div class="form-group">
        <label>人员与资产授权匹配策略（核心权限收敛）</label>
        <select id="ag-match-mode" onchange="onAgentMatchModeChange()">
          <option value="require_match" ${initMode === "require_match" ? "selected" : ""}>强制按人员匹配（凭 X-Bastion-User / 飞书 OpenID / 工具认证匹配员工权限）</option>
          <option value="bound_user" ${initMode === "bound_user" ? "selected" : ""}>专属绑定指定员工（一人一 Token，严格锁定该 AD/飞书员工授权资产与 MCP）</option>
          <option value="agent_only" ${initMode === "agent_only" ? "selected" : ""}>不区分人员（仅按智能体自身权限运行，适用于后台定时巡检）</option>
        </select>
      </div>
      <div class="form-group ${initMode === "bound_user" ? "" : "hidden"}" id="ag-bound-user-wrap">
        <label>选择绑定的企业人员（AD / 飞书目录）</label>
        <select id="ag-bound-uid">${userOptions}</select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>智能体通道最高风险上限</label>
        <select id="ag-level">
          <option value="L1" ${ag?.max_risk_level === "L1" ? "selected" : ""}>L1 — 仅允许只读巡检与日志排查（推荐默认）</option>
          <option value="L2" ${ag?.max_risk_level === "L2" ? "selected" : ""}>L2 — 允许只读 + 网络探测 / EXPLAIN 预检</option>
          <option value="L3" ${ag?.max_risk_level === "L3" ? "selected" : ""}>L3 — 允许发起生产变更请求</option>
        </select>
      </div>
      <div class="form-group">
        <label>L3 变更带外人工审批</label>
        <select id="ag-approval">
          <option value="true" ${ag?.require_l3_approval !== false ? "selected" : ""}>强制挂起并由人工审批（强烈推荐）</option>
          <option value="false" ${ag?.require_l3_approval === false ? "selected" : ""}>允许直接执行（仅限受控自愈场景）</option>
        </select>
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>飞书动态 MFA 二次认证策略</label>
        <select id="ag-mfa-policy">
          <option value="inherit" ${(ag?.mfa_policy || "inherit") === "inherit" ? "selected" : ""}>跟随全局管理员开关（推荐默认）</option>
          <option value="always" ${ag?.mfa_policy === "always" ? "selected" : ""}>该智能体始终强制要求飞书 MFA</option>
          <option value="disabled" ${ag?.mfa_policy === "disabled" ? "selected" : ""}>豁免 MFA（适用于无人值守定时巡检）</option>
        </select>
      </div>
      <div class="form-group">
        <label>专属飞书接收人（可选覆盖匹配员工邮箱 / OpenID）</label>
        <input type="text" id="ag-mfa-rec" value="${escapeHtml(ag?.mfa_recipient || "")}" placeholder="留空则优先推送给当前匹配的飞书/AD员工" />
      </div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>允许访问的安全域（逗号分隔，* 代表不限安全域，再与人员授权取交集）</label><input type="text" id="ag-zones" value="${escapeHtml((ag?.allowed_zones || ["*"]).join(", "))}" /></div>
      <div class="form-group"><label>速率熔断阈值（每分钟最大调用次数）</label><input type="number" id="ag-rate" value="${ag?.rate_limit_per_min || 30}" /></div>
    </div>
    <div class="form-group"><label>用途说明</label><input type="text" id="ag-desc" value="${escapeHtml(ag?.description || "")}" placeholder="对接外部智能体平台说明" /></div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitAgent(${isEdit ? ag.id : "null"})">${isEdit ? "保存授权策略" : "生成专属 MCP Token"}</button>
    </div>
    `
  );
};

window.submitAgent = async function (editId = null) {
  const zones = document
    .getElementById("ag-zones")
    .value.split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const matchMode = document.getElementById("ag-match-mode").value;
  let bound_user_id = null;
  let require_user_match = false;
  if (matchMode === "bound_user") {
    const rawUid = Number(document.getElementById("ag-bound-uid")?.value || 0);
    if (!rawUid) {
      showToast("请先选择要绑定的企业授权人员");
      return;
    }
    bound_user_id = rawUid;
    require_user_match = true;
  } else if (matchMode === "require_match") {
    require_user_match = true;
  }

  const payload = {
    name: document.getElementById("ag-name").value.trim(),
    max_risk_level: document.getElementById("ag-level").value,
    require_l3_approval: document.getElementById("ag-approval").value === "true",
    mfa_policy: document.getElementById("ag-mfa-policy").value,
    mfa_recipient: document.getElementById("ag-mfa-rec").value.trim(),
    bound_user_id,
    require_user_match,
    allowed_zones: zones.length ? zones : ["*"],
    rate_limit_per_min: Number(document.getElementById("ag-rate").value) || 30,
    description: document.getElementById("ag-desc").value.trim(),
  };

  try {
    if (editId) {
      await apiFetch(`/api/agents/${editId}`, { method: "PUT", body: JSON.stringify(payload) });
      closeModal();
      showToast("智能体授权策略已更新");
      loadAgents();
    } else {
      const created = await apiFetch("/api/agents", { method: "POST", body: JSON.stringify(payload) });
      loadAgents();
      showMcpGuide(created.name, created.plain_token);
    }
  } catch (err) {
    showToast(err.message);
  }
};

window.showMcpGuide = function (agentName, token) {
  const baseUrl = window.location.origin;
  const streamCfg = JSON.stringify(
    {
      mcpServers: {
        "ai-ops-bastion": {
          url: `${baseUrl}/mcp`,
          headers: {
            Authorization: `Bearer ${token}`,
            "X-Bastion-User": "<可选: AD域账号 / 企业邮箱 / 飞书open_id>",
          },
        },
      },
    },
    null,
    2
  );
  const sseUrl = `${baseUrl}/mcp/sse?token=${token}&user=<AD域账号或飞书open_id>`;
  openModal(
    `智能体 [${agentName}] MCP 接入与人员身份传递指南`,
    `
    <p style="color:#fbbf24;font-size:13px;margin-bottom:12px;">请妥善复制保存下方专属 Token（平台数据库仅存储 SHA-256 哈希，关闭窗口后不再明文展示）：</p>
    <div class="form-group">
      <label>专属 Agent MCP Token</label>
      <input type="text" readonly value="${escapeHtml(token)}" onclick="this.select()" style="font-family:var(--font-mono);color:#34d399;" />
    </div>
    <div class="form-group">
      <label>方式一：Streamable HTTP 配置（支持通过 X-Bastion-User 传递当前操作员工身份）</label>
      <pre class="code-block">${escapeHtml(streamCfg)}</pre>
    </div>
    <div class="form-group">
      <label>方式二：SSE 单 URL 直连（支持 URL 参数 user= 传递员工标识，或在对话中调用 bastion_authenticate_user）</label>
      <pre class="code-block">${escapeHtml(sseUrl)}</pre>
    </div>
    `
  );
};

window.rotateToken = async function (id, name) {
  if (!confirm(`确定轮换智能体 [${name}] 的 Token 吗？旧 Token 将立即失效。`)) return;
  try {
    const res = await apiFetch(`/api/agents/${id}/rotate-token`, { method: "POST" });
    loadAgents();
    showMcpGuide(name, res.plain_token);
  } catch (err) {
    showToast(err.message);
  }
};

window.removeAgent = async function (id) {
  if (!confirm(`确定吊销并删除智能体授权 #${id} 吗？`)) return;
  try {
    await apiFetch(`/api/agents/${id}`, { method: "DELETE" });
    showToast("智能体授权已吊销");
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
async function loadApprovals() {
  try {
    const rows = await apiFetch("/api/approvals");
    const tbody = document.getElementById("approvals-tbody");
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);">当前没有 L3 变更审批记录</td></tr>`;
      return;
    }
    tbody.innerHTML = rows
      .map((r) => {
        const payloadText = JSON.stringify(r.payload);
        const actions =
          r.status === "pending"
            ? `<button class="btn btn-success btn-sm" onclick="reviewTicket(${r.id}, 'approve')">批准并执行</button>
               <button class="btn btn-danger btn-sm" onclick="reviewTicket(${r.id}, 'reject')">驳回</button>`
            : `<button class="btn btn-secondary btn-sm" onclick='showApprovalOutput(${JSON.stringify(r.execution_output || r.review_note || "")})'>查看结果</button>`;
        return `<tr>
          <td class="mono">#${r.id}</td>
          <td>${escapeHtml(r.agent_name)}</td>
          <td>${escapeHtml(r.asset_name)} <span class="pill pill-proto">${escapeHtml(r.protocol)}</span></td>
          <td><code>${escapeHtml(payloadText)}</code></td>
          <td style="font-size:12px;color:var(--text-muted);">${escapeHtml(r.reason)}</td>
          <td>${riskPill(r.status)}</td>
          <td>${actions}</td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

window.reviewTicket = async function (id, action) {
  const label = action === "approve" ? "批准并立即由堡垒机下发执行" : "驳回";
  const note = prompt(`确认【${label}】工单 #${id}？可输入审批备注：`, "");
  if (note === null) return;
  try {
    const res = await apiFetch(`/api/approvals/${id}/review`, {
      method: "POST",
      body: JSON.stringify({ action, review_note: note }),
    });
    showToast(`工单 #${id} 已处理 (${res.status})`);
    loadApprovals();
    loadOverview();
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
          <td><code>${escapeHtml(s.session_id)}</code></td>
          <td><strong>${escapeHtml(s.agent_name)}</strong>${s.matched_username ? `<div style="font-size:11.5px;color:var(--emerald);">匹配人员: ${escapeHtml(s.matched_username)}</div>` : ""}</td>
          <td style="font-size:12px;">${escapeHtml(s.client_name || "-")} ${s.protocol_version ? `<span class="mono">(${escapeHtml(s.protocol_version)})</span>` : ""}</td>
          <td><span class="pill pill-proto">${escapeHtml(s.transport)}</span></td>
          <td class="mono">${escapeHtml(s.client_ip || "-")}</td>
          <td class="mono">${s.event_count} 帧 / ${s.tool_call_count} 次调用</td>
          <td>${riskSummary}${apprBadge}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(s.started_at)}</td>
          <td>
            <button class="btn btn-primary btn-sm" onclick="openReplayPlayer('${escapeHtml(s.session_id)}')">▶ 过程回放</button>
            <button class="btn btn-secondary btn-sm" onclick="downloadSessionReplay('${escapeHtml(s.session_id)}')">⬇ 归档</button>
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

/* -------------------- Full Audit Logs & CSV Export -------------------- */
async function loadAudits() {
  try {
    const filter = document.getElementById("audit-filter").value;
    const kw = document.getElementById("audit-kw").value.trim();
    const params = new URLSearchParams({ limit: "200" });
    if (filter) params.set("decision", filter);
    if (kw) params.set("keyword", kw);

    const rows = await apiFetch(`/api/audit-logs?${params.toString()}`);
    const tbody = document.getElementById("audits-tbody");
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="10" style="text-align:center;color:var(--text-muted);">暂无符合条件的审计日志</td></tr>`;
      return;
    }
    tbody.innerHTML = rows
      .map(
        (l) => `<tr>
          <td class="mono">#${l.id}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(l.created_at)}</td>
          <td><strong>${escapeHtml(l.agent_name)}</strong><div class="mono" style="font-size:11px;color:var(--text-muted);">${escapeHtml(l.client_ip || "-")}</div></td>
          <td>${escapeHtml(l.asset_name)}</td>
          <td><code>${escapeHtml(l.tool_name)}</code></td>
          <td class="mono" style="max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(l.action_summary)}">${escapeHtml(l.action_summary)}</td>
          <td>${riskPill(l.risk_level)}</td>
          <td>${riskPill(l.decision)}</td>
          <td class="mono">${l.duration_ms}ms</td>
          <td>
            <button class="btn btn-secondary btn-sm" onclick="inspectAuditLog(${l.id})">报文详情</button>
            ${
              l.session_id
                ? `<button class="btn btn-primary btn-sm" onclick="openReplayPlayer('${escapeHtml(l.session_id)}')">▶ 回放</button>`
                : ""
            }
          </td>
        </tr>`
      )
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

window.inspectAuditLog = async function (logId) {
  try {
    const d = await apiFetch(`/api/audit-logs/${logId}`);
    openModal(
      `安全审计事件详情 #${d.id}`,
      `
      <div class="inspector-meta" style="margin-bottom:14px;">
        <div><span style="color:var(--text-muted);">时间：</span><code>${escapeHtml(d.created_at)}</code></div>
        <div><span style="color:var(--text-muted);">智能体：</span><strong>${escapeHtml(d.agent_name)}</strong></div>
        <div><span style="color:var(--text-muted);">来源 IP：</span><code>${escapeHtml(d.client_ip || "-")}</code></div>
        <div><span style="color:var(--text-muted);">关联会话：</span><code>${escapeHtml(d.session_id || "-")}</code></div>
        <div><span style="color:var(--text-muted);">目标资产：</span><code>${escapeHtml(d.asset_name)} (${escapeHtml(d.protocol)})</code></div>
        <div><span style="color:var(--text-muted);">风险 / 决策：</span>${riskPill(d.risk_level)} ${riskPill(d.decision)}</div>
      </div>
      <div class="form-group">
        <label>客户端 User-Agent</label>
        <pre class="code-block">${escapeHtml(d.user_agent || "-")}</pre>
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
          ? `<div class="modal-footer"><button class="btn btn-primary" onclick="openReplayPlayer('${escapeHtml(d.session_id)}')">▶ 打开完整会话过程回放</button></div>`
          : ""
      }
      `
    );
  } catch (err) {
    showToast(err.message);
  }
};

window.exportAuditsCsv = async function () {
  try {
    const filter = document.getElementById("audit-filter").value;
    const qs = filter ? `?decision=${encodeURIComponent(filter)}` : "";
    const resp = await fetch(`/api/audit-logs/export/csv${qs}`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (!resp.ok) throw new Error("导出审计报表失败");
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `bastion_mcp_audit_logs_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- Enterprise Personnel Directory (AD / Feishu) & Asset/MCP Matching -------------------- */
async function loadDirectoryCenter() {
  try {
    const src = document.getElementById("dir-source-filter")?.value || "";
    const kw = document.getElementById("dir-kw-filter")?.value.trim() || "";
    const qs = new URLSearchParams();
    if (src) qs.set("source", src);
    if (kw) qs.set("keyword", kw);

    const isAdmin = currentUser?.role === "admin";
    document.getElementById("btn-add-dir-user")?.classList.toggle("hidden", !isAdmin);
    document.getElementById("dir-sync-panels")?.classList.toggle("hidden", !isAdmin);

    const promises = [
      apiFetch(`/api/directory/users?${qs.toString()}`),
      apiFetch("/api/assets"),
      apiFetch("/api/directory/mcp-tools"),
    ];
    if (isAdmin) promises.push(apiFetch("/api/iam/providers"));

    const [dirUsers, assets, tools, prov] = await Promise.all(promises);
    cachedDirectoryUsers = dirUsers;
    cachedAssets = assets;
    cachedGrantableTools = tools;

    document.getElementById("dir-count-badge").textContent = `共 ${dirUsers.length} 名授权人员`;

    const assetNameMap = {};
    assets.forEach((a) => {
      assetNameMap[String(a.id)] = `#${a.id} ${a.name} (${a.protocol})`;
    });

    const verifyBadgeMap = {
      none: '<span class="pill pill-proto">免密信任传入身份</span>',
      ad_password: '<span class="pill pill-l2">实时核验 AD 口令</span>',
      feishu_otp: '<span class="pill pill-l3">飞书动态码二次确认</span>',
    };

    const tbody = document.getElementById("dir-users-tbody");
    if (!dirUsers.length) {
      tbody.innerHTML = `<tr><td colspan="10" style="text-align:center;color:var(--text-muted);">尚未同步或录入企业授权人员，可通过下方 AD / 飞书目录一键同步，或点击右上角手动新增人员授权</td></tr>`;
    } else {
      tbody.innerHTML = dirUsers
        .map((u) => {
          const toolsArr = u.allowed_mcp_tools || [];
          const toolsSummary = toolsArr.includes("*")
            ? '<span class="pill pill-l1">全部 MCP 工具 (*)</span>'
            : toolsArr.length
            ? toolsArr.map((t) => `<code style="margin-right:4px;">${escapeHtml(t.replace("bastion_", ""))}</code>`).join("")
            : '<span class="pill pill-blocked">未分配工具</span>';

          const aIds = (u.allowed_asset_ids || []).map(String);
          const aZones = u.allowed_zones || [];
          let assetSummaryParts = [];
          if (aIds.includes("*") || aZones.includes("*")) {
            assetSummaryParts.push('<span class="pill pill-l3">全部资产 (*)</span>');
          } else {
            if (aIds.length) {
              assetSummaryParts.push(
                aIds.map((id) => `<code>${escapeHtml(assetNameMap[id] || "#" + id)}</code>`).join(" ")
              );
            }
            if (aZones.length) {
              assetSummaryParts.push(`安全域: <code>${escapeHtml(aZones.join(","))}</code>`);
            }
          }
          const assetSummary = assetSummaryParts.length
            ? assetSummaryParts.join(" · ")
            : '<span style="color:var(--text-muted);font-size:12px;">零信任待分配</span>';

          return `<tr>
            <td class="mono">#${u.id}</td>
            <td>
              <strong>${escapeHtml(u.display_name || u.username)}</strong>
              <div class="mono" style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(u.username)}${u.feishu_open_id ? ` · ${escapeHtml(u.feishu_open_id.slice(0, 12))}...` : ""}</div>
            </td>
            <td><span class="pill pill-proto">${escapeHtml(String(u.identity_source).toUpperCase())}</span></td>
            <td style="font-size:12px;">${escapeHtml(u.department || "-")} <div style="color:var(--text-muted);">${escapeHtml(u.email || "")}</div></td>
            <td>${riskPill(u.max_risk_level)}</td>
            <td style="max-width:240px;">${toolsSummary}</td>
            <td style="max-width:260px;">${assetSummary}</td>
            <td>${verifyBadgeMap[u.verify_mode] || verifyBadgeMap.none}</td>
            <td>${u.enabled ? '<span class="pill pill-l1">启用</span>' : '<span class="pill pill-blocked">禁用</span>'}</td>
            <td>
              ${
                isAdmin
                  ? `<button class="btn btn-primary btn-sm" onclick="openDirectoryUserModal(${u.id})">授权配置</button>
                     <button class="btn btn-danger btn-sm" onclick="removeDirectoryUser(${u.id})">移除</button>`
                  : "-"
              }
            </td>
          </tr>`;
        })
        .join("");
    }

    if (isAdmin && prov) {
      const ad = prov.ad || {};
      const adCfg = ad.config || {};
      document.getElementById("ad-enabled").checked = !!ad.enabled;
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

      const fs = prov.feishu || {};
      const fsCfg = fs.config || {};
      document.getElementById("fs-enabled").checked = !!fs.enabled;
      document.getElementById("fs-appid").value = fsCfg.app_id || "";
      document.getElementById("fs-secret").value = "";
      document.getElementById("fs-secret-hint").textContent = fs.secret_summary?.has_app_secret ? "(已加密配置)" : "";
      document.getElementById("fs-dept").value = fsCfg.department_id || "0";
      document.getElementById("fs-baseurl").value = fsCfg.feishu_base_url || "https://open.feishu.cn";
      document.getElementById("fs-default-risk").value = fsCfg.default_max_risk_level || "L1";
    }
  } catch (err) {
    showToast(err.message);
  }
}

window.openDirectoryUserModal = async function (personId = null) {
  if (!cachedAssets.length || !cachedGrantableTools.length) {
    const [assets, tools] = await Promise.all([apiFetch("/api/assets"), apiFetch("/api/directory/mcp-tools")]);
    cachedAssets = assets;
    cachedGrantableTools = tools;
  }
  const p = personId ? cachedDirectoryUsers.find((x) => x.id === personId) : null;
  const isEdit = !!p;
  const selectedTools = new Set(p ? p.allowed_mcp_tools || [] : ["bastion_list_assets", "bastion_list_skills", "bastion_get_skill"]);
  const selectedAssets = new Set((p ? p.allowed_asset_ids || [] : []).map(String));
  const zonesStr = (p ? p.allowed_zones || [] : []).join(", ");

  const toolChecksHtml = [
    `<label class="check-card">
      <input type="checkbox" class="du-tool-chk" value="*" ${selectedTools.has("*") ? "checked" : ""} />
      <div><strong>* 全部 MCP 工具</strong><div style="color:var(--text-muted);">允许调用平台所有工具</div></div>
    </label>`,
    ...cachedGrantableTools.map(
      (t) => `<label class="check-card">
        <input type="checkbox" class="du-tool-chk" value="${escapeHtml(t.name)}" ${selectedTools.has(t.name) ? "checked" : ""} />
        <div><strong>${escapeHtml(t.label)}</strong><div style="color:var(--text-muted);">${escapeHtml(t.desc)}</div></div>
      </label>`
    ),
  ].join("");

  const assetChecksHtml = cachedAssets.length
    ? [
        `<label class="check-card">
          <input type="checkbox" class="du-asset-chk" value="*" ${selectedAssets.has("*") ? "checked" : ""} />
          <div><strong>* 全部已纳管资产</strong><div style="color:var(--text-muted);">不限制单台设备 ID</div></div>
        </label>`,
        ...cachedAssets.map(
          (a) => `<label class="check-card">
            <input type="checkbox" class="du-asset-chk" value="${a.id}" ${selectedAssets.has(String(a.id)) ? "checked" : ""} />
            <div><strong>#${a.id} ${escapeHtml(a.name)}</strong><div style="color:var(--text-muted);" class="mono">${escapeHtml(a.protocol)} · ${escapeHtml(a.host)} (${escapeHtml(a.zone)})</div></div>
          </label>`
        ),
      ].join("")
    : `<div style="color:var(--text-muted);font-size:12px;">当前尚未纳管设备资产，您仍可先按下方「安全域 Zone」进行预授权。</div>`;

  openModal(
    isEdit ? `配置人员 MCP 与设备资产授权: ${p.display_name} (${p.username})` : "新增企业人员与资产 / MCP 授权匹配",
    `
    <div class="form-row">
      <div class="form-group">
        <label>员工账号标识（AD sAMAccountName / 飞书前缀）</label>
        <input type="text" id="du-username" value="${escapeHtml(p?.username || "")}" ${isEdit ? "readonly" : ""} placeholder="如 wangwei / liming" />
      </div>
      <div class="form-group">
        <label>员工姓名</label>
        <input type="text" id="du-disp" value="${escapeHtml(p?.display_name || "")}" placeholder="如 王伟 (核心网络组)" />
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>企业身份来源</label>
        <select id="du-source">
          <option value="ad" ${p?.identity_source === "ad" ? "selected" : ""}>Active Directory 域控员工</option>
          <option value="feishu" ${p?.identity_source === "feishu" ? "selected" : ""}>飞书通讯录员工</option>
          <option value="manual" ${p?.identity_source === "manual" ? "selected" : ""}>手工录入预置人员</option>
        </select>
      </div>
      <div class="form-group">
        <label>所属部门</label>
        <input type="text" id="du-dept" value="${escapeHtml(p?.department || "")}" placeholder="如 基础架构部 / DBA组" />
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>企业邮箱（支持用于人员自动匹配及飞书通知）</label>
        <input type="text" id="du-email" value="${escapeHtml(p?.email || "")}" placeholder="如 wangwei@example.com" />
      </div>
      <div class="form-group">
        <label>飞书 OpenID（可选，用于飞书智能体透传匹配与私聊推送 OTP）</label>
        <input type="text" id="du-open-id" value="${escapeHtml(p?.feishu_open_id || "")}" placeholder="如 ou_xxxxxxxxxxxxxxxx" class="mono" />
      </div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>该员工最高允许风险等级</label>
        <select id="du-risk">
          <option value="L1" ${(p?.max_risk_level || "L1") === "L1" ? "selected" : ""}>L1 — 仅限只读查询与状态巡检</option>
          <option value="L2" ${p?.max_risk_level === "L2" ? "selected" : ""}>L2 — 允许网络探测与 SQL EXPLAIN</option>
          <option value="L3" ${p?.max_risk_level === "L3" ? "selected" : ""}>L3 — 允许提交生产变更（受审批策略约束）</option>
        </select>
      </div>
      <div class="form-group">
        <label>智能体代表该员工调用时的身份核验方式</label>
        <select id="du-verify">
          <option value="none" ${(p?.verify_mode || "none") === "none" ? "selected" : ""}>免密信任（由上层智能体平台/网关透传员工身份）</option>
          <option value="ad_password" ${p?.verify_mode === "ad_password" ? "selected" : ""}>实时核验员工 AD 域口令（需调用 bastion_authenticate_user）</option>
          <option value="feishu_otp" ${p?.verify_mode === "feishu_otp" ? "selected" : ""}>强制飞书机器人推送 6 位动态码本人确认</option>
        </select>
      </div>
    </div>

    <div class="form-group">
      <label>授权该员工可使用的 MCP 工具列表（未勾选工具将在 tools/list 隐藏并硬拦截）</label>
      <div class="check-grid">${toolChecksHtml}</div>
    </div>

    <div class="form-group">
      <label>匹配授权该员工可访问的设备与数据库资产（勾选具体设备）</label>
      <div class="check-grid">${assetChecksHtml}</div>
    </div>

    <div class="form-row">
      <div class="form-group">
        <label>或按安全域批量匹配授权（逗号分隔，如 prod-db, net-core；留空则仅按上方勾选设备）</label>
        <input type="text" id="du-zones" value="${escapeHtml(zonesStr)}" placeholder="可选安全域列表" />
      </div>
      <div class="form-group">
        <label>人员授权状态</label>
        <select id="du-enabled">
          <option value="true" ${p?.enabled !== false ? "selected" : ""}>启用授权</option>
          <option value="false" ${p?.enabled === false ? "selected" : ""}>禁用（立即冻结该员工所有 MCP 访问）</option>
        </select>
      </div>
    </div>

    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitDirectoryUser(${isEdit ? p.id : "null"})">保存人员与资产授权匹配</button>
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

  const payload = {
    username: document.getElementById("du-username").value.trim(),
    display_name: document.getElementById("du-disp").value.trim(),
    identity_source: document.getElementById("du-source").value,
    department: document.getElementById("du-dept").value.trim(),
    email: document.getElementById("du-email").value.trim(),
    feishu_open_id: document.getElementById("du-open-id").value.trim(),
    max_risk_level: document.getElementById("du-risk").value,
    verify_mode: document.getElementById("du-verify").value,
    allowed_mcp_tools: checkedTools,
    allowed_asset_ids: checkedAssets,
    allowed_zones: zones,
    enabled: document.getElementById("du-enabled").value === "true",
  };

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
    showToast("Active Directory 人员目录配置已保存");
    loadDirectoryCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.syncAdDirectoryNow = async function () {
  showToast("正在从 AD 域同步企业人员目录...");
  try {
    const res = await apiFetch("/api/directory/sync/ad", { method: "POST" });
    showToast(`AD 同步成功：共处理 ${res.synced_total} 人（新增 ${res.created}，更新 ${res.updated}）`);
    loadDirectoryCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.saveFeishuSettings = async function () {
  const secretVal = document.getElementById("fs-secret").value;
  try {
    await apiFetch("/api/iam/providers/feishu", {
      method: "PUT",
      body: JSON.stringify({
        enabled: document.getElementById("fs-enabled").checked,
        config: {
          app_id: document.getElementById("fs-appid").value.trim(),
          department_id: document.getElementById("fs-dept").value.trim() || "0",
          feishu_base_url: document.getElementById("fs-baseurl").value.trim() || "https://open.feishu.cn",
          default_max_risk_level: document.getElementById("fs-default-risk").value,
        },
        secrets: secretVal ? { app_secret: secretVal } : {},
      }),
    });
    showToast("飞书通讯录人员目录配置已保存");
    loadDirectoryCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.syncFeishuDirectoryNow = async function () {
  showToast("正在从飞书企业通讯录同步成员...");
  try {
    const res = await apiFetch("/api/directory/sync/feishu", { method: "POST" });
    showToast(`飞书同步成功：共处理 ${res.synced_total} 人（新增 ${res.created}，更新 ${res.updated}）`);
    loadDirectoryCenter();
  } catch (err) {
    showToast(err.message);
  }
};

/* -------------------- Platform Self-Built Local Console Users & MCP Dynamic MFA -------------------- */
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
    const [users, prov] = await Promise.all([apiFetch("/api/iam/users"), apiFetch("/api/iam/providers")]);
    cachedUsers = users;

    const tbody = document.getElementById("iam-users-tbody");
    tbody.innerHTML = users
      .map(
        (u) => `<tr>
          <td class="mono">#${u.id}</td>
          <td><code>${escapeHtml(u.username)}</code></td>
          <td><strong>${escapeHtml(u.display_name || "-")}</strong></td>
          <td style="font-size:12px;color:var(--text-muted);">${escapeHtml(u.email || "-")}</td>
          <td><span class="pill pill-proto">本地管理账号</span></td>
          <td>${riskPill(u.role === "admin" ? "L3" : u.role === "operator" ? "L1" : "L2")} <code>${escapeHtml(u.role)}</code></td>
          <td>${u.enabled ? '<span class="pill pill-l1">启用</span>' : '<span class="pill pill-blocked">禁用</span>'}</td>
          <td class="mono" style="font-size:12px;">${escapeHtml(u.last_login_at || "从未登录")}</td>
          <td>
            <button class="btn btn-secondary btn-sm" onclick="openEditUserModal(${u.id})">编辑/赋权</button>
            <button class="btn btn-danger btn-sm" onclick="removeIamUser(${u.id})">删除</button>
          </td>
        </tr>`
      )
      .join("");

    // Populate MCP Dynamic MFA (Feishu Bot) form
    const mfa = prov.mcp_mfa || {};
    const mfaCfg = mfa.config || {};
    document.getElementById("mfa-enabled").checked = !!mfa.enabled;
    document.getElementById("mfa-scope").value = mfaCfg.trigger_scope || "all_tools";
    document.getElementById("mfa-ttl").value = mfaCfg.verified_ttl_minutes ?? 30;
    document.getElementById("mfa-bot-mode").value = mfaCfg.bot_mode || "webhook";
    document.getElementById("mfa-exp").value = mfaCfg.otp_expire_seconds || 300;
    document.getElementById("mfa-webhook-url").value = "";
    document.getElementById("mfa-webhook-secret").value = "";
    document.getElementById("mfa-wh-hint").textContent = mfa.secret_summary?.has_webhook_url ? "(已加密配置)" : "";
    document.getElementById("mfa-sign-hint").textContent = mfa.secret_summary?.has_webhook_sign_secret ? "(已加密配置)" : "";
    document.getElementById("mfa-appid").value = mfaCfg.app_id || "";
    document.getElementById("mfa-appsecret").value = "";
    document.getElementById("mfa-appsec-hint").textContent = mfa.secret_summary?.has_app_secret ? "(已加密配置)" : "";
    document.getElementById("mfa-rec-type").value = mfaCfg.receive_id_type || "email";
    document.getElementById("mfa-default-rec").value = mfaCfg.default_recipient || "";
    onMfaBotModeChange();
  } catch (err) {
    showToast(err.message);
  }
}

window.onMfaBotModeChange = function () {
  const mode = document.getElementById("mfa-bot-mode")?.value || "webhook";
  document.getElementById("mfa-webhook-fields")?.classList.toggle("hidden", mode !== "webhook");
  document.getElementById("mfa-appbot-fields")?.classList.toggle("hidden", mode !== "app_bot");
};

function collectMfaForm() {
  const secrets = {};
  const whUrl = document.getElementById("mfa-webhook-url").value.trim();
  const whSec = document.getElementById("mfa-webhook-secret").value.trim();
  const appSec = document.getElementById("mfa-appsecret").value.trim();
  if (whUrl) secrets.webhook_url = whUrl;
  if (whSec) secrets.webhook_sign_secret = whSec;
  if (appSec) secrets.app_secret = appSec;

  return {
    enabled: document.getElementById("mfa-enabled").checked,
    config: {
      trigger_scope: document.getElementById("mfa-scope").value,
      verified_ttl_minutes: Number(document.getElementById("mfa-ttl").value || 0),
      bot_mode: document.getElementById("mfa-bot-mode").value,
      otp_expire_seconds: Number(document.getElementById("mfa-exp").value || 300),
      app_id: document.getElementById("mfa-appid").value.trim(),
      receive_id_type: document.getElementById("mfa-rec-type").value,
      default_recipient: document.getElementById("mfa-default-rec").value.trim(),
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
    showToast(`MCP 飞书动态 MFA 已保存（当前状态：${f.enabled ? "已开启" : "已关闭"}）`);
    loadIamCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.testMfaBotPush = async function () {
  const f = collectMfaForm();
  showToast("正在向飞书机器人推送测试动态验证码...");
  try {
    const res = await apiFetch("/api/iam/providers/mcp_mfa/test", {
      method: "POST",
      body: JSON.stringify({
        config: f.config,
        secrets: f.secrets,
        recipient: f.config.default_recipient,
      }),
    });
    openModal(
      "飞书机器人动态验证码推送测试结果",
      `<p style="margin-bottom:10px;">状态：${res.success ? '<span class="pill pill-l1">推送成功</span>' : '<span class="pill pill-blocked">推送失败</span>'}</p>
       <pre class="code-block">${escapeHtml(res.message)}</pre>`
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

window.openCreateUserModal = function () {
  openModal(
    "新建自建本地用户",
    `
    <div class="form-row">
      <div class="form-group"><label>登录用户名</label><input type="text" id="u-name" placeholder="如 ops_wang" /></div>
      <div class="form-group"><label>显示姓名</label><input type="text" id="u-disp" placeholder="如 王工 (网络运维)" /></div>
    </div>
    <div class="form-row">
      <div class="form-group"><label>邮箱（可选）</label><input type="text" id="u-mail" /></div>
      <div class="form-group">
        <label>控制台权限角色</label>
        <select id="u-role">
          <option value="operator">operator — 运维与L3审批工程师</option>
          <option value="auditor">auditor — 只读安全审计员</option>
          <option value="admin">admin — 系统超级管理员</option>
        </select>
      </div>
    </div>
    <div class="form-group"><label>初始登录密码（不少于 6 位）</label><input type="password" id="u-pass" /></div>
    <div class="modal-footer">
      <button class="btn btn-secondary" onclick="closeModal()">取消</button>
      <button class="btn btn-primary" onclick="submitCreateUser()">创建用户</button>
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
        password: document.getElementById("u-pass").value,
        enabled: true,
      }),
    });
    closeModal();
    showToast("自建本地用户已创建");
    loadIamCenter();
  } catch (err) {
    showToast(err.message);
  }
};

window.openEditUserModal = function (id) {
  const u = cachedUsers.find((x) => x.id === id);
  if (!u) return;
  openModal(
    `编辑用户权限: ${u.username} (${u.auth_source.toUpperCase()})`,
    `
    <div class="form-row">
      <div class="form-group"><label>显示姓名</label><input type="text" id="eu-disp" value="${escapeHtml(u.display_name)}" /></div>
      <div class="form-group"><label>邮箱</label><input type="text" id="eu-mail" value="${escapeHtml(u.email)}" /></div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>控制台角色</label>
        <select id="eu-role">
          <option value="admin" ${u.role === "admin" ? "selected" : ""}>admin — 系统超级管理员</option>
          <option value="operator" ${u.role === "operator" ? "selected" : ""}>operator — 运维与L3审批工程师</option>
          <option value="auditor" ${u.role === "auditor" ? "selected" : ""}>auditor — 只读安全审计员</option>
        </select>
      </div>
      <div class="form-group">
        <label>账号状态</label>
        <select id="eu-enabled">
          <option value="true" ${u.enabled ? "selected" : ""}>启用 (允许登录)</option>
          <option value="false" ${!u.enabled ? "selected" : ""}>禁用 (立即吊销会话)</option>
        </select>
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
    enabled: document.getElementById("eu-enabled").value === "true",
  };
  if (source === "local") {
    const pw = document.getElementById("eu-pass").value;
    if (pw) body.password = pw;
  }
  try {
    await apiFetch(`/api/iam/users/${id}`, { method: "PUT", body: JSON.stringify(body) });
    closeModal();
    showToast("用户设置已更新");
    loadIamCenter();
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
    const [overview, rules] = await Promise.all([
      apiFetch("/api/guardrails/settings"),
      apiFetch(`/api/guardrails/rules${qs}`),
    ]);
    cachedDangerRules = rules;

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

    const isAdmin = currentUser?.role === "admin";
    document.getElementById("btn-save-dg").classList.toggle("hidden", !isAdmin);
    document.getElementById("btn-add-danger-rule").classList.toggle("hidden", !isAdmin);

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

/* Boot */
if (authToken) {
  enterApp();
}
