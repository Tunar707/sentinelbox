const $ = (id) => document.getElementById(id);

const API_KEY_STORAGE = "sentinelbox_ingestion_api_key";

const state = {
  page: "overview",
  summary: null,
  rules: [],
  alerts: [],
  events: [],
  apiHealthy: false,
  lastRefresh: null,
  // Server-backed filters
  alertStatus: "all",
  alertSeverity: "all",
  alertSearch: "",
  eventType: "all",
  eventSource: "all",
  eventSearch: "",
  // Lab & Replay persistent UI state
  apiKey: window.sessionStorage.getItem(API_KEY_STORAGE) || "",
  authCheckResult: null,
  rawLogText: "",
  rawLogFormat: "auto",
  replayResult: null,
  scenarioRunning: false,
  // Evidence Drawer state
  drawerAlertId: null,
  drawerData: null,
  drawerLoading: false,
};

const pageNames = {
  overview: "Overview",
  alerts: "Alerts",
  events: "Event explorer",
  rules: "Detection rules",
  lab: "Simulation lab",
};

let searchDebounceTimer = null;

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[char]));
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function formatTimeShort(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? "—"
    : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function humanize(value) {
  return String(value || "unknown").replaceAll("_", " ");
}

function riskBandClass(score) {
  const n = Number(score ?? 50);
  if (n >= 85) return "risk-crit";
  if (n >= 70) return "risk-high";
  if (n >= 50) return "risk-med";
  return "risk-low";
}

function sourceBadgeClass(source) {
  const s = String(source || "").toLowerCase();
  if (s.includes("auth")) return "src-auth";
  if (s.includes("nginx")) return "src-nginx";
  if (s.includes("replay")) return "src-replay";
  if (s.includes("lab")) return "src-lab";
  if (s.includes("sim")) return "src-sim";
  return "";
}

function httpStatusBadge(details) {
  const code = details?.status_code ?? details?.http_status;
  if (code === undefined || code === null || code === "") return "";
  const num = Number(code);
  if (Number.isNaN(num)) return "";
  let cls = "http-2xx";
  if (num >= 500) cls = "http-5xx";
  else if (num >= 400) cls = "http-4xx";
  else if (num >= 300) cls = "http-3xx";
  return `<span class="http-badge ${cls}">HTTP ${num}</span>`;
}

async function getJson(path) {
  const response = await fetch(path, { headers: { Accept: "application/json" } });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || `Request failed (${response.status})`);
  return body;
}

async function patchJson(path, payload) {
  const response = await fetch(path, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(payload),
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || `Update failed (${response.status})`);
  return body;
}

async function postIngest(path, payload, overrideKey = undefined) {
  const key = overrideKey !== undefined ? overrideKey : state.apiKey;
  const headers = { "Content-Type": "application/json", Accept: "application/json" };
  if (key) headers["X-API-Key"] = key;
  const response = await fetch(path, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });
  const body = await response.json().catch(() => ({}));
  return { status: response.status, ok: response.ok, body };
}

function setApiStatus(healthy) {
  state.apiHealthy = healthy;
  const status = $("system-status");
  status?.classList.toggle("offline", !healthy);
  const text = $("system-status-text");
  if (text) text.textContent = healthy ? "DETECTION API ONLINE" : "API UNAVAILABLE";
}

function isUserInteracting() {
  const active = document.activeElement;
  if (!active) return false;
  const tag = active.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
    return Boolean($("page-root")?.contains(active));
  }
  return false;
}

function buildAlertsQuery() {
  const params = new URLSearchParams({ limit: "100" });
  if (state.page === "alerts") {
    if (state.alertStatus !== "all") params.set("status", state.alertStatus);
    if (state.alertSeverity !== "all") params.set("severity", state.alertSeverity);
    if (state.alertSearch.trim()) params.set("q", state.alertSearch.trim());
  }
  return `/api/alerts?${params.toString()}`;
}

function buildEventsQuery() {
  const params = new URLSearchParams({ limit: "100" });
  if (state.page === "events") {
    if (state.eventType !== "all") params.set("event_type", state.eventType);
    if (state.eventSource !== "all") params.set("source", state.eventSource);
    if (state.eventSearch.trim()) params.set("q", state.eventSearch.trim());
  }
  return `/api/events?${params.toString()}`;
}

async function refreshData({ showToast = false, forceRender = false } = {}) {
  const refreshButton = $("refresh-button");
  refreshButton?.classList.add("spinning");
  try {
    const [health, summary, rulesResp, alertsResp, eventsResp] = await Promise.all([
      getJson("/healthz"),
      getJson("/api/summary"),
      getJson("/api/rules"),
      getJson(buildAlertsQuery()),
      getJson(buildEventsQuery()),
    ]);
    state.summary = summary;
    state.rules = rulesResp.rules || [];
    state.alerts = alertsResp.alerts || [];
    state.events = eventsResp.events || [];
    state.lastRefresh = new Date();

    setApiStatus(health.status === "ok");
    $("nav-alert-count").textContent = summary.open_alerts ?? 0;
    const navRules = $("nav-rules-count");
    if (navRules) navRules.textContent = summary.active_rules ?? state.rules.length;

    const updatedChip = document.querySelector(".updated-chip");
    if (updatedChip) {
      updatedChip.innerHTML = `<span class="pulse-dot"></span> Updated ${escapeHtml(formatTimeShort(state.lastRefresh))}`;
    }

    const skipDomReplace =
      !forceRender && (isUserInteracting() || state.drawerAlertId !== null || state.scenarioRunning);

    if (!skipDomReplace) {
      renderPage();
    }
    if (showToast) showToastMessage("Telemetry refreshed from the API");
  } catch (error) {
    setApiStatus(false);
    if (!state.summary) {
      $("page-root").innerHTML = `
        <section class="connection-error">
          <div class="error-symbol">!</div>
          <div class="eyebrow">BACKEND CONNECTION</div>
          <h1>Detection service is unavailable</h1>
          <p>SentinelBox could not retrieve its data. Check that the API and database containers are running.</p>
          <code>${escapeHtml(error.message)}</code>
          <button class="button button-primary" data-action="refresh">Try again</button>
        </section>`;
    } else if (showToast) {
      showToastMessage(`Connection issue: ${error.message}`);
    }
  } finally {
    refreshButton?.classList.remove("spinning");
  }
}

async function fetchFilteredAlertsOnly() {
  try {
    const resp = await getJson(buildAlertsQuery());
    state.alerts = resp.alerts || [];
    const container = $("alerts-list-container");
    if (container) {
      container.innerHTML = renderAlertsListContent();
    }
  } catch (err) {
    showToastMessage(`Filter failed: ${err.message}`);
  }
}

async function fetchFilteredEventsOnly() {
  try {
    const resp = await getJson(buildEventsQuery());
    state.events = resp.events || [];
    const container = $("events-table-container");
    if (container) {
      container.innerHTML = renderEventsTableContent();
    }
  } catch (err) {
    showToastMessage(`Event search failed: ${err.message}`);
  }
}

function renderPage() {
  const scrollY = window.scrollY;
  const page = pageNames[state.page] ? state.page : "overview";
  state.page = page;
  $("breadcrumb-current").textContent = pageNames[page];
  document.querySelectorAll(".nav-item[data-page]").forEach((item) => {
    item.classList.toggle("active", item.dataset.page === page);
  });

  const renderers = {
    overview: renderOverview,
    alerts: renderAlertsPage,
    events: renderEventsPage,
    rules: renderRulesPage,
    lab: renderLabPage,
  };
  $("page-root").innerHTML = renderers[page]();
  attachPageHandlers();
  if (scrollY > 0) window.scrollTo(0, scrollY);
}

/* ---------------- Overview Page ---------------- */
function renderOverview() {
  const summary = state.summary || {};
  const byStatus = summary.alerts_by_status || { open: 0, investigating: 0, resolved: 0, false_positive: 0 };
  const bySeverity = summary.alerts_by_severity || { critical: 0, high: 0, medium: 0, low: 0 };
  const bySource = summary.events_by_source || {};

  const activeAlerts = state.alerts.filter((a) => a.status === "open" || a.status === "investigating");
  const sevMax = Math.max(1, ...Object.values(bySeverity));
  const statusMax = Math.max(1, ...Object.values(byStatus));
  const sourceEntries = Object.entries(bySource).slice(0, 6);
  const sourceMax = Math.max(1, ...sourceEntries.map(([, v]) => v));

  const sevBars = ["critical", "high", "medium", "low"]
    .map((sev) => {
      const count = bySeverity[sev] || 0;
      const width = count ? Math.max(5, (count / sevMax) * 100) : 0;
      return `<div class="distribution-row"><div class="distribution-label">${sev}</div><div class="distribution-track"><div class="distribution-fill ${sev}" style="width:${width}%"></div></div><div class="distribution-value">${count}</div></div>`;
    })
    .join("");

  const statusBars = ["open", "investigating", "resolved", "false_positive"]
    .map((st) => {
      const count = byStatus[st] || 0;
      const width = count ? Math.max(5, (count / statusMax) * 100) : 0;
      return `<div class="distribution-row"><div class="distribution-label">${escapeHtml(humanize(st))}</div><div class="distribution-track"><div class="distribution-fill ${st}" style="width:${width}%"></div></div><div class="distribution-value">${count}</div></div>`;
    })
    .join("");

  const sourceBars = sourceEntries.length
    ? sourceEntries
        .map(([src, count]) => {
          const width = count ? Math.max(5, (count / sourceMax) * 100) : 0;
          return `<div class="distribution-row"><div class="distribution-label" title="${escapeHtml(src)}">${escapeHtml(src)}</div><div class="distribution-track"><div class="distribution-fill" style="width:${width}%"></div></div><div class="distribution-value">${count}</div></div>`;
        })
        .join("")
    : `<div class="empty-state"><p>No ingestion sources recorded yet.</p></div>`;

  return `
    <section class="page-heading">
      <div>
        <div class="eyebrow">SECURITY OPERATIONS CENTER</div>
        <h1>Security overview</h1>
        <p class="page-subtitle">Multi-source telemetry, MITRE ATT&amp;CK behavioral detections, and live alert triage.</p>
      </div>
      <div class="heading-actions">
        <span class="updated-chip"><span class="pulse-dot"></span> Updated ${state.lastRefresh ? escapeHtml(formatTimeShort(state.lastRefresh)) : "—"}</span>
        <a class="button button-primary" href="#/lab">Open simulation lab <span>↗</span></a>
      </div>
    </section>

    <section class="soc-status-strip" aria-label="SIEM pipeline status">
      <div class="soc-pipeline-flow">
        <span class="pipeline-stage"><span class="stage-dot"></span>log-collector + simulator</span>
        <span class="pipeline-arrow">→</span>
        <span class="pipeline-stage"><span class="stage-dot"></span>api · X-API-Key · ${summary.active_rules ?? 7} rules</span>
        <span class="pipeline-arrow">→</span>
        <span class="pipeline-stage"><span class="stage-dot"></span>PostgreSQL (data_net)</span>
      </div>
      <div class="soc-strip-pills">
        <span class="strip-pill"><strong>5</strong> services</span>
        <span class="strip-pill"><strong>3</strong> isolated networks</span>
        <span class="strip-pill"><strong>${summary.active_rules ?? 7}</strong> MITRE rules</span>
        <span class="strip-pill">Persistent volume</span>
      </div>
    </section>

    <section class="metric-grid metric-grid-5">
      ${metricCard("Total events", summary.total_events ?? 0, `${summary.events_last_24h ?? 0} in last 24h`, "≋", "cyan")}
      ${metricCard("Open alerts", summary.open_alerts ?? 0, `${byStatus.investigating || 0} investigating`, "⚑", "orange")}
      ${metricCard("High / Critical", summary.high_critical_open ?? 0, "Active priority queue", "!", "red")}
      ${metricCard("Active rules", summary.active_rules ?? 7, "Loaded from rules.json", "⌘", "violet")}
      ${metricCard("Ingestion sources", summary.ingestion_sources_count ?? sourceEntries.length, "Log collector, simulator & lab", "◷", "green")}
    </section>

    <section class="overview-grid">
      <article class="panel">
        <div class="panel-heading">
          <div><div class="eyebrow">PRIORITY FINDINGS</div><h3>Latest active alerts</h3></div>
          <a class="text-link" href="#/alerts">Open triage queue →</a>
        </div>
        ${activeAlerts.length
          ? `<div class="alert-list">${activeAlerts.slice(0, 4).map((a) => alertCard(a, true)).join("")}</div>`
          : emptyState("No open alerts", "Run a scenario or replay raw logs in the Simulation lab.")}
      </article>

      <article class="panel">
        <div class="panel-heading">
          <div><div class="eyebrow">POSTURE &amp; TELEMETRY</div><h3>Alert &amp; source breakdown</h3></div>
          <span class="tiny-tag">LIVE DB</span>
        </div>
        <div class="mini-section-title">Alerts by severity</div>
        <div class="distribution-list">${sevBars}</div>
        <hr class="sub-divider">
        <div class="mini-section-title">Alerts by triage status</div>
        <div class="distribution-list">${statusBars}</div>
        <hr class="sub-divider">
        <div class="mini-section-title">Events by ingestion source</div>
        <div class="distribution-list">${sourceBars}</div>
      </article>
    </section>

    <section class="panel table-panel">
      <div class="panel-heading">
        <div><div class="eyebrow">INGESTION PIPELINE</div><h3>Recent normalized events</h3></div>
        <a class="text-link" href="#/events">Open event explorer →</a>
      </div>
      ${state.events.length ? eventTable(state.events.slice(0, 8)) : emptyState("Waiting for telemetry", "Events from log-collector and simulator will appear shortly.")}
    </section>`;
}

function metricCard(label, value, foot, icon, tone) {
  return `
    <article class="metric-card">
      <div class="metric-top"><span>${escapeHtml(label)}</span><span class="metric-icon ${tone}">${icon}</span></div>
      <div class="metric-value">${Number(value).toLocaleString()}</div>
      <div class="metric-foot">${escapeHtml(foot)}</div>
    </article>`;
}

function riskPill(score) {
  const val = Number(score ?? 50);
  const cls = riskBandClass(val);
  return `
    <span class="risk-pill ${cls}" title="Risk score ${val}/100">
      <span>RISK ${val}</span>
      <span class="risk-meter"><span class="risk-meter-fill" style="width:${Math.min(100, Math.max(0, val))}%"></span></span>
    </span>`;
}

function alertCard(alert, compact = false) {
  const severity = String(alert.severity || "medium").toLowerCase();
  const status = String(alert.status || "open").toLowerCase();
  const evidenceCount = (alert.evidence_event_ids || []).length;

  const triageButtons = compact
    ? `<button class="button button-secondary button-sm" data-inspect-alert="${alert.id}">Inspect evidence (${evidenceCount}) →</button>`
    : `
      <button class="button button-secondary button-sm" data-inspect-alert="${alert.id}">Evidence (${evidenceCount})</button>
      ${status !== "investigating" ? `<button class="button button-violet-soft button-sm" data-triage-id="${alert.id}" data-triage-status="investigating">Investigate</button>` : ""}
      ${status !== "resolved" ? `<button class="button button-success-soft button-sm" data-triage-id="${alert.id}" data-triage-status="resolved">Resolve</button>` : ""}
      ${status !== "false_positive" ? `<button class="button button-ghost button-sm" data-triage-id="${alert.id}" data-triage-status="false_positive">False positive</button>` : ""}
      ${status !== "open" ? `<button class="button button-danger-soft button-sm" data-triage-id="${alert.id}" data-triage-status="open">Reopen</button>` : ""}
    `;

  return `
    <article class="alert-card">
      <div class="alert-card-top">
        <div class="alert-title-group">
          <span class="alert-severity-mark ${escapeHtml(severity)}"></span>
          ${alert.rule_id ? `<span class="rule-id-badge">${escapeHtml(alert.rule_id)}</span>` : ""}
          <span class="alert-row-title">${escapeHtml(humanize(alert.rule_name))}</span>
          ${alert.mitre_technique ? `<span class="mitre-badge">${escapeHtml(alert.mitre_technique)}</span>` : ""}
        </div>
        <div class="alert-badges">
          ${riskPill(alert.risk_score)}
          <span class="severity-badge ${escapeHtml(severity)}">${escapeHtml(severity)}</span>
          <span class="status-badge ${escapeHtml(status)}">${escapeHtml(humanize(status))}</span>
        </div>
      </div>
      <div class="alert-row-description">${escapeHtml(alert.description)}</div>
      <div class="alert-card-footer">
        <div class="alert-row-meta">
          <span>Source <strong class="mono">${escapeHtml(alert.source_ip)}</strong></span>
          <span>·</span>
          <span>Alert #${alert.id}</span>
          <span>·</span>
          <span>${escapeHtml(formatTime(alert.created_at))}</span>
        </div>
        <div class="triage-actions">${triageButtons}</div>
      </div>
    </article>`;
}

/* ---------------- Alerts Triage Page ---------------- */
function renderAlertsListContent() {
  if (!state.alerts.length) {
    return emptyState("No matching alerts", "Adjust your status, severity, or search filters — or trigger a scenario in the Simulation lab.");
  }
  return `<div class="alert-list">${state.alerts.map((a) => alertCard(a, false)).join("")}</div>`;
}

function renderAlertsPage() {
  const byStatus = state.summary?.alerts_by_status || { open: 0, investigating: 0, resolved: 0, false_positive: 0 };
  const totalAll = state.summary?.total_alerts ?? state.alerts.length;

  const tabs = [
    ["all", "All", totalAll],
    ["open", "Open", byStatus.open || 0],
    ["investigating", "Investigating", byStatus.investigating || 0],
    ["resolved", "Resolved", byStatus.resolved || 0],
    ["false_positive", "False positive", byStatus.false_positive || 0],
  ];

  return `
    <section class="page-heading">
      <div>
        <div class="eyebrow">DETECTION &amp; RESPONSE</div>
        <h1>Alert triage queue</h1>
        <p class="page-subtitle">Investigate linked evidence timelines and persist analyst triage statuses in PostgreSQL.</p>
      </div>
      <div class="heading-actions"><span class="count-chip">${totalAll} total persisted alerts</span></div>
    </section>

    <section class="metric-grid">
      ${metricCard("Open", byStatus.open || 0, "Awaiting initial triage", "⚑", "orange")}
      ${metricCard("Investigating", byStatus.investigating || 0, "Active analyst review", "◎", "violet")}
      ${metricCard("Resolved", byStatus.resolved || 0, "Contained & closed", "✓", "green")}
      ${metricCard("False positive", byStatus.false_positive || 0, "Benign / tuned out", "−", "cyan")}
    </section>

    <section class="panel table-panel">
      <div class="filter-toolbar">
        <div class="status-tabs" role="tablist">
          ${tabs.map(([val, label, cnt]) => `
            <button type="button" class="status-tab ${state.alertStatus === val ? "active" : ""}" data-status-tab="${val}">
              <span>${label}</span><span class="tab-count">${cnt}</span>
            </button>`).join("")}
        </div>
        <div class="filter-row">
          <label class="search-box">
            <span>⌕</span>
            <input id="alert-search" type="search" placeholder="Search rule, MITRE, IP…" value="${escapeHtml(state.alertSearch)}">
          </label>
          <label class="select-wrap">
            <span>Severity</span>
            <select id="alert-severity-filter">
              ${["all", "critical", "high", "medium", "low"].map((sev) => `
                <option value="${sev}" ${state.alertSeverity === sev ? "selected" : ""}>${sev === "all" ? "All severities" : sev[0].toUpperCase() + sev.slice(1)}</option>`).join("")}
            </select>
          </label>
        </div>
      </div>

      <div id="alerts-list-container">${renderAlertsListContent()}</div>
    </section>`;
}

/* ---------------- Event Explorer Page ---------------- */
function eventTable(events) {
  return `
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr><th>TIME</th><th>SOURCE</th><th>EVENT TYPE</th><th>SOURCE IP</th><th>ACCOUNT</th><th>DETAIL &amp; STATUS</th></tr>
        </thead>
        <tbody>
          ${events.map((event) => {
            const src = event.source || "api";
            return `
              <tr>
                <td class="time-cell">${escapeHtml(formatTime(event.created_at))}</td>
                <td><span class="source-badge ${sourceBadgeClass(src)}">${escapeHtml(src)}</span></td>
                <td><span class="event-badge ${escapeHtml(event.event_type)}">${escapeHtml(humanize(event.event_type))}</span></td>
                <td class="mono-cell">${escapeHtml(event.source_ip)}</td>
                <td>${escapeHtml(event.username || "—")}</td>
                <td class="detail-cell" title="${escapeHtml(event.request_path || event.message)}">
                  ${escapeHtml(event.request_path || event.message)}${httpStatusBadge(event.details)}
                </td>
              </tr>`;
          }).join("")}
        </tbody>
      </table>
    </div>`;
}

function renderEventsTableContent() {
  return `
    ${state.events.length ? eventTable(state.events) : emptyState("No matching events", "Clear active filters or replay logs in the Simulation lab.")}
    <div class="table-caption">Showing ${state.events.length} server-filtered events (up to latest 100 matching records).</div>`;
}

function renderEventsPage() {
  const knownSources = new Set([
    "auth.log",
    "nginx-access.log",
    "simulator",
    "simulation_lab",
    "raw_replay",
    ...Object.keys(state.summary?.events_by_source || {}),
  ]);

  return `
    <section class="page-heading">
      <div>
        <div class="eyebrow">TELEMETRY INVESTIGATION</div>
        <h1>Event explorer</h1>
        <p class="page-subtitle">Query normalized security events across Linux auth logs, Nginx logs, and synthetic telemetry.</p>
      </div>
      <div class="heading-actions"><span class="count-chip">${state.summary?.total_events ?? state.events.length} stored events</span></div>
    </section>

    <section class="panel table-panel">
      <div class="panel-heading">
        <div><div class="eyebrow">NORMALIZED EVENT INDEX</div><h3>Collected telemetry</h3></div>
        <div class="filter-row">
          <label class="search-box">
            <span>⌕</span>
            <input id="event-search" type="search" placeholder="Search IP, user, path or message…" value="${escapeHtml(state.eventSearch)}">
          </label>
          <label class="select-wrap">
            <select id="event-type-filter">
              <option value="all">All event types</option>
              ${["auth_success", "auth_failure", "web_request", "privilege_change"].map((t) => `
                <option value="${t}" ${state.eventType === t ? "selected" : ""}>${escapeHtml(humanize(t))}</option>`).join("")}
            </select>
          </label>
          <label class="select-wrap">
            <select id="event-source-filter">
              <option value="all">All sources</option>
              ${Array.from(knownSources).sort().map((src) => `
                <option value="${escapeHtml(src)}" ${state.eventSource === src ? "selected" : ""}>${escapeHtml(src)}</option>`).join("")}
            </select>
          </label>
        </div>
      </div>

      <div id="events-table-container">${renderEventsTableContent()}</div>
    </section>`;
}

/* ---------------- Detection Rules Page ---------------- */
const RULE_PARAM_LABELS = {
  threshold: "Trigger threshold",
  window_minutes: "Rolling window",
  max_decode_passes: "URL decode passes",
  distinct_paths_threshold: "Distinct 403/404 paths",
  error_status_codes: "Tracked HTTP codes",
  sensitive_endpoints: "Protected endpoints",
  prior_failure_threshold: "Prior failures required",
  distinct_users_threshold: "Distinct accounts",
  post_login_window_minutes: "Post-login window",
  prior_failure_window_minutes: "Prior failure window",
};

function formatRuleParamValue(key, value) {
  if (Array.isArray(value)) {
    return value.map((item) => `<span class="param-chip">${escapeHtml(item)}</span>`).join("");
  }
  if (key.endsWith("_minutes")) {
    return `<strong>${escapeHtml(value)} min</strong>`;
  }
  return `<strong>${escapeHtml(value)}</strong>`;
}

function formatRuleParams(rule) {
  const entries = [];
  const params = rule.parameters || {};
  for (const [k, v] of Object.entries(params)) {
    const label = RULE_PARAM_LABELS[k] || humanize(k).replace(/^\w/, (c) => c.toUpperCase());
    entries.push(
      `<div class="rule-param"><span class="rule-param-label">${escapeHtml(label)}</span>${formatRuleParamValue(k, v)}</div>`
    );
  }
  entries.push(
    `<div class="rule-param"><span class="rule-param-label">Cooldown</span><strong>${escapeHtml(rule.dedupe_minutes ?? 10)} min</strong></div>`
  );
  return entries.join("");
}

function renderRulesPage() {
  const rules = state.rules || [];
  const activeCount = rules.filter((r) => r.enabled !== false).length;

  return `
    <section class="page-heading">
      <div>
        <div class="eyebrow">CONFIG-DRIVEN DETECTION ENGINE</div>
        <h1>Detection rules</h1>
        <p class="page-subtitle">Loaded dynamically from <code>api/rules.json</code> with MITRE ATT&amp;CK mapping, evidence linking, and risk scoring.</p>
      </div>
      <span class="active-rules-chip"><span></span> ${activeCount} ACTIVE RULES</span>
    </section>

    <section class="rules-grid">
      ${rules.map((rule) => {
        const sev = String(rule.severity || "medium").toLowerCase();
        return `
          <article class="rule-card">
            <div class="rule-card-top">
              <div class="alert-title-group">
                <span class="rule-id-badge">${escapeHtml(rule.rule_id)}</span>
                <span class="mitre-badge">${escapeHtml(rule.mitre_technique)} · ${escapeHtml(rule.mitre_tactic || "")}</span>
              </div>
              <div class="alert-badges">
                ${riskPill(rule.base_risk_score)}
                <span class="severity-badge ${escapeHtml(sev)}">${escapeHtml(sev)}</span>
              </div>
            </div>
            <div class="eyebrow">${escapeHtml(rule.category || "DETECTION")}</div>
            <h3>${escapeHtml(rule.title || humanize(rule.rule_name))}</h3>
            <p>${escapeHtml(rule.description)}</p>
            <div class="rule-params">${formatRuleParams(rule)}</div>
            <div class="rule-card-foot">
              <span class="rule-state"><i></i> ${rule.enabled !== false ? "Enabled" : "Disabled"}</span>
              <span class="tiny-tag">${escapeHtml(rule.mitre_name || rule.rule_name)}</span>
            </div>
          </article>`;
      }).join("")}
    </section>`;
}

/* ---------------- Simulation Lab & Raw Log Replay ---------------- */
function renderLabPage() {
  const hasKey = Boolean(state.apiKey);
  const authBox = state.authCheckResult
    ? `<div class="auth-feedback ${state.authCheckResult.tone}">${escapeHtml(state.authCheckResult.text)}</div>`
    : "";

  const replayBox = state.replayResult
    ? `<div class="replay-result ${state.replayResult.error ? "error" : ""}">
         <strong>${escapeHtml(state.replayResult.headline)}</strong>
         ${state.replayResult.alerts?.length
           ? `<div class="replay-alerts-row">${state.replayResult.alerts.map((r) => `<span class="severity-badge critical">${escapeHtml(humanize(r))}</span>`).join("")}</div>`
           : ""}
       </div>`
    : "";

  return `
    <section class="page-heading">
      <div>
        <div class="eyebrow">CONTROLLED ATTACK &amp; REPLAY WORKBENCH</div>
        <h1>Simulation lab &amp; raw log replay</h1>
        <p class="page-subtitle">Authenticate with your local <code>X-API-Key</code> to trigger all 7 rules or ingest raw Linux SSH &amp; Nginx logs live.</p>
      </div>
      <span class="lab-mode-chip"><span></span> RFC 5737 SYNTHETIC DATA</span>
    </section>

    <section class="api-key-bar">
      <div class="api-key-header">
        <div>
          <div class="eyebrow">API AUTHENTICATION · SESSION-SCOPED</div>
          <strong>Ingestion API Key (<code>X-API-Key</code>)</strong>
        </div>
        <span class="key-pill ${hasKey ? "set" : "missing"}" id="api-key-status-pill">${hasKey ? "KEY SET" : "KEY REQUIRED"}</span>
      </div>
      <div class="api-key-controls">
        <input id="ingestion-api-key-input" class="text-input" type="password" autocomplete="off" placeholder="Paste INGESTION_API_KEY from your local .env file…" value="${escapeHtml(state.apiKey)}">
        <button type="button" class="button button-primary" id="save-api-key-btn">Save key</button>
        <button type="button" class="button button-ghost" id="clear-api-key-btn">Clear</button>
        <button type="button" class="button button-secondary" id="test-auth-btn">Test Auth (401/201)</button>
      </div>
      ${authBox}
    </section>

    <section class="panel terminal-panel">
      <div class="panel-heading">
        <div>
          <div class="eyebrow">LIVE LOG PARSING · POST /API/INGEST/RAW</div>
          <h3>Raw log replay console</h3>
        </div>
        <div class="filter-row">
          <button type="button" class="button button-secondary button-sm" id="load-ssh-preset">Load SSH Attack Log</button>
          <button type="button" class="button button-secondary button-sm" id="load-nginx-preset">Load Nginx Recon &amp; Traversal Log</button>
        </div>
      </div>

      <div class="terminal-box">
        <div class="terminal-header">
          <div class="terminal-title">RAW LOG INPUT · UTF-8</div>
          <label class="select-wrap">
            <span>Parser format</span>
            <select id="raw-log-format">
              <option value="auto" ${state.rawLogFormat === "auto" ? "selected" : ""}>Auto-detect</option>
              <option value="auth_log" ${state.rawLogFormat === "auth_log" ? "selected" : ""}>Linux SSH / sudo auth.log</option>
              <option value="nginx" ${state.rawLogFormat === "nginx" ? "selected" : ""}>Nginx combined access.log</option>
            </select>
          </label>
        </div>
        <textarea id="raw-log-textarea" class="terminal-textarea" placeholder="Click a preset above or paste raw Linux auth.log / Nginx access log lines here…">${escapeHtml(state.rawLogText)}</textarea>
        <div class="terminal-footer">
          <span class="table-caption" style="padding:0">Presets generate fresh RFC 5737 IPs &amp; current UTC timestamps so repeated demos always fire alerts.</span>
          <button type="button" class="button button-primary" id="submit-raw-logs-btn">Parse &amp; Ingest Raw Logs ↗</button>
        </div>
      </div>
      ${replayBox}
    </section>

    <section class="scenario-grid">
      <article class="scenario-card featured">
        <div class="scenario-top"><span class="scenario-icon icon-red">KC</span><span class="rule-id-badge">SB-R001 · R005 · R007</span></div>
        <div class="scenario-tag">MULTI-STAGE KILL CHAIN · CRITICAL</div>
        <h3>Full kill-chain attack</h3>
        <p>5 SSH brute-force failures → compromised SSH login → local <code>127.0.0.1</code> <code>sudo</code> escalation for the same account, demonstrating cross-stage evidence linking.</p>
        <div class="scenario-meta"><span>7 events</span><span class="text-critical">3 correlated alerts</span></div>
        <button class="button button-primary scenario-button" data-scenario="killchain">Run kill-chain attack →</button>
      </article>

      <article class="scenario-card">
        <div class="scenario-top"><span class="scenario-icon icon-cyan">404</span><span class="rule-id-badge">SB-R004</span></div>
        <div class="scenario-tag">WEB RECONNAISSANCE · MEDIUM</div>
        <h3>Web recon &amp; directory scan</h3>
        <p>Sends 10 distinct HTTP 403/404 paths plus a sensitive <code>/.env</code> probe to trigger behavioral scanning detection.</p>
        <div class="scenario-meta"><span>11 events</span><span class="text-medium">Medium / Risk 85</span></div>
        <button class="button button-action-cyan scenario-button" data-scenario="webrecon">Run web recon scan →</button>
      </article>

      <article class="scenario-card">
        <div class="scenario-top"><span class="scenario-icon icon-orange">4u</span><span class="rule-id-badge">SB-R006</span></div>
        <div class="scenario-tag">CREDENTIAL ACCESS · HIGH</div>
        <h3>Password spraying</h3>
        <p>Submits failed logins from one source IP across 4 distinct accounts (<code>alice</code>, <code>bob</code>, <code>carol</code>, <code>dave</code>).</p>
        <div class="scenario-meta"><span>4 events</span><span class="text-high">High alert (T1110.003)</span></div>
        <button class="button button-action-amber scenario-button" data-scenario="spray">Run password spray →</button>
      </article>

      <article class="scenario-card">
        <div class="scenario-top"><span class="scenario-icon icon-red">../</span><span class="rule-id-badge">SB-R002</span></div>
        <div class="scenario-tag">WEB APPLICATION · CRITICAL</div>
        <h3>Encoded path traversal</h3>
        <p>Sends a double URL-encoded directory traversal payload (<code>%252e%252e%252fetc/passwd</code>).</p>
        <div class="scenario-meta"><span>1 event</span><span class="text-critical">Critical (Risk 95)</span></div>
        <button class="button button-action-rose scenario-button" data-scenario="traversal">Run traversal attempt →</button>
      </article>

      <article class="scenario-card">
        <div class="scenario-top"><span class="scenario-icon icon-violet">su</span><span class="rule-id-badge">SB-R003</span></div>
        <div class="scenario-tag">PRIVILEGE ESCALATION · HIGH</div>
        <h3>Privilege-change burst</h3>
        <p>Submits 3 rapid <code>privilege_change</code> events from one source within the 10-minute correlation window.</p>
        <div class="scenario-meta"><span>3 events</span><span class="text-high">High alert (T1548.003)</span></div>
        <button class="button button-action-violet scenario-button" data-scenario="privburst">Run privilege burst →</button>
      </article>

      <article class="scenario-card">
        <div class="scenario-top"><span class="scenario-icon icon-green">✓</span><span class="rule-id-badge">BASELINE</span></div>
        <div class="scenario-tag">BENIGN ACTIVITY · LOW RISK</div>
        <h3>Normal user baseline</h3>
        <p>Generates a normal successful login and HTTP 200 portal request for comparison without raising alerts.</p>
        <div class="scenario-meta"><span>2 events</span><span>No alert expected</span></div>
        <button class="button button-secondary scenario-button" data-scenario="normal">Generate baseline →</button>
      </article>
    </section>

    <div class="info-strip">
      <span class="info-icon">i</span>
      <span>Your API key stays only in browser <code>sessionStorage</code> and is never stored in Nginx or static JavaScript. External requests to <code>POST /api/events</code> or <code>POST /api/ingest/raw</code> without <code>X-API-Key</code> strictly receive HTTP 401.</span>
    </div>`;
}

/* ---------------- Evidence Investigation Slide-Over Drawer ---------------- */
async function openEvidenceDrawer(alertId) {
  state.drawerAlertId = alertId;
  state.drawerLoading = true;
  state.drawerData = null;
  renderDrawer();
  try {
    const data = await getJson(`/api/alerts/${alertId}`);
    state.drawerData = data;
  } catch (err) {
    state.drawerData = { error: err.message };
  } finally {
    state.drawerLoading = false;
    renderDrawer();
  }
}

function closeEvidenceDrawer() {
  state.drawerAlertId = null;
  state.drawerData = null;
  state.drawerLoading = false;
  renderDrawer();
}

function renderDrawer() {
  const drawer = $("evidence-drawer");
  const backdrop = $("drawer-backdrop");
  const isOpen = state.drawerAlertId !== null;

  backdrop.hidden = !isOpen;
  drawer.classList.toggle("open", isOpen);
  drawer.setAttribute("aria-hidden", String(!isOpen));

  if (!isOpen) return;

  if (state.drawerLoading) {
    drawer.innerHTML = `
      <div class="drawer-header">
        <div><div class="eyebrow">EVIDENCE INVESTIGATION</div><h2 id="drawer-title">Loading alert #${state.drawerAlertId}…</h2></div>
        <button class="icon-button" data-close-drawer type="button" aria-label="Close">✕</button>
      </div>
      <div class="drawer-body"><div class="loading-state"><div class="loading-spinner"></div><span>Loading linked evidence events…</span></div></div>`;
    return;
  }

  if (state.drawerData?.error) {
    drawer.innerHTML = `
      <div class="drawer-header">
        <div><div class="eyebrow">ERROR</div><h2 id="drawer-title">Could not load alert</h2></div>
        <button class="icon-button" data-close-drawer type="button" aria-label="Close">✕</button>
      </div>
      <div class="drawer-body"><div class="empty-state"><strong>${escapeHtml(state.drawerData.error)}</strong></div></div>`;
    return;
  }

  const alert = state.drawerData.alert;
  const events = state.drawerData.evidence_events || [];
  const sev = String(alert.severity || "medium").toLowerCase();
  const status = String(alert.status || "open").toLowerCase();

  drawer.innerHTML = `
    <div class="drawer-header">
      <div>
        <div class="eyebrow">ALERT #${alert.id} · ${escapeHtml(alert.rule_id || "DETECTION")}</div>
        <h2 id="drawer-title">${escapeHtml(humanize(alert.rule_name))}</h2>
      </div>
      <button class="icon-button" data-close-drawer type="button" aria-label="Close">✕</button>
    </div>

    <div class="drawer-body">
      <div class="drawer-summary-box">
        <div class="alert-badges" style="margin-bottom:10px">
          ${alert.rule_id ? `<span class="rule-id-badge">${escapeHtml(alert.rule_id)}</span>` : ""}
          ${alert.mitre_technique ? `<span class="mitre-badge">${escapeHtml(alert.mitre_technique)}</span>` : ""}
          ${riskPill(alert.risk_score)}
          <span class="severity-badge ${escapeHtml(sev)}">${escapeHtml(sev)}</span>
          <span class="status-badge ${escapeHtml(status)}">${escapeHtml(humanize(status))}</span>
        </div>
        <div class="alert-row-description" style="margin:6px 0 0">${escapeHtml(alert.description)}</div>
        <div class="drawer-meta-grid">
          <div><span>Source IP</span><strong>${escapeHtml(alert.source_ip)}</strong></div>
          <div><span>Detected At</span><strong>${escapeHtml(formatTime(alert.created_at))}</strong></div>
          <div><span>Last Updated</span><strong>${escapeHtml(formatTime(alert.updated_at))}</strong></div>
          <div><span>Linked Evidence</span><strong>${events.length} event(s)</strong></div>
        </div>
        <div class="triage-actions" style="margin-top:14px;padding-top:12px;border-top:1px solid #1e324d">
          ${status !== "investigating" ? `<button class="button button-violet-soft button-sm" data-triage-id="${alert.id}" data-triage-status="investigating">Investigate</button>` : ""}
          ${status !== "resolved" ? `<button class="button button-success-soft button-sm" data-triage-id="${alert.id}" data-triage-status="resolved">Resolve</button>` : ""}
          ${status !== "false_positive" ? `<button class="button button-ghost button-sm" data-triage-id="${alert.id}" data-triage-status="false_positive">False positive</button>` : ""}
          ${status !== "open" ? `<button class="button button-danger-soft button-sm" data-triage-id="${alert.id}" data-triage-status="open">Reopen</button>` : ""}
        </div>
      </div>

      <div class="eyebrow">CHRONOLOGICAL EVIDENCE TIMELINE (${events.length})</div>
      ${events.length
        ? `<div class="timeline">
            ${events.map((ev) => `
              <div class="timeline-item ev-${escapeHtml(ev.event_type)}">
                <div class="timeline-top">
                  <div class="alert-title-group">
                    <span class="event-badge ${escapeHtml(ev.event_type)}">${escapeHtml(humanize(ev.event_type))}</span>
                    <span class="source-badge ${sourceBadgeClass(ev.source)}">${escapeHtml(ev.source || "api")}</span>
                    ${httpStatusBadge(ev.details)}
                  </div>
                  <span class="time-cell">${escapeHtml(formatTime(ev.created_at))}</span>
                </div>
                <div class="timeline-msg">
                  <strong class="mono">${escapeHtml(ev.source_ip)}</strong>
                  ${ev.username ? ` · user <strong>${escapeHtml(ev.username)}</strong>` : ""}
                  ${ev.request_path ? ` · <code>${escapeHtml(ev.request_path)}</code>` : ""}
                </div>
                <div class="timeline-msg" style="color:#96acc8;margin-top:3px">${escapeHtml(ev.message)}</div>
                ${ev.details?.raw_line ? `<div class="timeline-raw">${escapeHtml(ev.details.raw_line)}</div>` : ""}
              </div>`).join("")}
          </div>`
        : emptyState("No linked evidence records", "This alert predates evidence linking (migrated from midterm data).")}
    </div>`;
}

/* ---------------- Scenarios & Raw Log Presets ---------------- */
function randomOctet() {
  return 20 + Math.floor(Math.random() * 210);
}

function formatSyslogUtc(date) {
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const mon = months[date.getUTCMonth()];
  const day = String(date.getUTCDate()).padStart(2, " ");
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${mon} ${day} ${hh}:${mm}:${ss}`;
}

function formatNginxUtc(date) {
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const dd = String(date.getUTCDate()).padStart(2, "0");
  const mon = months[date.getUTCMonth()];
  const yyyy = date.getUTCFullYear();
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${dd}/${mon}/${yyyy}:${hh}:${mm}:${ss} +0000`;
}

function buildSshPreset() {
  const now = Date.now();
  const ip1 = `198.51.100.${randomOctet()}`;
  const ip2 = `198.51.100.${randomOctet()}`;
  const ts = (secOffset) => formatSyslogUtc(new Date(now - (180 - secOffset) * 1000));
  return [
    `${ts(0)} sentinel-lab sshd[5101]: Failed password for deploy from ${ip1} port 55101 ssh2`,
    `${ts(5)} sentinel-lab sshd[5102]: Failed password for deploy from ${ip1} port 55102 ssh2`,
    `${ts(10)} sentinel-lab sshd[5103]: Failed password for deploy from ${ip1} port 55103 ssh2`,
    `${ts(15)} sentinel-lab sshd[5104]: Failed password for deploy from ${ip1} port 55104 ssh2`,
    `${ts(20)} sentinel-lab sshd[5105]: Failed password for deploy from ${ip1} port 55105 ssh2`,
    `${ts(35)} sentinel-lab sshd[5106]: Accepted password for deploy from ${ip1} port 55106 ssh2`,
    `${ts(65)} sentinel-lab sudo:   deploy : TTY=pts/2 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/sh`,
    `${ts(90)} sentinel-lab sshd[5201]: Failed password for invalid user alice from ${ip2} port 49101 ssh2`,
    `${ts(95)} sentinel-lab sshd[5202]: Failed password for invalid user bob from ${ip2} port 49102 ssh2`,
    `${ts(100)} sentinel-lab sshd[5203]: Failed password for invalid user carol from ${ip2} port 49103 ssh2`,
    `${ts(105)} sentinel-lab sshd[5204]: Failed password for invalid user dave from ${ip2} port 49104 ssh2`,
  ].join("\n");
}

function buildNginxPreset() {
  const now = Date.now();
  const scanIp = `203.0.113.${randomOctet()}`;
  const travIp = `203.0.113.${randomOctet()}`;
  const ts = (secOffset) => formatNginxUtc(new Date(now - (60 - secOffset) * 1000));
  const paths = [
    "/backup.zip", "/phpmyadmin", "/server-status", "/api/debug", "/config.old",
    "/db.sql", "/hidden", "/staging", "/test-admin", "/v1/internal", "/.env",
  ];
  const lines = paths.map(
    (p, idx) =>
      `${scanIp} - - [${ts(idx * 3)}] "GET ${p} HTTP/1.1" ${idx % 3 === 0 ? 403 : 404} 153 "-" "gobuster/3.6"`
  );
  lines.push(
    `${travIp} - - [${ts(45)}] "GET /download?file=%252e%252e%252fetc/passwd HTTP/1.1" 400 150 "-" "curl/8.5.0"`
  );
  return lines.join("\n");
}

function scenarioEvents(kind) {
  if (kind === "normal") {
    return [
      { source_ip: "192.0.2.10", event_type: "auth_success", username: "analyst", message: "Synthetic baseline login", details: { source: "simulation_lab" } },
      { source_ip: "192.0.2.10", event_type: "web_request", username: "analyst", request_path: "/portal/home", message: "Normal portal request", details: { source: "simulation_lab", status_code: 200 } },
    ];
  }
  if (kind === "killchain") {
    const ip = `198.51.100.${randomOctet()}`;
    const user = `svc-${randomOctet()}`;
    return [
      ...Array.from({ length: 5 }, (_, i) => ({
        source_ip: ip, event_type: "auth_failure", username: user,
        message: `Kill-chain SSH brute-force attempt ${i + 1}/5`,
        details: { source: "simulation_lab", scenario: "kill_chain" },
      })),
      {
        source_ip: ip, event_type: "auth_success", username: user,
        message: `Compromised SSH login for ${user} from ${ip}`,
        details: { source: "simulation_lab", scenario: "kill_chain" },
      },
      {
        source_ip: "127.0.0.1", event_type: "privilege_change", username: user,
        message: `Post-compromise local sudo escalation by ${user}: /bin/sh`,
        details: { source: "simulation_lab", scenario: "kill_chain", target_user: "root" },
      },
    ];
  }
  if (kind === "webrecon") {
    const ip = `203.0.113.${randomOctet()}`;
    const paths = [
      "/backup.tar.gz", "/admin-old", "/phpinfo.php", "/debug/vars", "/api/swagger",
      "/server-status", "/db.sql", "/staging", "/internal/metrics", "/secret-panel", "/.env",
    ];
    return paths.map((path, i) => ({
      source_ip: ip, event_type: "web_request", request_path: path,
      message: `Synthetic recon request ${path}`,
      details: { source: "simulation_lab", status_code: i % 3 === 0 ? 403 : 404 },
    }));
  }
  if (kind === "spray") {
    const ip = `198.51.100.${randomOctet()}`;
    return ["alice", "bob", "carol", "dave"].map((username) => ({
      source_ip: ip, event_type: "auth_failure", username,
      message: `Password spray login failure for ${username}`,
      details: { source: "simulation_lab", scenario: "password_spray" },
    }));
  }
  if (kind === "traversal") {
    const ip = `203.0.113.${randomOctet()}`;
    return [{
      source_ip: ip, event_type: "web_request", username: "web-user",
      request_path: "/download?file=%252e%252e%252fetc/passwd",
      message: "Double-encoded path traversal attempt",
      details: { source: "simulation_lab", status_code: 400 },
    }];
  }
  if (kind === "privburst") {
    const ip = `192.0.2.${randomOctet()}`;
    return [1, 2, 3].map((n) => ({
      source_ip: ip, event_type: "privilege_change", username: "ops",
      message: `Rapid privilege elevation #${n}/3`,
      details: { source: "simulation_lab", scenario: "priv_burst" },
    }));
  }
  return [];
}

function ensureApiKeyForAction() {
  if (!state.apiKey) {
    showToastMessage("Enter and save your INGESTION_API_KEY first (Option A auth)");
    $("ingestion-api-key-input")?.focus();
    return false;
  }
  return true;
}

async function runScenario(kind, button) {
  if (state.scenarioRunning || !ensureApiKeyForAction()) return;
  const events = scenarioEvents(kind);
  if (!events.length) return;
  state.scenarioRunning = true;
  button.disabled = true;
  const original = button.innerHTML;
  button.innerHTML = '<span class="button-spinner"></span> Sending…';
  let createdAlerts = [];
  try {
    for (const ev of events) {
      const res = await postIngest("/api/events", ev);
      if (!res.ok) throw new Error(res.body.error || `HTTP ${res.status}`);
      createdAlerts.push(...(res.body.new_alerts || []));
    }
    state.scenarioRunning = false;
    await refreshData({ forceRender: true });
    const unique = [...new Set(createdAlerts)];
    showToastMessage(
      unique.length
        ? `${events.length} events sent · triggered: ${unique.map(humanize).join(", ")}`
        : `${events.length} events sent (no alerts triggered)`
    );
  } catch (err) {
    showToastMessage(`Scenario failed: ${err.message}`);
  } finally {
    state.scenarioRunning = false;
    button.disabled = false;
    button.innerHTML = original;
  }
}

async function handleRawReplay() {
  if (state.scenarioRunning || !ensureApiKeyForAction()) return;
  const text = state.rawLogText.trim();
  if (!text) {
    showToastMessage("Paste raw logs or click a preset button first");
    return;
  }
  const btn = $("submit-raw-logs-btn");
  state.scenarioRunning = true;
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<span class="button-spinner"></span> Parsing &amp; ingesting…';
  }
  try {
    const res = await postIngest("/api/ingest/raw", {
      raw_logs: text,
      format: state.rawLogFormat,
      source: "raw_replay",
    });
    if (!res.ok) {
      state.replayResult = { error: true, headline: `HTTP ${res.status}: ${res.body.error || "Ingestion failed"}` };
      showToastMessage(`Raw replay failed (${res.status})`);
    } else {
      const uniqueAlerts = [...new Set(res.body.alerts_created || [])];
      state.replayResult = {
        error: false,
        headline: `HTTP 201 · Ingested ${res.body.ingested_count} events (${res.body.skipped_count} skipped) · ${uniqueAlerts.length} alert rule(s) triggered`,
        alerts: uniqueAlerts,
      };
      showToastMessage(`Replayed ${res.body.ingested_count} raw log events`);
    }
    state.scenarioRunning = false;
    await refreshData({ forceRender: true });
  } catch (err) {
    state.replayResult = { error: true, headline: err.message };
    state.scenarioRunning = false;
    renderPage();
  }
}

async function handleTestAuth() {
  const probePayload = {
    source_ip: "192.0.2.250",
    event_type: "auth_success",
    username: "auth-probe",
    message: "X-API-Key live authentication test",
    details: { source: "simulation_lab", test: "auth_verify" },
  };
  try {
    const unauth = await postIngest("/api/events", probePayload, "");
    if (!state.apiKey) {
      state.authCheckResult = {
        tone: unauth.status === 401 ? "warn" : "err",
        text: `Unauthenticated POST /api/events → HTTP ${unauth.status} (${unauth.body.error || "blocked"}). Enter your key to test HTTP 201.`,
      };
      renderPage();
      return;
    }
    const authed = await postIngest("/api/events", probePayload, state.apiKey);
    if (unauth.status === 401 && authed.status === 201) {
      state.authCheckResult = {
        tone: "ok",
        text: `PASS · Without X-API-Key → HTTP 401 Unauthorized | With X-API-Key → HTTP 201 Created (event #${authed.body.event?.id})`,
      };
      await refreshData({ forceRender: true });
    } else {
      state.authCheckResult = {
        tone: "err",
        text: `Without key → HTTP ${unauth.status} | With entered key → HTTP ${authed.status} (${authed.body.error || "check INGESTION_API_KEY"})`,
      };
      renderPage();
    }
  } catch (err) {
    state.authCheckResult = { tone: "err", text: `Auth check error: ${err.message}` };
    renderPage();
  }
}

async function handleTriageUpdate(alertId, newStatus) {
  try {
    const resp = await patchJson(`/api/alerts/${alertId}`, { status: newStatus });
    showToastMessage(`Alert #${alertId} marked as ${humanize(newStatus)}`);
    if (state.drawerAlertId === alertId && state.drawerData?.alert) {
      state.drawerData.alert = resp.alert;
      renderDrawer();
    }
    await refreshData({ forceRender: state.drawerAlertId === null });
  } catch (err) {
    showToastMessage(`Triage update failed: ${err.message}`);
  }
}

/* ---------------- Event Handlers ---------------- */
function attachPageHandlers() {
  // Alerts filters
  document.querySelectorAll("[data-status-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.alertStatus = btn.dataset.statusTab;
      renderPage();
      fetchFilteredAlertsOnly();
    });
  });

  $("alert-severity-filter")?.addEventListener("change", (e) => {
    state.alertSeverity = e.target.value;
    fetchFilteredAlertsOnly();
  });

  $("alert-search")?.addEventListener("input", (e) => {
    state.alertSearch = e.target.value;
    window.clearTimeout(searchDebounceTimer);
    searchDebounceTimer = window.setTimeout(() => fetchFilteredAlertsOnly(), 220);
  });

  // Event Explorer filters
  $("event-search")?.addEventListener("input", (e) => {
    state.eventSearch = e.target.value;
    window.clearTimeout(searchDebounceTimer);
    searchDebounceTimer = window.setTimeout(() => fetchFilteredEventsOnly(), 220);
  });

  $("event-type-filter")?.addEventListener("change", (e) => {
    state.eventType = e.target.value;
    fetchFilteredEventsOnly();
  });

  $("event-source-filter")?.addEventListener("change", (e) => {
    state.eventSource = e.target.value;
    fetchFilteredEventsOnly();
  });

  // Simulation Lab & API Key controls
  $("save-api-key-btn")?.addEventListener("click", () => {
    const val = $("ingestion-api-key-input")?.value.trim() || "";
    state.apiKey = val;
    if (val) window.sessionStorage.setItem(API_KEY_STORAGE, val);
    else window.sessionStorage.removeItem(API_KEY_STORAGE);
    state.authCheckResult = null;
    renderPage();
    showToastMessage(val ? "Ingestion API key saved in sessionStorage" : "Ingestion API key cleared");
  });

  $("clear-api-key-btn")?.addEventListener("click", () => {
    state.apiKey = "";
    window.sessionStorage.removeItem(API_KEY_STORAGE);
    state.authCheckResult = null;
    renderPage();
    showToastMessage("Ingestion API key cleared from session");
  });

  $("test-auth-btn")?.addEventListener("click", handleTestAuth);

  $("raw-log-textarea")?.addEventListener("input", (e) => {
    state.rawLogText = e.target.value;
  });

  $("raw-log-format")?.addEventListener("change", (e) => {
    state.rawLogFormat = e.target.value;
  });

  $("load-ssh-preset")?.addEventListener("click", () => {
    state.rawLogText = buildSshPreset();
    state.rawLogFormat = "auth_log";
    state.replayResult = null;
    renderPage();
    showToastMessage("Loaded fresh SSH brute-force + kill-chain + spray log preset");
  });

  $("load-nginx-preset")?.addEventListener("click", () => {
    state.rawLogText = buildNginxPreset();
    state.rawLogFormat = "nginx";
    state.replayResult = null;
    renderPage();
    showToastMessage("Loaded fresh Nginx directory scan + sensitive probe + traversal preset");
  });

  $("submit-raw-logs-btn")?.addEventListener("click", handleRawReplay);

  document.querySelectorAll("[data-scenario]").forEach((button) => {
    button.addEventListener("click", () => runScenario(button.dataset.scenario, button));
  });
}

function emptyState(title, description) {
  return `<div class="empty-state"><div class="empty-icon">⌁</div><strong>${escapeHtml(title)}</strong><p>${escapeHtml(description)}</p></div>`;
}

function showToastMessage(message) {
  const toast = $("toast");
  if (!toast) return;
  toast.textContent = message;
  toast.classList.add("visible");
  window.clearTimeout(showToastMessage.timeout);
  showToastMessage.timeout = window.setTimeout(() => toast.classList.remove("visible"), 3400);
}

function handleRoute() {
  const route = window.location.hash.replace(/^#\/?/, "").split("/")[0] || "overview";
  state.page = pageNames[route] ? route : "overview";
  renderPage();
  refreshData({ forceRender: true });
}

document.addEventListener("click", (event) => {
  const refreshTrigger = event.target.closest("[data-action='refresh']");
  if (refreshTrigger) {
    refreshData({ showToast: true, forceRender: true });
    return;
  }
  const inspectBtn = event.target.closest("[data-inspect-alert]");
  if (inspectBtn) {
    openEvidenceDrawer(Number(inspectBtn.dataset.inspectAlert));
    return;
  }
  const triageBtn = event.target.closest("[data-triage-id]");
  if (triageBtn) {
    handleTriageUpdate(Number(triageBtn.dataset.triageId), triageBtn.dataset.triageStatus);
    return;
  }
  if (event.target.closest("[data-close-drawer]") || event.target === $("drawer-backdrop")) {
    closeEvidenceDrawer();
  }
});

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && state.drawerAlertId !== null) {
    closeEvidenceDrawer();
  }
});

window.addEventListener("hashchange", handleRoute);
$("refresh-button")?.addEventListener("click", () => refreshData({ showToast: true, forceRender: true }));

handleRoute();
window.setInterval(() => refreshData({ forceRender: false }), 12000);
