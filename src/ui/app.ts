import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables
} from "@modelcontextprotocol/ext-apps";
import {
  DEFAULT_LOCALE,
  normalizeLocale,
  UI_MESSAGES,
  type SupportedLocale,
  type UiDictionary
} from "../shared/i18n.js";

interface FleetHost {
  id: string;
  hostname: string;
  user?: string;
  port: number;
  identityFile?: string;
  jumpHost?: string;
  tags: string[];
  group: string;
  readOnly: boolean;
  notes: string;
  source: "ssh_config" | "inventory" | "merged";
}

interface HostTelemetry {
  hostId: string;
  hostname: string;
  reachable: boolean;
  latencyMs: number;
  checkedAt: string;
  error?: string;
  remoteHostname?: string;
  osPrettyName?: string;
  kernel?: string;
  arch?: string;
  libc?: string;
  initSystem?: string;
  uptimeHuman?: string;
  cpuCores?: number;
  cpuPercent?: number;
  load1?: number;
  memTotalMb?: number;
  memUsedMb?: number;
  memPercent?: number;
  diskTotalGb?: number;
  diskUsedGb?: number;
  diskPercent?: number;
  runningContainers?: number | null;
  failedUnits?: number | null;
}

interface TelemetryHistoryPoint {
  ts: string;
  cpu?: number;
  mem?: number;
  disk?: number;
  load1?: number;
  latencyMs: number;
}

interface AlertThresholds {
  cpuWarn: number;
  cpuCrit: number;
  memWarn: number;
  memCrit: number;
  diskWarn: number;
  diskCrit: number;
}

interface ManagedTunnel {
  id: string;
  hostId: string;
  localHost: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  label: string;
  pid: number | null;
  startedAt: string;
  expiresAt: string;
  status: "active" | "exited";
  lastError?: string;
}

interface AuditLogEntry {
  timestamp: string;
  action: string;
  targets: string[];
  detail: string;
  safetyTier: "SAFE_READ" | "MUTATING_CONFIRM" | "CRITICAL_BLOCKED";
  status: "executed" | "blocked" | "confirm_required" | "failed";
  reason?: string;
  durationMs?: number;
}

interface HostDeepInspection {
  hostId: string;
  checkedAt: string;
  ok: boolean;
  error?: string;
  containerRuntime: "docker" | "podman" | "none";
  containers: Array<{
    name: string;
    image: string;
    status: string;
    ports: string;
    cpuPercent?: string;
    memUsage?: string;
  }>;
  initSystem: string;
  services: Array<{
    name: string;
    state: string;
    subState: string;
    description: string;
    failed: boolean;
  }>;
  listeningPorts: Array<{
    proto: string;
    localAddress: string;
    process: string;
  }>;
}

interface HostSecurityAuditReport {
  hostId: string;
  checkedAt: string;
  ok: boolean;
  error?: string;
  score: number;
  findings: Array<{
    id: string;
    severity: "high" | "medium" | "low" | "pass";
    title: string;
    observed: string;
    recommendation: string;
  }>;
  publicPorts: string[];
}

interface DashboardPayload {
  generatedAt: string;
  locale?: SupportedLocale;
  globalReadOnly: boolean;
  redactSecrets?: boolean;
  thresholds?: AlertThresholds;
  hosts: FleetHost[];
  telemetry: Record<string, HostTelemetry>;
  history?: Record<string, TelemetryHistoryPoint[]>;
  tunnels?: ManagedTunnel[];
  recentAudit: AuditLogEntry[];
  activeFilterTag?: string | null;
  hostInspection?: HostDeepInspection;
  securityReport?: HostSecurityAuditReport;
}

const DEFAULT_THRESH: AlertThresholds = {
  cpuWarn: 75,
  cpuCrit: 90,
  memWarn: 80,
  memCrit: 92,
  diskWarn: 80,
  diskCrit: 90
};

const state: {
  locale: SupportedLocale;
  userManuallyPickedLocale: boolean;
  payload: DashboardPayload;
  activeTab: "hosts" | "tunnels" | "audit";
  selectedTag: string;
  searchQuery: string;
  selectedHosts: Set<string>;
  probingHosts: Set<string>;
  canMessage: boolean;
  canUpdateContext: boolean;
  editingHostId: string | null;
  inspectingHostId: string | null;
  inspectSubTab: "containers" | "services" | "ports" | "security";
  inspectLoading: boolean;
  inspections: Record<string, HostDeepInspection>;
  securityReports: Record<string, HostSecurityAuditReport>;
} = {
  locale: DEFAULT_LOCALE,
  userManuallyPickedLocale: false,
  payload: {
    generatedAt: "",
    locale: DEFAULT_LOCALE,
    globalReadOnly: false,
    redactSecrets: true,
    thresholds: DEFAULT_THRESH,
    hosts: [],
    telemetry: {},
    history: {},
    tunnels: [],
    recentAudit: []
  },
  activeTab: "hosts",
  selectedTag: "all",
  searchQuery: "",
  selectedHosts: new Set(),
  probingHosts: new Set(),
  canMessage: false,
  canUpdateContext: false,
  editingHostId: null,
  inspectingHostId: null,
  inspectSubTab: "containers",
  inspectLoading: false,
  inspections: {},
  securityReports: {}
};

const app = new App({ name: "Fleet Ops", version: "1.1.0" }, {});

function t(): UiDictionary {
  return UI_MESSAGES[state.locale] ?? UI_MESSAGES.en;
}

function el<T extends HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

function escapeHtml(text: string): string {
  const div = document.createElement("div");
  div.textContent = text;
  return div.innerHTML;
}

function barLevelClass(pct: number | undefined, warn: number, crit: number): string {
  if (pct === undefined) return "";
  if (pct >= crit) return "crit";
  if (pct >= warn) return "warn";
  return "";
}

/**
 * F9: Renders an inline SVG sparkline polyline from recent telemetry history samples.
 */
function renderSparklineSvg(values: number[], color = "#38bdf8"): string {
  if (values.length < 2) return "";
  const w = 68;
  const h = 16;
  const step = w / (values.length - 1);
  const pts = values
    .map((v, idx) => {
      const clamped = Math.max(0, Math.min(100, v));
      const x = (idx * step).toFixed(1);
      const y = (h - (clamped / 100) * (h - 2) - 1).toFixed(1);
      return `${x},${y}`;
    })
    .join(" ");
  return `<svg class="sparkline-svg" viewBox="0 0 ${w} ${h}" aria-hidden="true"><polyline fill="none" stroke="${color}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" points="${pts}"/></svg>`;
}

function applyStaticTranslations() {
  const dict = t();
  document.documentElement.lang = state.locale;
  el<HTMLSelectElement>("lang-select").value = state.locale;

  el("subtitle-text").textContent = dict.subtitleDefault;
  el("ro-switch-label").title = dict.roSwitchTitle;
  el("redact-switch-label").title = dict.redactSwitchTitle;
  el("add-host-btn").textContent = dict.addHostBtn;
  const probeBtn = el<HTMLButtonElement>("probe-all-btn");
  probeBtn.textContent = state.probingHosts.size > 0 ? dict.probingBtn : dict.probeAllBtn;

  el("lbl-stat-total").textContent = dict.statTotal;
  el("lbl-stat-online").textContent = dict.statOnlineOffline;
  el("lbl-stat-readonly").textContent = dict.statReadOnly;
  el("lbl-stat-tunnels").textContent = dict.statTunnels;
  el("lbl-stat-audit").textContent = dict.statAudit;

  el("tab-hosts").textContent = dict.tabHosts;
  el("tab-tunnels").textContent = dict.tabTunnels;
  el("tab-audit").textContent = dict.tabAudit;
  el<HTMLInputElement>("search-input").placeholder = dict.searchPlaceholder;
  el<HTMLInputElement>("search-input").setAttribute("aria-label", dict.searchPlaceholder);

  el("probe-selected-btn").textContent = dict.probeSelectedBtn;
  el("attach-context-btn").textContent = dict.attachContextBtn;
  el("compare-chat-btn").textContent = dict.compareChatBtn;
  el("clear-selection-btn").textContent = dict.clearSelectionBtn;

  // Tunnel form labels
  el("lbl-tun-host").textContent = dict.tunnelHostLabel;
  el("lbl-tun-lport").textContent = dict.tunnelLocalPort;
  el("lbl-tun-rhost").textContent = dict.tunnelRemoteHost;
  el("lbl-tun-rport").textContent = dict.tunnelRemotePort;
  el("lbl-tun-label").textContent = dict.tunnelLabel;
  el("create-tunnel-btn").textContent = dict.tunnelCreateBtn;

  // Host modal labels
  el("host-modal-title").textContent = state.editingHostId
    ? dict.modalEditTitle(state.editingHostId)
    : dict.modalAddTitle;
  el("close-modal-x-btn").setAttribute("aria-label", dict.modalCloseAria);

  el("lbl-f-id").textContent = dict.fieldId;
  el<HTMLInputElement>("f-id").placeholder = dict.fieldIdPlaceholder;
  el("lbl-f-hostname").textContent = dict.fieldHostname;
  el<HTMLInputElement>("f-hostname").placeholder = dict.fieldHostnamePlaceholder;
  el("lbl-f-user").textContent = dict.fieldUser;
  el<HTMLInputElement>("f-user").placeholder = dict.fieldUserPlaceholder;
  el("lbl-f-port").textContent = dict.fieldPort;
  el("lbl-f-tags").textContent = dict.fieldTags;
  el<HTMLInputElement>("f-tags").placeholder = dict.fieldTagsPlaceholder;
  el("lbl-f-group").textContent = dict.fieldGroup;
  el<HTMLInputElement>("f-group").placeholder = dict.fieldGroupPlaceholder;
  el("lbl-f-jump").textContent = dict.fieldJump;
  el<HTMLInputElement>("f-jump").placeholder = dict.fieldJumpPlaceholder;
  el("lbl-f-key").textContent = dict.fieldKey;
  el<HTMLInputElement>("f-key").placeholder = dict.fieldKeyPlaceholder;
  el("lbl-f-notes").textContent = dict.fieldNotes;
  el<HTMLInputElement>("f-notes").placeholder = dict.fieldNotesPlaceholder;
  el("lbl-f-readonly").innerHTML = dict.fieldReadOnlyHtml;

  el("delete-host-btn").textContent = dict.btnDeleteHost;
  el("cancel-host-btn").textContent = dict.btnCancel;
  el("save-host-btn").textContent = dict.btnSaveHost;

  // Inspector modal tabs
  el("itab-containers").textContent = dict.inspectTabContainers;
  el("itab-services").textContent = dict.inspectTabServices;
  el("itab-ports").textContent = dict.inspectTabPorts;
  el("itab-security").textContent = dict.inspectTabSecurity;
  el("close-inspect-btn").setAttribute("aria-label", dict.modalCloseAria);
  if (state.inspectingHostId) {
    el("inspect-modal-title").textContent = dict.inspectTitle(state.inspectingHostId);
  }
}

function applyPayload(raw: unknown) {
  if (!raw || typeof raw !== "object") return;
  const data = raw as Partial<DashboardPayload>;
  if (data.locale && !state.userManuallyPickedLocale) {
    state.locale = normalizeLocale(data.locale);
  }
  if (data.hostInspection) {
    state.inspections[data.hostInspection.hostId] = data.hostInspection;
  }
  if (data.securityReport) {
    state.securityReports[data.securityReport.hostId] = data.securityReport;
  }
  state.payload = {
    generatedAt: data.generatedAt ?? new Date().toISOString(),
    locale: state.locale,
    globalReadOnly: Boolean(data.globalReadOnly),
    redactSecrets: data.redactSecrets !== undefined ? Boolean(data.redactSecrets) : true,
    thresholds: { ...DEFAULT_THRESH, ...(data.thresholds ?? {}) },
    hosts: Array.isArray(data.hosts) ? data.hosts : [],
    telemetry: data.telemetry && typeof data.telemetry === "object" ? data.telemetry : {},
    history: data.history && typeof data.history === "object" ? data.history : state.payload.history,
    tunnels: Array.isArray(data.tunnels) ? data.tunnels : state.payload.tunnels,
    recentAudit: Array.isArray(data.recentAudit) ? data.recentAudit : []
  };
  if (data.activeFilterTag) {
    state.selectedTag = data.activeFilterTag;
  }
  applyStaticTranslations();
  renderAll();
}

async function callAction(params: Record<string, unknown>, silentOnError = false) {
  try {
    const res = await app.callServerTool({
      name: "fleet_app_action",
      arguments: params
    });
    if (res?.structuredContent) {
      applyPayload(res.structuredContent);
    }
    return res;
  } catch (err) {
    if (!silentOnError) {
      el("subtitle-text").textContent = `${t().opFailedPrefix}${
        err instanceof Error ? err.message : String(err)
      }`;
    }
    throw err;
  }
}

async function probeTargets(targets?: string[]) {
  const ids =
    targets && targets.length > 0 ? targets : state.payload.hosts.map((h) => h.id);
  if (ids.length === 0) return;

  for (const id of ids) state.probingHosts.add(id);
  const probeBtn = el<HTMLButtonElement>("probe-all-btn");
  probeBtn.disabled = true;
  probeBtn.textContent = t().probingBtn;
  renderHostsGrid();

  try {
    await callAction({
      action: "probe_hosts",
      targets: targets && targets.length > 0 ? targets : undefined
    });
  } finally {
    state.probingHosts.clear();
    probeBtn.disabled = false;
    probeBtn.textContent = t().probeAllBtn;
    renderAll();
  }
}

function renderSummaryAndToolbar() {
  const dict = t();
  const { hosts, telemetry, recentAudit, globalReadOnly, redactSecrets, tunnels = [] } = state.payload;
  const probed = hosts.map((h) => telemetry[h.id]).filter(Boolean);
  const online = probed.filter((item) => item.reachable).length;
  const offline = probed.filter((item) => !item.reachable).length;
  const roCount = globalReadOnly ? hosts.length : hosts.filter((h) => h.readOnly).length;
  const activeTunCount = tunnels.filter((tun) => tun.status === "active").length;

  el("stat-total").textContent = String(hosts.length);
  el("stat-online").textContent = String(online);
  el("stat-offline").textContent = String(offline);
  el("stat-readonly").textContent = String(roCount);
  el("stat-tunnels").textContent = String(activeTunCount);
  el("stat-audit").textContent = String(recentAudit.length);

  const roToggle = el<HTMLInputElement>("global-ro-toggle");
  roToggle.checked = globalReadOnly;
  el("global-ro-label").textContent = globalReadOnly ? dict.roShieldLocked : dict.roShieldTiered;

  const redactToggle = el<HTMLInputElement>("redact-toggle");
  redactToggle.checked = redactSecrets !== false;
  el("redact-label").textContent = redactSecrets !== false ? dict.redactOnLabel : dict.redactOffLabel;

  const allTags = new Set<string>();
  for (const h of hosts) {
    for (const tag of h.tags) allTags.add(tag);
  }
  const pillsContainer = el("tag-pills");
  const tagsList = ["all", ...Array.from(allTags).sort()];
  pillsContainer.innerHTML = tagsList
    .map(
      (tag) =>
        `<button type="button" class="tag-pill ${state.selectedTag === tag ? "active" : ""}" data-tag="${escapeHtml(tag)}">${
          tag === "all" ? escapeHtml(dict.tagAll) : `#${escapeHtml(tag)}`
        }</button>`
    )
    .join("");

  // Populate tunnel host select
  const tunHostSelect = el<HTMLSelectElement>("tun-host");
  const prevVal = tunHostSelect.value;
  tunHostSelect.innerHTML = hosts
    .map((h) => `<option value="${escapeHtml(h.id)}">${escapeHtml(h.id)} (${escapeHtml(h.hostname)})</option>`)
    .join("");
  if (prevVal && hosts.some((h) => h.id === prevVal)) {
    tunHostSelect.value = prevVal;
  }

  const selBar = el("selection-bar");
  const count = state.selectedHosts.size;
  selBar.hidden = count === 0 || state.activeTab !== "hosts";
  el("selection-count").textContent = dict.selectedCount(count);
  el("attach-context-btn").hidden = !state.canUpdateContext;
  el("compare-chat-btn").hidden = !state.canMessage;
}

function getFilteredHosts(): FleetHost[] {
  const q = state.searchQuery.trim().toLowerCase();
  return state.payload.hosts.filter((h) => {
    if (state.selectedTag !== "all" && !h.tags.includes(state.selectedTag)) {
      return false;
    }
    if (!q) return true;
    const tel = state.payload.telemetry[h.id];
    const hay = [
      h.id,
      h.hostname,
      h.user ?? "",
      h.group,
      h.notes,
      ...h.tags,
      tel?.osPrettyName ?? "",
      tel?.initSystem ?? ""
    ]
      .join(" ")
      .toLowerCase();
    return hay.includes(q);
  });
}

function renderHostsGrid() {
  const dict = t();
  const thresh = state.payload.thresholds ?? DEFAULT_THRESH;
  const grid = el("hosts-grid");
  const filtered = getFilteredHosts();

  if (state.payload.hosts.length === 0) {
    grid.innerHTML = `
      <div class="empty-state">
        <p><strong>${escapeHtml(dict.emptyFleetTitle)}</strong></p>
        <p>${dict.emptyFleetDescHtml}</p>
      </div>`;
    return;
  }

  if (filtered.length === 0) {
    grid.innerHTML = `<div class="empty-state"><p>${escapeHtml(dict.noMatchingHosts)}</p></div>`;
    return;
  }

  grid.innerHTML = filtered
    .map((h) => {
      const tel = state.payload.telemetry[h.id];
      const series = state.payload.history?.[h.id] ?? [];
      const isProbing = state.probingHosts.has(h.id);
      const isSelected = state.selectedHosts.has(h.id);
      const isRo = state.payload.globalReadOnly || h.readOnly;

      let statusHtml = `<span class="status-badge status-idle">${escapeHtml(dict.statusIdle)}</span>`;
      if (isProbing) {
        statusHtml = `<span class="status-badge status-idle">${escapeHtml(dict.statusProbing)}</span>`;
      } else if (tel?.reachable) {
        statusHtml = `<span class="status-badge status-online">● ${tel.latencyMs}ms</span>`;
      } else if (tel && !tel.reachable) {
        statusHtml = `<span class="status-badge status-offline">${escapeHtml(dict.statusOffline)}</span>`;
      }

      const chips: string[] = [];
      if (isRo) chips.push(`<span class="chip chip-ro">${escapeHtml(dict.chipReadOnly)}</span>`);
      for (const tag of h.tags) {
        chips.push(`<span class="chip">#${escapeHtml(tag)}</span>`);
      }
      if (tel?.osPrettyName) {
        chips.push(`<span class="chip">${escapeHtml(tel.osPrettyName)}</span>`);
      }
      if (tel?.initSystem) {
        chips.push(
          `<span class="chip">${escapeHtml(tel.initSystem)}${tel.libc === "musl" ? " · musl" : ""}</span>`
        );
      }
      if (typeof tel?.runningContainers === "number" && tel.runningContainers > 0) {
        chips.push(`<span class="chip">${escapeHtml(dict.chipContainers(tel.runningContainers))}</span>`);
      }
      if (typeof tel?.failedUnits === "number" && tel.failedUnits > 0) {
        chips.push(`<span class="chip chip-alert">${escapeHtml(dict.chipFailedUnits(tel.failedUnits))}</span>`);
      }

      const cpuSeries = series.map((p) => p.cpu).filter((v): v is number => typeof v === "number");
      const memSeries = series.map((p) => p.mem).filter((v): v is number => typeof v === "number");

      let bodyHtml = "";
      if (tel && !tel.reachable) {
        bodyHtml = `<div class="error-box">${escapeHtml(tel.error ?? "SSH connection failed")}</div>`;
      } else if (tel && tel.reachable) {
        const cpuPct = tel.cpuPercent ?? 0;
        const memPct = tel.memPercent ?? 0;
        const diskPct = tel.diskPercent ?? 0;
        bodyHtml = `
          <div class="metrics">
            <div class="metric-row">
              <div class="metric-header sparkline-row">
                <span>${escapeHtml(dict.metricCpu(tel.cpuCores ?? 1, tel.load1 ?? "-"))}</span>
                ${renderSparklineSvg(cpuSeries, "#38bdf8")}
                <span>${tel.cpuPercent !== undefined ? `${tel.cpuPercent}%` : "-"}</span>
              </div>
              <div class="metric-bar"><div class="metric-fill ${barLevelClass(tel.cpuPercent, thresh.cpuWarn, thresh.cpuCrit)}" style="width:${Math.min(100, cpuPct)}%"></div></div>
            </div>
            <div class="metric-row">
              <div class="metric-header sparkline-row">
                <span>${escapeHtml(dict.metricMem(tel.memUsedMb ?? "-", tel.memTotalMb ?? "-"))}</span>
                ${renderSparklineSvg(memSeries, "#10b981")}
                <span>${tel.memPercent !== undefined ? `${tel.memPercent}%` : "-"}</span>
              </div>
              <div class="metric-bar"><div class="metric-fill ${barLevelClass(tel.memPercent, thresh.memWarn, thresh.memCrit)}" style="width:${Math.min(100, memPct)}%"></div></div>
            </div>
            <div class="metric-row">
              <div class="metric-header">
                <span>${escapeHtml(dict.metricDisk(tel.diskUsedGb ?? "-", tel.diskTotalGb ?? "-"))}</span>
                <span>${tel.diskPercent !== undefined ? `${tel.diskPercent}%` : "-"}</span>
              </div>
              <div class="metric-bar"><div class="metric-fill ${barLevelClass(tel.diskPercent, thresh.diskWarn, thresh.diskCrit)}" style="width:${Math.min(100, diskPct)}%"></div></div>
            </div>
          </div>`;
      } else {
        bodyHtml = `<div class="host-addr">${escapeHtml(h.notes || dict.idleCardHint)}</div>`;
      }

      const addrDisplay = `${h.user ? `${h.user}@` : ""}${h.hostname}:${h.port}${
        h.jumpHost ? ` (via ${h.jumpHost})` : ""
      }`;

      return `
        <article class="host-card ${isSelected ? "selected" : ""}" data-host-id="${escapeHtml(h.id)}">
          <div class="card-head">
            <div class="card-title-row">
              <input type="checkbox" class="host-select-cb" data-id="${escapeHtml(h.id)}" ${
                isSelected ? "checked" : ""
              } aria-label="Select ${escapeHtml(h.id)}" />
              <div>
                <div class="host-id">${escapeHtml(h.id)}</div>
                <div class="host-addr">${escapeHtml(addrDisplay)}</div>
              </div>
            </div>
            ${statusHtml}
          </div>
          <div class="meta-badges">${chips.join("")}</div>
          ${bodyHtml}
          <div class="card-foot">
            <span class="host-addr">${tel?.uptimeHuman ? escapeHtml(dict.uptimePrefix(tel.uptimeHuman)) : ""}</span>
            <div class="card-actions">
              <button type="button" class="btn btn-sm btn-secondary act-probe" data-id="${escapeHtml(h.id)}">${escapeHtml(dict.btnProbe)}</button>
              <button type="button" class="btn btn-sm btn-secondary act-inspect" data-id="${escapeHtml(h.id)}">${escapeHtml(dict.btnInspect)}</button>
              <button type="button" class="btn btn-sm btn-secondary act-ro" data-id="${escapeHtml(h.id)}" data-ro="${
                h.readOnly ? "1" : "0"
              }" title="${escapeHtml(dict.btnRoTitle)}">${escapeHtml(
                h.readOnly ? dict.btnUnlockRo : dict.btnLockRo
              )}</button>
              <button type="button" class="btn btn-sm btn-secondary act-edit" data-id="${escapeHtml(h.id)}">${escapeHtml(dict.btnEdit)}</button>
              ${
                state.canMessage
                  ? `<button type="button" class="btn btn-sm btn-primary act-diagnose" data-id="${escapeHtml(h.id)}">${escapeHtml(dict.btnDiagnose)}</button>`
                  : ""
              }
            </div>
          </div>
        </article>`;
    })
    .join("");
}

function renderTunnelsList() {
  const dict = t();
  const container = el("tunnels-list");
  const tunnels = state.payload.tunnels ?? [];
  if (tunnels.length === 0) {
    container.innerHTML = `<div class="empty-state"><p>${escapeHtml(dict.emptyTunnels)}</p></div>`;
    return;
  }

  container.innerHTML = tunnels
    .map(
      (tun) => `
      <div class="audit-item">
        <div class="audit-top">
          <span><strong>${escapeHtml(tun.label)}</strong> · <span class="${
            tun.status === "active" ? "txt-ok" : "txt-err"
          }">● ${escapeHtml(tun.status.toUpperCase())}</span> (PID ${tun.pid ?? "-"})</span>
          <button type="button" class="btn btn-sm btn-danger act-close-tunnel" data-tid="${escapeHtml(tun.id)}">${escapeHtml(dict.tunnelCloseBtn)}</button>
        </div>
        <div class="audit-cmd">127.0.0.1:${tun.localPort} ──▶ ${escapeHtml(tun.hostId)} ──▶ ${escapeHtml(tun.remoteHost)}:${tun.remotePort}</div>
        <div class="host-addr">Auto-expires: ${escapeHtml(tun.expiresAt.replace("T", " ").slice(0, 19))}</div>
      </div>`
    )
    .join("");
}

function renderAuditList() {
  const dict = t();
  const container = el("audit-list");
  const entries = state.payload.recentAudit;
  if (entries.length === 0) {
    container.innerHTML = `<div class="empty-state"><p>${escapeHtml(dict.emptyAudit)}</p></div>`;
    return;
  }

  container.innerHTML = entries
    .map((item) => {
      let badgeClass = "txt-ok";
      let badgeLabel = dict.auditExecuted;
      if (item.status === "blocked") {
        badgeClass = "txt-err";
        badgeLabel = dict.auditBlocked;
      } else if (item.status === "confirm_required") {
        badgeClass = "txt-warn";
        badgeLabel = dict.auditConfirm;
      } else if (item.status === "failed") {
        badgeClass = "txt-err";
        badgeLabel = dict.auditFailed;
      }
      const timeStr = item.timestamp.replace("T", " ").slice(0, 19);
      return `
        <div class="audit-item">
          <div class="audit-top">
            <span><strong>${escapeHtml(item.action)}</strong> · ${escapeHtml(dict.auditTargets)}: <code>${escapeHtml(item.targets.join(", "))}</code></span>
            <span class="${badgeClass}"><strong>${escapeHtml(badgeLabel)}</strong> (${escapeHtml(item.safetyTier)}${
              item.durationMs !== undefined ? ` · ${item.durationMs}ms` : ""
            }) · ${escapeHtml(timeStr)}</span>
          </div>
          <div class="audit-cmd">${escapeHtml(item.detail)}</div>
          ${item.reason ? `<div class="host-addr">${escapeHtml(dict.auditReason)}: ${escapeHtml(item.reason)}</div>` : ""}
        </div>`;
    })
    .join("");
}

function renderInspectorContent() {
  const dict = t();
  const hostId = state.inspectingHostId;
  if (!hostId) return;

  el("itab-containers").classList.toggle("active", state.inspectSubTab === "containers");
  el("itab-services").classList.toggle("active", state.inspectSubTab === "services");
  el("itab-ports").classList.toggle("active", state.inspectSubTab === "ports");
  el("itab-security").classList.toggle("active", state.inspectSubTab === "security");

  const box = el("inspect-content");
  if (state.inspectLoading) {
    box.innerHTML = `<div class="empty-state"><p>⏳ ${escapeHtml(dict.inspectLoading)}</p></div>`;
    return;
  }

  if (state.inspectSubTab === "security") {
    const rep = state.securityReports[hostId];
    if (!rep) {
      box.innerHTML = `
        <div class="empty-state">
          <p><button type="button" class="btn btn-primary" id="run-sec-scan-btn">${escapeHtml(dict.inspectRunSecurityBtn)}</button></p>
        </div>`;
      return;
    }
    if (!rep.ok) {
      box.innerHTML = `<div class="error-box">${escapeHtml(rep.error ?? "Scan failed")}</div>`;
      return;
    }
    const scoreClass = rep.score >= 85 ? "txt-ok" : rep.score >= 65 ? "txt-warn" : "txt-err";
    box.innerHTML = `
      <div class="score-banner">
        <span><strong>${escapeHtml(dict.inspectScoreLabel)}</strong></span>
        <strong class="stat-value ${scoreClass}">${rep.score} / 100</strong>
      </div>
      ${rep.findings
        .map(
          (f) => `
        <div class="audit-item">
          <div class="audit-top">
            <strong>${
              f.severity === "high"
                ? "🔴 HIGH"
                : f.severity === "medium"
                  ? "🟠 MEDIUM"
                  : f.severity === "low"
                    ? "🟡 LOW"
                    : "✅ PASS"
            } · ${escapeHtml(f.title)}</strong>
            <code>${escapeHtml(f.observed)}</code>
          </div>
          ${f.severity !== "pass" ? `<div class="host-addr">${escapeHtml(f.recommendation)}</div>` : ""}
        </div>`
        )
        .join("")}`;
    return;
  }

  const ins = state.inspections[hostId];
  if (!ins) {
    box.innerHTML = `<div class="empty-state"><p>${escapeHtml(dict.inspectLoading)}</p></div>`;
    return;
  }
  if (!ins.ok) {
    box.innerHTML = `<div class="error-box">${escapeHtml(ins.error ?? "Inspection failed")}</div>`;
    return;
  }

  if (state.inspectSubTab === "containers") {
    if (ins.containers.length === 0) {
      box.innerHTML = `<div class="empty-state"><p>No containers detected (runtime: ${escapeHtml(ins.containerRuntime)}).</p></div>`;
      return;
    }
    box.innerHTML = `
      <table class="mini-table">
        <thead><tr><th>Name</th><th>Image</th><th>Status</th><th>CPU / Mem</th><th></th></tr></thead>
        <tbody>
          ${ins.containers
            .map(
              (c) => `
            <tr>
              <td><strong>${escapeHtml(c.name)}</strong><div class="host-addr">${escapeHtml(c.ports)}</div></td>
              <td><code>${escapeHtml(c.image)}</code></td>
              <td>${escapeHtml(c.status)}</td>
              <td>${escapeHtml(c.cpuPercent || "-")} / ${escapeHtml(c.memUsage || "-")}</td>
              <td>${
                state.canMessage
                  ? `<button type="button" class="btn btn-sm btn-primary act-container-logs" data-cname="${escapeHtml(c.name)}">${escapeHtml(dict.btnAiContainerLogs)}</button>`
                  : ""
              }</td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>`;
    return;
  }

  if (state.inspectSubTab === "services") {
    if (ins.services.length === 0) {
      box.innerHTML = `<div class="empty-state"><p>No services reported (${escapeHtml(ins.initSystem)}).</p></div>`;
      return;
    }
    box.innerHTML = `
      <table class="mini-table">
        <thead><tr><th>Unit</th><th>State</th><th>Description</th></tr></thead>
        <tbody>
          ${ins.services
            .map(
              (s) => `
            <tr>
              <td><strong class="${s.failed ? "txt-err" : ""}">${s.failed ? "🔴 " : "🟢 "}${escapeHtml(s.name)}</strong></td>
              <td><code>${escapeHtml(s.state)}/${escapeHtml(s.subState)}</code></td>
              <td>${escapeHtml(s.description)}</td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>`;
    return;
  }

  // Ports tab
  if (ins.listeningPorts.length === 0) {
    box.innerHTML = `<div class="empty-state"><p>No listening ports reported.</p></div>`;
    return;
  }
  box.innerHTML = `
    <table class="mini-table">
      <thead><tr><th>Proto</th><th>Local Address</th><th>Process</th></tr></thead>
      <tbody>
        ${ins.listeningPorts
          .map(
            (p) => `
          <tr>
            <td><code>${escapeHtml(p.proto)}</code></td>
            <td><strong>${escapeHtml(p.localAddress)}</strong></td>
            <td><code>${escapeHtml(p.process || "-")}</code></td>
          </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
}

function renderAll() {
  el("view-hosts").hidden = state.activeTab !== "hosts";
  el("view-tunnels").hidden = state.activeTab !== "tunnels";
  el("view-audit").hidden = state.activeTab !== "audit";
  el("host-filters").style.display = state.activeTab === "hosts" ? "flex" : "none";
  el("tab-hosts").classList.toggle("active", state.activeTab === "hosts");
  el("tab-tunnels").classList.toggle("active", state.activeTab === "tunnels");
  el("tab-audit").classList.toggle("active", state.activeTab === "audit");

  renderSummaryAndToolbar();
  if (state.activeTab === "hosts") {
    renderHostsGrid();
  } else if (state.activeTab === "tunnels") {
    renderTunnelsList();
  } else {
    renderAuditList();
  }
  if (state.inspectingHostId && el<HTMLDialogElement>("inspect-modal").open) {
    renderInspectorContent();
  }
}

async function openInspectModal(hostId: string) {
  state.inspectingHostId = hostId;
  state.inspectSubTab = "containers";
  el("inspect-modal-title").textContent = t().inspectTitle(hostId);
  const dialog = el<HTMLDialogElement>("inspect-modal");
  dialog.returnValue = "";
  dialog.showModal();

  if (!state.inspections[hostId]) {
    state.inspectLoading = true;
    renderInspectorContent();
    try {
      await callAction({ action: "inspect_host", hostId });
    } finally {
      state.inspectLoading = false;
      renderInspectorContent();
    }
  } else {
    renderInspectorContent();
  }
}

function openHostModal(existing?: FleetHost) {
  const dict = t();
  const dialog = el<HTMLDialogElement>("host-modal");
  state.editingHostId = existing?.id ?? null;
  el("host-modal-title").textContent = existing ? dict.modalEditTitle(existing.id) : dict.modalAddTitle;

  const errBox = el("modal-error");
  errBox.hidden = true;
  errBox.textContent = "";

  const idInput = el<HTMLInputElement>("f-id");
  idInput.value = existing?.id ?? "";
  idInput.readOnly = Boolean(existing);

  el<HTMLInputElement>("f-hostname").value =
    existing && existing.hostname !== existing.id ? existing.hostname : "";
  el<HTMLInputElement>("f-user").value = existing?.user ?? "";
  el<HTMLInputElement>("f-port").value = existing && existing.port !== 22 ? String(existing.port) : "";
  el<HTMLInputElement>("f-tags").value = existing
    ? existing.tags.filter((tag) => tag !== "ssh-config" && tag !== "custom").join(", ")
    : "";
  el<HTMLInputElement>("f-group").value =
    existing && existing.group !== "ssh-config" && existing.group !== "default" ? existing.group : "";
  el<HTMLInputElement>("f-jump").value = existing?.jumpHost ?? "";
  el<HTMLInputElement>("f-key").value = existing?.identityFile ?? "";
  el<HTMLInputElement>("f-notes").value = existing?.notes ?? "";
  el<HTMLInputElement>("f-readonly").checked = Boolean(existing?.readOnly);

  el("delete-host-btn").hidden = !existing || existing.source === "ssh_config";
  dialog.returnValue = "";
  dialog.showModal();
}

async function submitHostModal() {
  const dict = t();
  const dialog = el<HTMLDialogElement>("host-modal");
  const errBox = el("modal-error");
  const idInput = el<HTMLInputElement>("f-id");
  const portInput = el<HTMLInputElement>("f-port");

  const id = idInput.value.trim();
  if (!id || !/^[A-Za-z0-9._-]+$/.test(id)) {
    errBox.textContent = dict.errInvalidHostId;
    errBox.hidden = false;
    idInput.focus();
    return;
  }

  const portStr = portInput.value.trim();
  let port: number | undefined;
  if (portStr) {
    const parsed = Number.parseInt(portStr, 10);
    if (!Number.isFinite(parsed) || parsed < 1 || parsed > 65535) {
      errBox.textContent = dict.errInvalidPort;
      errBox.hidden = false;
      portInput.focus();
      return;
    }
    port = parsed;
  }

  errBox.hidden = true;
  const hostname = el<HTMLInputElement>("f-hostname").value.trim() || undefined;
  const user = el<HTMLInputElement>("f-user").value.trim() || undefined;
  const tags = el<HTMLInputElement>("f-tags")
    .value.split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const group = el<HTMLInputElement>("f-group").value.trim() || undefined;
  const jumpHost = el<HTMLInputElement>("f-jump").value.trim() || undefined;
  const identityFile = el<HTMLInputElement>("f-key").value.trim() || undefined;
  const notes = el<HTMLInputElement>("f-notes").value.trim() || undefined;
  const readOnly = el<HTMLInputElement>("f-readonly").checked;

  dialog.close("save");
  await callAction({
    action: "upsert_host",
    host: { id, hostname, user, port, tags, group, jumpHost, identityFile, notes, readOnly }
  });
}

function installLightDismissFallback(dialog: HTMLDialogElement) {
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    dialog.addEventListener("click", (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const isInside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!isInside) dialog.close("cancel");
    });
  }
}

function wireEvents() {
  const hostDialog = el<HTMLDialogElement>("host-modal");
  const inspectDialog = el<HTMLDialogElement>("inspect-modal");
  installLightDismissFallback(hostDialog);
  installLightDismissFallback(inspectDialog);

  el("close-modal-x-btn").addEventListener("click", () => hostDialog.close("cancel"));
  el("cancel-host-btn").addEventListener("click", () => hostDialog.close("cancel"));
  el("close-inspect-btn").addEventListener("click", () => inspectDialog.close("cancel"));

  el("delete-host-btn").addEventListener("click", async () => {
    const targetId = state.editingHostId;
    hostDialog.close("delete");
    if (targetId) {
      await callAction({ action: "remove_host", hostId: targetId });
    }
  });
  el("save-host-btn").addEventListener("click", () => {
    void submitHostModal();
  });

  el("host-form").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.target as HTMLElement)?.tagName === "INPUT") {
      e.preventDefault();
      void submitHostModal();
    }
  });

  hostDialog.addEventListener("close", () => {
    hostDialog.returnValue = "";
  });
  inspectDialog.addEventListener("close", () => {
    inspectDialog.returnValue = "";
  });

  // Inspector sub-tabs & actions
  for (const [btnId, tab] of [
    ["itab-containers", "containers"],
    ["itab-services", "services"],
    ["itab-ports", "ports"],
    ["itab-security", "security"]
  ] as const) {
    el(btnId).addEventListener("click", () => {
      state.inspectSubTab = tab;
      renderInspectorContent();
    });
  }

  el("inspect-content").addEventListener("click", async (e) => {
    const target = e.target as HTMLElement;
    if (target.closest("#run-sec-scan-btn") && state.inspectingHostId) {
      state.inspectLoading = true;
      renderInspectorContent();
      try {
        await callAction({ action: "security_audit", hostId: state.inspectingHostId });
      } finally {
        state.inspectLoading = false;
        renderInspectorContent();
      }
      return;
    }

    const logBtn = target.closest<HTMLButtonElement>(".act-container-logs");
    if (logBtn?.dataset.cname && state.inspectingHostId && state.canMessage) {
      inspectDialog.close("cancel");
      await app.sendMessage({
        role: "user",
        content: [
          {
            type: "text",
            text: t().promptContainerLogs(state.inspectingHostId, logBtn.dataset.cname)
          }
        ]
      });
    }
  });

  el<HTMLSelectElement>("lang-select").addEventListener("change", (e) => {
    const picked = normalizeLocale((e.currentTarget as HTMLSelectElement).value);
    state.locale = picked;
    state.userManuallyPickedLocale = true;
    applyStaticTranslations();
    renderAll();
    void callAction({ action: "set_locale", locale: picked }, true);
  });

  el("add-host-btn").addEventListener("click", () => openHostModal());
  el("probe-all-btn").addEventListener("click", () => probeTargets());

  el<HTMLInputElement>("global-ro-toggle").addEventListener("change", async (e) => {
    const checked = (e.currentTarget as HTMLInputElement).checked;
    await callAction({ action: "set_global_readonly", readOnly: checked });
  });

  el<HTMLInputElement>("redact-toggle").addEventListener("change", async (e) => {
    const checked = (e.currentTarget as HTMLInputElement).checked;
    state.payload.redactSecrets = checked;
    renderSummaryAndToolbar();
    await callAction({ action: "set_redact_secrets", redactSecrets: checked }, true);
  });

  el("tab-hosts").addEventListener("click", () => {
    state.activeTab = "hosts";
    renderAll();
  });
  el("tab-tunnels").addEventListener("click", () => {
    state.activeTab = "tunnels";
    renderAll();
  });
  el("tab-audit").addEventListener("click", () => {
    state.activeTab = "audit";
    renderAll();
  });

  // F4: Tunnel creation & closing
  el("create-tunnel-btn").addEventListener("click", async () => {
    const errBox = el("tunnel-error");
    errBox.hidden = true;
    const hostId = el<HTMLSelectElement>("tun-host").value;
    const localPort = Number.parseInt(el<HTMLInputElement>("tun-lport").value.trim(), 10);
    const remoteHost = el<HTMLInputElement>("tun-rhost").value.trim() || "127.0.0.1";
    const remotePort = Number.parseInt(el<HTMLInputElement>("tun-rport").value.trim(), 10);
    const label = el<HTMLInputElement>("tun-label").value.trim() || undefined;

    if (!hostId || !Number.isFinite(localPort) || !Number.isFinite(remotePort)) {
      errBox.textContent = "Please provide a valid host, local port (1024-65535), and remote port.";
      errBox.hidden = false;
      return;
    }

    const btn = el<HTMLButtonElement>("create-tunnel-btn");
    btn.disabled = true;
    try {
      await callAction(
        {
          action: "create_tunnel",
          tunnel: { hostId, localPort, remoteHost, remotePort, label }
        },
        true
      );
      el<HTMLInputElement>("tun-lport").value = "";
      el<HTMLInputElement>("tun-rport").value = "";
      el<HTMLInputElement>("tun-label").value = "";
    } catch (err) {
      errBox.textContent = err instanceof Error ? err.message : String(err);
      errBox.hidden = false;
    } finally {
      btn.disabled = false;
    }
  });

  el("tunnels-list").addEventListener("click", async (e) => {
    const closeBtn = (e.target as HTMLElement).closest<HTMLButtonElement>(".act-close-tunnel");
    if (closeBtn?.dataset.tid) {
      await callAction({ action: "close_tunnel", tunnelId: closeBtn.dataset.tid });
    }
  });

  el("tag-pills").addEventListener("click", (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>(".tag-pill");
    if (!btn || !btn.dataset.tag) return;
    state.selectedTag = btn.dataset.tag;
    renderAll();
  });

  el<HTMLInputElement>("search-input").addEventListener("input", (e) => {
    state.searchQuery = (e.currentTarget as HTMLInputElement).value;
    renderHostsGrid();
  });

  el("probe-selected-btn").addEventListener("click", () => {
    probeTargets(Array.from(state.selectedHosts));
  });

  el("clear-selection-btn").addEventListener("click", () => {
    state.selectedHosts.clear();
    renderAll();
  });

  el("attach-context-btn").addEventListener("click", async () => {
    if (!state.canUpdateContext) return;
    const ids = Array.from(state.selectedHosts);
    const snapshot = ids.map((id) => ({
      host: state.payload.hosts.find((h) => h.id === id),
      telemetry: state.payload.telemetry[id] ?? null
    }));
    await app.updateModelContext({
      content: [
        {
          type: "text",
          text: `Selected Fleet Ops Linux hosts (${ids.join(", ")}):\n${JSON.stringify(snapshot, null, 2)}`
        }
      ]
    });
    el("subtitle-text").textContent = t().attachedContextNotice(ids.length);
  });

  el("compare-chat-btn").addEventListener("click", async () => {
    if (!state.canMessage) return;
    const ids = Array.from(state.selectedHosts);
    if (ids.length === 0) return;
    await app.sendMessage({
      role: "user",
      content: [{ type: "text", text: t().promptCompareHosts(ids.join(", ")) }]
    });
  });

  el("hosts-grid").addEventListener("click", async (e) => {
    const target = e.target as HTMLElement;

    const cb = target.closest<HTMLInputElement>(".host-select-cb");
    if (cb && cb.dataset.id) {
      if (cb.checked) state.selectedHosts.add(cb.dataset.id);
      else state.selectedHosts.delete(cb.dataset.id);
      renderSummaryAndToolbar();
      cb.closest(".host-card")?.classList.toggle("selected", cb.checked);
      return;
    }

    const probeBtn = target.closest<HTMLButtonElement>(".act-probe");
    if (probeBtn?.dataset.id) {
      await probeTargets([probeBtn.dataset.id]);
      return;
    }

    const inspectBtn = target.closest<HTMLButtonElement>(".act-inspect");
    if (inspectBtn?.dataset.id) {
      await openInspectModal(inspectBtn.dataset.id);
      return;
    }

    const roBtn = target.closest<HTMLButtonElement>(".act-ro");
    if (roBtn?.dataset.id) {
      const nextRo = roBtn.dataset.ro !== "1";
      await callAction({
        action: "toggle_host_readonly",
        hostId: roBtn.dataset.id,
        readOnly: nextRo
      });
      return;
    }

    const editBtn = target.closest<HTMLButtonElement>(".act-edit");
    if (editBtn?.dataset.id) {
      const host = state.payload.hosts.find((h) => h.id === editBtn.dataset.id);
      if (host) openHostModal(host);
      return;
    }

    const diagBtn = target.closest<HTMLButtonElement>(".act-diagnose");
    if (diagBtn?.dataset.id && state.canMessage) {
      await app.sendMessage({
        role: "user",
        content: [{ type: "text", text: t().promptDiagnoseHost(diagBtn.dataset.id) }]
      });
    }
  });
}

app.ontoolinput = () => {
  el("subtitle-text").textContent = t().subtitleLoading;
};

app.ontoolresult = (result) => {
  if (result?.structuredContent) {
    applyPayload(result.structuredContent);
  } else {
    el("subtitle-text").textContent = t().subtitleDefault;
  }
};

app.onhostcontextchanged = (ctx) => {
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
};

async function bootstrap() {
  applyStaticTranslations();
  wireEvents();
  await app.connect();

  const ctx = app.getHostContext();
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);

  const caps = app.getHostCapabilities();
  state.canMessage = Boolean(caps?.message);
  state.canUpdateContext = Boolean(caps?.updateModelContext);

  renderAll();

  if (state.payload.hosts.length === 0) {
    await callAction({ action: "refresh_state" }, true);
  }
}

bootstrap().catch((err) => {
  el("subtitle-text").textContent = `${t().initErrorPrefix}${
    err instanceof Error ? err.message : String(err)
  }`;
});
