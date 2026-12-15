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

interface CommandSnippet {
  id: string;
  title: string;
  description: string;
  command: string;
  category: "system" | "network" | "docker" | "logs" | "custom";
  defaultTag?: string;
  builtIn: boolean;
  safetyTier: "SAFE_READ" | "MUTATING_CONFIRM" | "CRITICAL_BLOCKED";
}

interface MonitoredSslEndpoint {
  id: string;
  domain: string;
  port: number;
  path: string;
  viaHostId?: string;
  source: "manual" | "discovered";
}

interface SslProbeResult {
  id: string;
  domain: string;
  port: number;
  path: string;
  viaHostId?: string;
  checkedAt: string;
  ok: boolean;
  httpStatus: number | null;
  latencyMs: number;
  issuer?: string;
  validTo?: string;
  daysRemaining: number | null;
  level: "healthy" | "warning" | "critical" | "error";
  error?: string;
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
    composeProject?: string;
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

interface RemoteDirectoryListing {
  hostId: string;
  dirPath: string;
  ok: boolean;
  error?: string;
  entries: Array<{
    name: string;
    path: string;
    type: "dir" | "file" | "link" | "other";
    sizeBytes: number;
    permissions: string;
    owner: string;
    mtime: string;
  }>;
}

interface HostDiskAnalysis {
  hostId: string;
  ok: boolean;
  error?: string;
  rootTotalGb: number;
  rootUsedGb: number;
  rootAvailGb: number;
  rootPercent: number;
  inodePercent: number;
  totalEstimatedReclaimableMb: number;
  categories: Array<{
    id: "docker_unused" | "journal_logs" | "pkg_cache" | "rotated_logs";
    label: string;
    available: boolean;
    reclaimableMb: number;
    detail: string;
    commandPreview: string;
  }>;
  topVarDirs: Array<{ path: string; sizeMb: number }>;
}

interface HostCronAndTimersReport {
  hostId: string;
  ok: boolean;
  error?: string;
  userCronJobs: Array<{
    id: string;
    managedTag?: string;
    schedule: string;
    humanSchedule: string;
    command: string;
  }>;
  systemCronJobs: Array<{
    id: string;
    sourceFile: string;
    runAsUser?: string;
    schedule: string;
    humanSchedule: string;
    command: string;
  }>;
  systemdTimers: Array<{
    unit: string;
    activates: string;
    nextRun: string;
  }>;
}

interface HostFirewallReport {
  hostId: string;
  ok: boolean;
  error?: string;
  engine: string;
  active: boolean;
  defaultIncomingPolicy: string;
  riskyRuleCount: number;
  rules: Array<{
    num?: number;
    target: string;
    action: string;
    direction: string;
    source: string;
    risky: boolean;
    riskReason?: string;
  }>;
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
  snippets?: CommandSnippet[];
  sslEndpoints?: MonitoredSslEndpoint[];
  sslResults?: Record<string, SslProbeResult>;
  recentAudit: AuditLogEntry[];
  activeFilterTag?: string | null;
  hostInspection?: HostDeepInspection;
  securityReport?: HostSecurityAuditReport;
  fileListing?: RemoteDirectoryListing;
  fileRead?: {
    hostId: string;
    filePath: string;
    ok: boolean;
    error?: string;
    sizeBytes?: number;
    content?: string;
  };
  fileDiff?: {
    filePath: string;
    identical: boolean;
    added: number;
    removed: number;
    diff: string;
  };
  fileDownload?: {
    hostId: string;
    filePath: string;
    fileName: string;
    ok: boolean;
    sizeBytes?: number;
    mimeType?: string;
    base64?: string;
    tooLargeForBrowser?: boolean;
    error?: string;
  };
  fileDownloadLocal?: {
    hostId: string;
    remotePath: string;
    localPath: string;
    fileName: string;
    ok: boolean;
    sizeBytes?: number;
    error?: string;
  };
  snippetRunResult?: {
    snippetId: string;
    title: string;
    command: string;
    results: Array<{
      hostId: string;
      ok: boolean;
      exitCode: number | null;
      durationMs: number;
      output: string;
    }>;
  };
  generatedSnippet?: {
    ok: boolean;
    prompt: string;
    title: string;
    description: string;
    command: string;
    category: "system" | "network" | "docker" | "logs" | "custom";
    defaultTag?: string;
    safetyTier: "SAFE_READ" | "MUTATING_CONFIRM" | "CRITICAL_BLOCKED";
    explanation: string;
    error?: string;
  };
  savedSnippet?: CommandSnippet;
  diskAnalysis?: HostDiskAnalysis;
  diskCleanupResult?: {
    hostId: string;
    freedMb: number;
    categoriesCleaned: string[];
  };
  targetLogs?: {
    hostId: string;
    targetType: "container" | "service";
    targetName: string;
    ok: boolean;
    logs: string;
    error?: string;
  };
  sshDoctorLocal?: {
    sshDir: string;
    sshDirPermissionsSafe: boolean;
    agentAvailable: boolean;
    agentLoadedCount: number;
    publicKeys: Array<{
      name: string;
      publicKeyPath: string;
      privateKeyPermissionsSafe: boolean;
      keyType: string;
      publicKeyText: string;
    }>;
    onboardingCommands?: {
      sshCopyId: string;
      manualInstall: string;
      sshConfigBlock: string;
    };
  };
  sshDoctorDiagnosis?: {
    hostId: string;
    hostname: string;
    port: number;
    ok: boolean;
    category: string;
    summary: string;
    suggestedFixes: string[];
    diagnosticExcerpt: string;
  };
  cronReport?: HostCronAndTimersReport;
  firewallReport?: HostFirewallReport;
  exportedReport?: {
    format: "markdown" | "html";
    filename: string;
    content: string;
  };
}

const DEFAULT_THRESH: AlertThresholds = {
  cpuWarn: 75,
  cpuCrit: 90,
  memWarn: 80,
  memCrit: 92,
  diskWarn: 80,
  diskCrit: 90
};

type MainTab = "hosts" | "files" | "snippets" | "ssl" | "tunnels" | "audit";
type InspectSubTab =
  | "containers"
  | "services"
  | "ports"
  | "firewall"
  | "cron"
  | "disk"
  | "security";

const state = {
  locale: DEFAULT_LOCALE as SupportedLocale,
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
    snippets: [],
    sslEndpoints: [],
    sslResults: {},
    recentAudit: []
  } as DashboardPayload,
  activeTab: "hosts" as MainTab,
  selectedTag: "all",
  searchQuery: "",
  selectedHosts: new Set<string>(),
  probingHosts: new Set<string>(),
  canMessage: false,
  canUpdateContext: false,
  editingHostId: null as string | null,
  inspectingHostId: null as string | null,
  inspectSubTab: "containers" as InspectSubTab,
  inspectLoading: false,
  inspections: {} as Record<string, HostDeepInspection>,
  securityReports: {} as Record<string, HostSecurityAuditReport>,
  firewallReports: {} as Record<string, HostFirewallReport>,
  cronReports: {} as Record<string, HostCronAndTimersReport>,
  diskAnalyses: {} as Record<string, HostDiskAnalysis>,
  lastDiskFreedNotice: "" as string,
  fileListing: null as RemoteDirectoryListing | null,
  editingFile: null as { hostId: string; filePath: string } | null,
  snippetOutput: null as DashboardPayload["snippetRunResult"] | null,
  activeLogTarget: null as {
    hostId: string;
    targetType: "container" | "service";
    targetName: string;
    rawLogs: string;
  } | null,
  doctorLocal: null as DashboardPayload["sshDoctorLocal"] | null,
  doctorDiagnosis: null as DashboardPayload["sshDoctorDiagnosis"] | null,
  reportBlobUrl: null as string | null,
  fileDownloadBlobUrl: null as string | null
};

let pendingConfirmResolver: ((accepted: boolean) => void) | null = null;

const app = new App({ name: "Fleet Ops", version: "1.2.0" }, {});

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

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function base64ToUint8Array(b64: string): Uint8Array<ArrayBuffer> {
  if (!b64) return new Uint8Array(new ArrayBuffer(0));
  const binary = atob(b64);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function barLevelClass(pct: number | undefined, warn: number, crit: number): string {
  if (pct === undefined) return "";
  if (pct >= crit) return "crit";
  if (pct >= warn) return "warn";
  return "";
}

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

/**
 * Sandboxed-iframe-safe native `<dialog>` confirmation modal (replaces `window.confirm`).
 */
function requestConfirmDialog(opts: {
  title: string;
  description: string;
  previewText?: string;
}): Promise<boolean> {
  const dialog = el<HTMLDialogElement>("confirm-modal");
  el("confirm-modal-title").textContent = opts.title;
  el("confirm-modal-desc").textContent = opts.description;
  const pre = el("confirm-modal-preview");
  if (opts.previewText) {
    pre.textContent = opts.previewText;
    pre.hidden = false;
  } else {
    pre.textContent = "";
    pre.hidden = true;
  }
  el("confirm-cancel-btn").textContent = t().btnCancel;
  el("confirm-accept-btn").textContent = t().btnConfirm;

  dialog.returnValue = "";
  dialog.showModal();
  return new Promise<boolean>((resolve) => {
    pendingConfirmResolver = resolve;
  });
}

function applyStaticTranslations() {
  const dict = t();
  document.documentElement.lang = state.locale;
  el<HTMLSelectElement>("lang-select").value = state.locale;

  el("subtitle-text").textContent = dict.subtitleDefault;
  el("ro-switch-label").title = dict.roSwitchTitle;
  el("redact-switch-label").title = dict.redactSwitchTitle;
  el("ssh-doctor-btn").textContent = dict.sshDoctorBtn;
  el("export-report-btn").textContent = dict.exportReportBtn;
  el("add-host-btn").textContent = dict.addHostBtn;
  const probeBtn = el<HTMLButtonElement>("probe-all-btn");
  probeBtn.textContent = state.probingHosts.size > 0 ? dict.probingBtn : dict.probeAllBtn;

  el("lbl-stat-total").textContent = dict.statTotal;
  el("lbl-stat-online").textContent = dict.statOnlineOffline;
  el("lbl-stat-readonly").textContent = dict.statReadOnly;
  el("lbl-stat-tunnels").textContent = dict.statTunnels;
  el("lbl-stat-audit").textContent = dict.statAudit;

  el("tab-hosts").textContent = dict.tabHosts;
  el("tab-files").textContent = dict.tabFiles;
  el("tab-snippets").textContent = dict.tabSnippets;
  el("tab-ssl").textContent = dict.tabSsl;
  el("tab-tunnels").textContent = dict.tabTunnels;
  el("tab-audit").textContent = dict.tabAudit;
  el<HTMLInputElement>("search-input").placeholder = dict.searchPlaceholder;
  el<HTMLInputElement>("search-input").setAttribute("aria-label", dict.searchPlaceholder);

  el("probe-selected-btn").textContent = dict.probeSelectedBtn;
  el("attach-context-btn").textContent = dict.attachContextBtn;
  el("compare-chat-btn").textContent = dict.compareChatBtn;
  el("clear-selection-btn").textContent = dict.clearSelectionBtn;

  // Files tab
  el("lbl-files-host").textContent = dict.filesHostLabel;
  el("lbl-files-path").textContent = dict.filesPathLabel;
  el("files-browse-btn").textContent = dict.filesBrowseBtn;
  el("files-up-btn").textContent = dict.filesUpBtn;
  el("files-editor-download-btn").textContent = dict.filesDownloadBtn;
  el("files-diff-btn").textContent = dict.filesPreviewDiffBtn;
  el("files-save-btn").textContent = dict.filesSaveBtn;
  el("files-close-editor-btn").textContent = dict.filesCloseEditorBtn;

  // Snippets tab
  el("lbl-snip-target").textContent = dict.snippetsTargetLabel;
  el("snip-new-btn").textContent = dict.snippetsNewBtn;
  el("snippet-modal-title").textContent = dict.snippetsModalTitle;
  el("lbl-snip-nl-title").textContent = dict.snippetsNlTitle;
  el<HTMLInputElement>("snip-nl-input").placeholder = dict.snippetsNlPlaceholder;
  el("snip-nl-gen-btn").textContent = dict.snippetsGenerateBtn;
  el("snip-nl-ai-btn").textContent = dict.snippetsAskAiBtn;
  el("lbl-snip-examples").textContent = dict.snippetsExamplesLabel;
  el("lbl-sn-modal-gen").textContent = dict.snippetsModalGenLabel;
  el<HTMLInputElement>("sn-nl-prompt").placeholder = dict.snippetsModalGenPlaceholder;
  el("sn-modal-gen-btn").textContent = dict.snippetsModalGenBtn;
  el("save-run-snippet-btn").textContent = dict.snippetsSaveAndRunBtn;
  el("cancel-snippet-btn").textContent = dict.btnCancel;

  // SSL Radar tab
  el<HTMLInputElement>("ssl-domain-input").placeholder = dict.sslDomainPlaceholder;
  el("ssl-add-btn").textContent = dict.sslAddBtn;
  el("ssl-discover-btn").textContent = dict.sslDiscoverBtn;
  el("ssl-probe-btn").textContent = dict.sslProbeAllBtn;

  // Tunnels tab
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
  el("itab-firewall").textContent = dict.inspectTabFirewall;
  el("itab-cron").textContent = dict.inspectTabCron;
  el("itab-disk").textContent = dict.inspectTabDisk;
  el("itab-security").textContent = dict.inspectTabSecurity;
  el("close-inspect-btn").setAttribute("aria-label", dict.modalCloseAria);
  if (state.inspectingHostId) {
    el("inspect-modal-title").textContent = dict.inspectTitle(state.inspectingHostId);
  }

  // Doctor & Report modals
  el("doctor-modal-title").textContent = dict.doctorModalTitle;
  el("doc-keygen-btn").textContent = dict.doctorGenKeyBtn;
  el("doc-diagnose-btn").textContent = dict.doctorDiagnoseBtn;
  el("report-modal-title").textContent = dict.reportModalTitle;
  el("report-copy-btn").textContent = dict.reportCopyBtn;
  el("report-download-link").textContent = dict.reportDownloadBtn;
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
  if (data.firewallReport) {
    state.firewallReports[data.firewallReport.hostId] = data.firewallReport;
  }
  if (data.cronReport) {
    state.cronReports[data.cronReport.hostId] = data.cronReport;
  }
  if (data.diskAnalysis) {
    state.diskAnalyses[data.diskAnalysis.hostId] = data.diskAnalysis;
  }
  if (data.diskCleanupResult) {
    state.lastDiskFreedNotice = `Freed ${data.diskCleanupResult.freedMb} MB (${data.diskCleanupResult.categoriesCleaned.join(", ")})`;
  }
  if (data.fileListing) {
    state.fileListing = data.fileListing;
    if (data.fileListing.ok) {
      el<HTMLInputElement>("files-path-input").value = data.fileListing.dirPath;
    }
  }
  if (data.snippetRunResult) {
    state.snippetOutput = data.snippetRunResult;
  }
  if (data.sshDoctorLocal) {
    state.doctorLocal = data.sshDoctorLocal;
  }
  if (data.sshDoctorDiagnosis) {
    state.doctorDiagnosis = data.sshDoctorDiagnosis;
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
    snippets: Array.isArray(data.snippets) ? data.snippets : state.payload.snippets,
    sslEndpoints: Array.isArray(data.sslEndpoints) ? data.sslEndpoints : state.payload.sslEndpoints,
    sslResults: data.sslResults && typeof data.sslResults === "object" ? data.sslResults : state.payload.sslResults,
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

function populateHostSelect(selectId: string, allowEmptyLabel?: string) {
  const sel = el<HTMLSelectElement>(selectId);
  const prev = sel.value;
  const opts: string[] = [];
  if (allowEmptyLabel !== undefined) {
    opts.push(`<option value="">${escapeHtml(allowEmptyLabel)}</option>`);
  }
  for (const h of state.payload.hosts) {
    opts.push(
      `<option value="${escapeHtml(h.id)}">${escapeHtml(h.id)} (${escapeHtml(h.hostname)})</option>`
    );
  }
  sel.innerHTML = opts.join("");
  if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
    sel.value = prev;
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

  populateHostSelect("tun-host");
  populateHostSelect("files-host-select");
  populateHostSelect("ssl-host-select", "Direct / Auto");
  populateHostSelect("doc-host-select");

  // Populate snippet target scope selector
  const snipTarget = el<HTMLSelectElement>("snip-target-select");
  const prevScope = snipTarget.value;
  const scopeOptions: string[] = [
    `<option value="all">${escapeHtml(dict.snippetsAllHosts)} (${hosts.length})</option>`
  ];
  for (const tag of Array.from(allTags).sort()) {
    scopeOptions.push(`<option value="tag:${escapeHtml(tag)}">Tag: #${escapeHtml(tag)}</option>`);
  }
  for (const h of hosts) {
    scopeOptions.push(`<option value="${escapeHtml(h.id)}">Host: ${escapeHtml(h.id)} (${escapeHtml(h.hostname)})</option>`);
  }
  snipTarget.innerHTML = scopeOptions.join("");
  if (prevScope && Array.from(snipTarget.options).some((o) => o.value === prevScope)) {
    snipTarget.value = prevScope;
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

function renderFilesView() {
  const dict = t();
  const wrap = el("files-table-wrap");
  const listing = state.fileListing;
  if (!listing) {
    wrap.innerHTML = `<div class="empty-state"><p>${escapeHtml(dict.filesEmptyHint)}</p></div>`;
    return;
  }
  if (!listing.ok) {
    wrap.innerHTML = `<div class="error-box">${escapeHtml(listing.error ?? "Failed to list directory")}</div>`;
    return;
  }

  wrap.innerHTML = `
    <div class="audit-item">
      <div class="audit-top">
        <strong>📁 ${escapeHtml(listing.hostId)}:${escapeHtml(listing.dirPath)}</strong>
        <span class="host-addr">${listing.entries.length} items</span>
      </div>
      <table class="mini-table">
        <thead><tr><th>Name</th><th>Permissions</th><th>Owner</th><th>Size</th><th>Modified</th><th></th></tr></thead>
        <tbody>
          ${
            listing.entries.length === 0
              ? `<tr><td colspan="6" class="host-addr">(empty directory)</td></tr>`
              : listing.entries
                  .map(
                    (entry) => `
                <tr class="link-row act-file-entry" data-path="${escapeHtml(entry.path)}" data-type="${escapeHtml(entry.type)}">
                  <td><strong>${entry.type === "dir" ? "📁 " : entry.type === "link" ? "🔗 " : "📄 "}${escapeHtml(entry.name)}</strong></td>
                  <td><code>${escapeHtml(entry.permissions)}</code></td>
                  <td><code>${escapeHtml(entry.owner)}</code></td>
                  <td>${entry.type === "dir" ? "-" : escapeHtml(formatBytes(entry.sizeBytes))}</td>
                  <td class="host-addr">${escapeHtml(entry.mtime)}</td>
                  <td>${
                    entry.type !== "dir"
                      ? `<button type="button" class="btn btn-sm btn-secondary act-file-download" data-path="${escapeHtml(entry.path)}">${escapeHtml(dict.filesDownloadBtn)}</button>`
                      : ""
                  }</td>
                </tr>`
                  )
                  .join("")
          }
        </tbody>
      </table>
    </div>`;
}

function renderSnippetsView() {
  const dict = t();
  const grid = el("snippets-grid");
  const snippets = state.payload.snippets ?? [];

  el("snip-nl-ai-btn").hidden = !state.canMessage;
  el("snip-example-pills").innerHTML = dict.snippetsExamples
    .map(
      (ex) =>
        `<button type="button" class="tag-pill act-snip-example" data-prompt="${escapeHtml(ex.prompt)}">${escapeHtml(ex.label)}</button>`
    )
    .join("");

  const outWrap = el("snip-output-wrap");
  if (state.snippetOutput) {
    const out = state.snippetOutput;
    outWrap.hidden = false;
    outWrap.innerHTML = `
      <div class="editor-card">
        <div class="editor-head">
          <strong>⚡ ${escapeHtml(out.title)}</strong>
          <button type="button" class="btn btn-sm btn-ghost" id="snip-clear-out-btn">✕</button>
        </div>
        <div class="audit-cmd">${escapeHtml(out.command)}</div>
        ${out.results
          .map(
            (r) => `
          <div class="audit-item">
            <div class="audit-top">
              <strong>${escapeHtml(r.hostId)}</strong>
              <span class="${r.ok ? "txt-ok" : "txt-err"}">${r.ok ? "● OK" : `● Exit ${r.exitCode ?? "?"}`} (${r.durationMs}ms)</span>
            </div>
            <pre class="code-block">${escapeHtml(r.output || "(no output)")}</pre>
          </div>`
          )
          .join("")}
      </div>`;
  } else {
    outWrap.hidden = true;
    outWrap.innerHTML = "";
  }

  grid.innerHTML = snippets
    .map(
      (s) => `
      <article class="host-card">
        <div class="card-head">
          <div>
            <div class="snippet-title">${escapeHtml(s.title)}</div>
            <div class="snippet-desc">${escapeHtml(s.description)}</div>
          </div>
          <span class="chip">${escapeHtml(s.category)}</span>
        </div>
        <div class="audit-cmd snippet-cmd">${escapeHtml(s.command)}</div>
        <div class="card-foot">
          <span class="chip ${s.safetyTier === "SAFE_READ" ? "" : "chip-ro"}">${escapeHtml(s.safetyTier)}</span>
          <div class="card-actions">
            ${
              !s.builtIn
                ? `<button type="button" class="btn btn-sm btn-danger act-del-snippet" data-sid="${escapeHtml(s.id)}">${escapeHtml(dict.snippetsDeleteBtn)}</button>`
                : ""
            }
            <button type="button" class="btn btn-sm btn-primary act-run-snippet" data-sid="${escapeHtml(s.id)}">${escapeHtml(dict.snippetsRunBtn)}</button>
          </div>
        </div>
      </article>`
    )
    .join("");
}

function renderSslView() {
  const dict = t();
  const container = el("ssl-list");
  const endpoints = state.payload.sslEndpoints ?? [];
  const results = state.payload.sslResults ?? {};

  if (endpoints.length === 0) {
    container.innerHTML = `<div class="empty-state"><p>${escapeHtml(dict.sslEmptyHint)}</p></div>`;
    return;
  }

  container.innerHTML = endpoints
    .map((ep) => {
      const r = results[ep.id];
      let badgeHtml = `<span class="status-badge status-idle">${escapeHtml(dict.statusIdle)}</span>`;
      if (r) {
        if (r.level === "healthy") {
          badgeHtml = `<span class="status-badge status-online">🟢 ${r.daysRemaining}d left</span>`;
        } else if (r.level === "warning") {
          badgeHtml = `<span class="status-badge chip-ro">🟡 ${r.daysRemaining}d left</span>`;
        } else {
          badgeHtml = `<span class="status-badge status-offline">🔴 ${
            r.daysRemaining !== null ? `${r.daysRemaining}d` : "Error"
          }</span>`;
        }
      }

      return `
        <article class="host-card">
          <div class="card-head">
            <div>
              <div class="host-id">${escapeHtml(ep.domain)}:${ep.port}</div>
              <div class="host-addr">${ep.viaHostId ? `via ${escapeHtml(ep.viaHostId)}` : "Direct TLS"} · ${escapeHtml(ep.source)}</div>
            </div>
            ${badgeHtml}
          </div>
          ${
            r
              ? r.error && !r.validTo
                ? `<div class="error-box">${escapeHtml(r.error)}</div>`
                : `<div class="meta-badges">
                    <span class="chip">HTTP ${r.httpStatus ?? "-"}</span>
                    <span class="chip">${r.latencyMs}ms</span>
                    ${r.validTo ? `<span class="chip">Exp: ${escapeHtml(r.validTo.slice(0, 10))}</span>` : ""}
                  </div>
                  <div class="host-addr">${escapeHtml(r.issuer ?? "")}</div>`
              : `<div class="host-addr">Click "${escapeHtml(dict.sslProbeAllBtn)}" to inspect TLS certificate.</div>`
          }
          <div class="card-foot">
            <span></span>
            <button type="button" class="btn btn-sm btn-danger act-ssl-remove" data-eid="${escapeHtml(ep.id)}">✕</button>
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

  for (const [btnId, tab] of [
    ["itab-containers", "containers"],
    ["itab-services", "services"],
    ["itab-ports", "ports"],
    ["itab-firewall", "firewall"],
    ["itab-cron", "cron"],
    ["itab-disk", "disk"],
    ["itab-security", "security"]
  ] as const) {
    el(btnId).classList.toggle("active", state.inspectSubTab === tab);
  }

  const box = el("inspect-content");
  if (state.inspectLoading) {
    box.innerHTML = `<div class="empty-state"><p>⏳ ${escapeHtml(dict.inspectLoading)}</p></div>`;
    return;
  }

  // G8 Firewall tab
  if (state.inspectSubTab === "firewall") {
    const fw = state.firewallReports[hostId];
    if (!fw) {
      box.innerHTML = `<div class="empty-state"><button type="button" class="btn btn-primary" id="run-fw-scan-btn">🧱 Inspect Host Firewall Rules</button></div>`;
      return;
    }
    if (!fw.ok) {
      box.innerHTML = `<div class="error-box">${escapeHtml(fw.error ?? "Firewall scan failed")}</div>`;
      return;
    }
    box.innerHTML = `
      <div class="score-banner">
        <span>Engine: <strong>${escapeHtml(fw.engine)}</strong> · Active: <strong class="${fw.active ? "txt-ok" : "txt-warn"}">${fw.active ? "YES" : "NO"}</strong> · Default Incoming: <code>${escapeHtml(fw.defaultIncomingPolicy)}</code></span>
        <strong class="${fw.riskyRuleCount > 0 ? "txt-err" : "txt-ok"}">${fw.riskyRuleCount} Wildcard Risk(s)</strong>
      </div>
      <table class="mini-table">
        <thead><tr><th>#</th><th>Port / Service</th><th>Action</th><th>Source</th><th>Assessment</th></tr></thead>
        <tbody>
          ${
            fw.rules.length === 0
              ? `<tr><td colspan="5" class="host-addr">No parsed rules (or elevated privilege required).</td></tr>`
              : fw.rules
                  .map(
                    (r) => `
                <tr>
                  <td>${r.num ?? "-"}</td>
                  <td><code>${escapeHtml(r.target)}</code></td>
                  <td><strong>${escapeHtml(r.action)}</strong> (${escapeHtml(r.direction)})</td>
                  <td><code>${escapeHtml(r.source)}</code></td>
                  <td class="${r.risky ? "txt-err" : "txt-ok"}">${
                    r.risky ? `🔴 ${escapeHtml(r.riskReason ?? "Exposed publicly")}` : "🟢 OK"
                  }</td>
                </tr>`
                  )
                  .join("")
          }
        </tbody>
      </table>`;
    return;
  }

  // G7 Cron & Systemd Timers tab
  if (state.inspectSubTab === "cron") {
    const cr = state.cronReports[hostId];
    if (!cr) {
      box.innerHTML = `<div class="empty-state"><button type="button" class="btn btn-primary" id="run-cron-load-btn">⏰ Load Crontab &amp; Systemd Timers</button></div>`;
      return;
    }
    if (!cr.ok) {
      box.innerHTML = `<div class="error-box">${escapeHtml(cr.error ?? "Failed to read cron")}</div>`;
      return;
    }
    box.innerHTML = `
      <div class="panel-bar">
        <label class="field"><span>Tag ID</span><input type="text" id="cron-id-input" placeholder="nightly-backup" /></label>
        <label class="field"><span>Schedule</span><input type="text" id="cron-sched-input" value="0 3 * * *" placeholder="0 3 * * *" /></label>
        <label class="field field-grow"><span>Command</span><input type="text" id="cron-cmd-input" placeholder="/usr/local/bin/backup.sh" /></label>
        <div class="panel-bar-btns">
          <button type="button" class="btn btn-sm btn-primary" id="cron-upsert-btn">${escapeHtml(dict.cronAddUpdateBtn)}</button>
          <button type="button" class="btn btn-sm btn-secondary" id="run-cron-load-btn">${escapeHtml(dict.cronRefreshBtn)}</button>
        </div>
      </div>
      <div class="audit-item">
        <strong>User Crontab (${cr.userCronJobs.length})</strong>
        ${
          cr.userCronJobs.length === 0
            ? `<div class="host-addr">No user crontab jobs configured.</div>`
            : `<table class="mini-table">
                <thead><tr><th>Schedule</th><th>Human Meaning</th><th>Command</th><th></th></tr></thead>
                <tbody>
                  ${cr.userCronJobs
                    .map(
                      (j) => `
                    <tr>
                      <td><code>${escapeHtml(j.schedule)}</code>${j.managedTag ? ` <span class="chip">#${escapeHtml(j.managedTag)}</span>` : ""}</td>
                      <td>${escapeHtml(j.humanSchedule)}</td>
                      <td><code>${escapeHtml(j.command)}</code></td>
                      <td>${
                        j.managedTag
                          ? `<button type="button" class="btn btn-sm btn-danger act-cron-del" data-ctag="${escapeHtml(j.managedTag)}">✕</button>`
                          : ""
                      }</td>
                    </tr>`
                    )
                    .join("")}
                </tbody>
              </table>`
        }
      </div>
      <div class="audit-item">
        <strong>System Cron (${cr.systemCronJobs.length}) &amp; Systemd Timers (${cr.systemdTimers.length})</strong>
        <table class="mini-table">
          <thead><tr><th>Unit / Source</th><th>Schedule / Next</th><th>Target / Command</th></tr></thead>
          <tbody>
            ${cr.systemCronJobs
              .slice(0, 15)
              .map(
                (j) =>
                  `<tr><td><code>${escapeHtml(j.sourceFile)}</code> (${escapeHtml(j.runAsUser ?? "root")})</td><td>${escapeHtml(j.humanSchedule)}</td><td><code>${escapeHtml(j.command)}</code></td></tr>`
              )
              .join("")}
            ${cr.systemdTimers
              .slice(0, 15)
              .map(
                (tmr) =>
                  `<tr><td><code>${escapeHtml(tmr.unit)}</code></td><td>${escapeHtml(tmr.nextRun)}</td><td><code>${escapeHtml(tmr.activates)}</code></td></tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>`;
    return;
  }

  // G3 Disk Space Analyzer & Cleanup Wizard tab
  if (state.inspectSubTab === "disk") {
    const da = state.diskAnalyses[hostId];
    if (!da) {
      box.innerHTML = `<div class="empty-state"><button type="button" class="btn btn-primary" id="run-disk-scan-btn">${escapeHtml(dict.diskAnalyzeBtn)}</button></div>`;
      return;
    }
    if (!da.ok) {
      box.innerHTML = `<div class="error-box">${escapeHtml(da.error ?? "Disk scan failed")}</div>`;
      return;
    }
    box.innerHTML = `
      <div class="score-banner">
        <span>Root <code>/</code>: <strong>${da.rootUsedGb} / ${da.rootTotalGb} GB (${da.rootPercent}%)</strong> · Free: <strong>${da.rootAvailGb} GB</strong> · Inodes: ${da.inodePercent}%</span>
        <strong class="txt-ok">~${da.totalEstimatedReclaimableMb} MB Reclaimable</strong>
      </div>
      ${state.lastDiskFreedNotice ? `<div class="audit-item txt-ok"><strong>✅ ${escapeHtml(state.lastDiskFreedNotice)}</strong></div>` : ""}
      <div class="audit-item">
        ${da.categories
          .map(
            (c) => `
          <label class="field-checkbox">
            <input type="checkbox" class="disk-cat-cb" value="${escapeHtml(c.id)}" ${
              c.available && c.reclaimableMb > 0 ? "checked" : ""
            } ${!c.available ? "disabled" : ""} />
            <span><strong>${escapeHtml(c.label)}</strong> — <strong class="txt-ok">~${c.reclaimableMb} MB</strong> <span class="host-addr">(${escapeHtml(c.detail)})</span></span>
          </label>`
          )
          .join("")}
        <div class="panel-bar-btns" style="margin-top:8px">
          <button type="button" class="btn btn-sm btn-primary" id="run-disk-clean-btn">${escapeHtml(dict.diskCleanSelectedBtn)}</button>
          <button type="button" class="btn btn-sm btn-secondary" id="run-disk-scan-btn">${escapeHtml(dict.cronRefreshBtn)}</button>
        </div>
      </div>
      <div class="audit-item">
        <strong>Top /var Directories</strong>
        <table class="mini-table">
          <thead><tr><th>Directory</th><th>Size</th></tr></thead>
          <tbody>
            ${da.topVarDirs
              .map((d) => `<tr><td><code>${escapeHtml(d.path)}</code></td><td><strong>${d.sizeMb} MB</strong></td></tr>`)
              .join("")}
          </tbody>
        </table>
      </div>`;
    return;
  }

  // F10 Security Baseline tab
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

  // G5 Containers tab (with Compose stack grouping, live logs viewer, and guarded lifecycle actions)
  if (state.inspectSubTab === "containers") {
    if (ins.containers.length === 0) {
      box.innerHTML = `<div class="empty-state"><p>No containers detected (runtime: ${escapeHtml(ins.containerRuntime)}).</p></div>`;
      return;
    }
    box.innerHTML = `
      <table class="mini-table">
        <thead><tr><th>Container / Stack</th><th>Image</th><th>Status</th><th>CPU / Mem</th><th>Actions</th></tr></thead>
        <tbody>
          ${ins.containers
            .map((c) => {
              const isUp = /^up\b/i.test(c.status);
              return `
            <tr>
              <td>
                <strong>${escapeHtml(c.name)}</strong>
                ${c.composeProject ? `<span class="chip">stack:${escapeHtml(c.composeProject)}</span>` : ""}
                <div class="host-addr">${escapeHtml(c.ports)}</div>
              </td>
              <td><code>${escapeHtml(c.image)}</code></td>
              <td>${escapeHtml(c.status)}</td>
              <td>${escapeHtml(c.cpuPercent || "-")} / ${escapeHtml(c.memUsage || "-")}</td>
              <td>
                <div class="card-actions">
                  <button type="button" class="btn btn-sm btn-secondary act-live-logs" data-ttype="container" data-tname="${escapeHtml(c.name)}">${escapeHtml(dict.btnViewLogs)}</button>
                  <button type="button" class="btn btn-sm btn-secondary act-lifecycle" data-ttype="container" data-tname="${escapeHtml(c.name)}" data-op="restart">${escapeHtml(dict.btnRestart)}</button>
                  ${
                    isUp
                      ? `<button type="button" class="btn btn-sm btn-danger act-lifecycle" data-ttype="container" data-tname="${escapeHtml(c.name)}" data-op="stop">${escapeHtml(dict.btnStop)}</button>`
                      : `<button type="button" class="btn btn-sm btn-primary act-lifecycle" data-ttype="container" data-tname="${escapeHtml(c.name)}" data-op="start">${escapeHtml(dict.btnStart)}</button>`
                  }
                  ${
                    state.canMessage
                      ? `<button type="button" class="btn btn-sm btn-primary act-container-logs" data-cname="${escapeHtml(c.name)}">${escapeHtml(dict.btnAiContainerLogs)}</button>`
                      : ""
                  }
                </div>
              </td>
            </tr>`;
            })
            .join("")}
        </tbody>
      </table>`;
    return;
  }

  // G5 Services tab (with live journalctl viewer and guarded restart)
  if (state.inspectSubTab === "services") {
    if (ins.services.length === 0) {
      box.innerHTML = `<div class="empty-state"><p>No services reported (${escapeHtml(ins.initSystem)}).</p></div>`;
      return;
    }
    box.innerHTML = `
      <table class="mini-table">
        <thead><tr><th>Unit</th><th>State</th><th>Description</th><th>Actions</th></tr></thead>
        <tbody>
          ${ins.services
            .map(
              (s) => `
            <tr>
              <td><strong class="${s.failed ? "txt-err" : ""}">${s.failed ? "🔴 " : "🟢 "}${escapeHtml(s.name)}</strong></td>
              <td><code>${escapeHtml(s.state)}/${escapeHtml(s.subState)}</code></td>
              <td>${escapeHtml(s.description)}</td>
              <td>
                <div class="card-actions">
                  <button type="button" class="btn btn-sm btn-secondary act-live-logs" data-ttype="service" data-tname="${escapeHtml(s.name)}">${escapeHtml(dict.btnViewLogs)}</button>
                  <button type="button" class="btn btn-sm btn-secondary act-lifecycle" data-ttype="service" data-tname="${escapeHtml(s.name)}" data-op="restart">${escapeHtml(dict.btnRestart)}</button>
                </div>
              </td>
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

function renderDoctorContent() {
  const box = el("doctor-content");
  const loc = state.doctorLocal;
  const diag = state.doctorDiagnosis;
  const parts: string[] = [];

  if (diag) {
    parts.push(`
      <div class="audit-item">
        <div class="audit-top">
          <strong>🩺 Diagnosis: ${escapeHtml(diag.hostId)} (${escapeHtml(diag.hostname)}:${diag.port})</strong>
          <span class="${diag.ok ? "txt-ok" : "txt-err"}"><strong>${escapeHtml(diag.category.toUpperCase())}</strong></span>
        </div>
        <div>${escapeHtml(diag.summary)}</div>
        ${
          diag.suggestedFixes.length > 0
            ? `<ul>${diag.suggestedFixes.map((f) => `<li><code>${escapeHtml(f)}</code></li>`).join("")}</ul>`
            : ""
        }
        <pre class="code-block">${escapeHtml(diag.diagnosticExcerpt)}</pre>
      </div>`);
  }

  if (loc) {
    parts.push(`
      <div class="audit-item">
        <div class="audit-top">
          <strong>Local SSH Setup (<code>${escapeHtml(loc.sshDir)}</code>)</strong>
          <span>Dir Permissions: <strong class="${loc.sshDirPermissionsSafe ? "txt-ok" : "txt-err"}">${loc.sshDirPermissionsSafe ? "Safe" : "Too Open (chmod 700 ~/.ssh)"}</strong> · SSH Agent Keys: <strong>${loc.agentLoadedCount}</strong></span>
        </div>
        ${
          loc.publicKeys.length === 0
            ? `<div class="host-addr">No <code>~/.ssh/*.pub</code> keys found yet. Click <strong>Generate Dedicated Ed25519 Key</strong> above to create one safely.</div>`
            : loc.publicKeys
                .map(
                  (k) => `
              <div>
                <div class="host-addr"><strong>${escapeHtml(k.name)}</strong> (${escapeHtml(k.keyType)}) · Private Key Perms: <span class="${k.privateKeyPermissionsSafe ? "txt-ok" : "txt-err"}">${k.privateKeyPermissionsSafe ? "Safe (0600)" : "Fix with chmod 600"}</span></div>
                <pre class="code-block">${escapeHtml(k.publicKeyText)}</pre>
              </div>`
                )
                .join("")
        }
        ${
          loc.onboardingCommands
            ? `<div class="host-addr"><strong>1-Command Key Install (run in local terminal):</strong></div>
               <pre class="code-block">${escapeHtml(loc.onboardingCommands.sshCopyId)}\n# Fallback:\n${escapeHtml(loc.onboardingCommands.manualInstall)}</pre>
               <div class="host-addr"><strong>Recommended <code>~/.ssh/config</code> entry:</strong></div>
               <pre class="code-block">${escapeHtml(loc.onboardingCommands.sshConfigBlock)}</pre>`
            : ""
        }
      </div>`);
  }

  box.innerHTML = parts.join("") || `<div class="empty-state"><p>Loading local SSH configuration...</p></div>`;
}

function renderLogsModalPre() {
  const active = state.activeLogTarget;
  if (!active) return;
  const q = el<HTMLInputElement>("logs-filter-input").value.trim().toLowerCase();
  const lines = active.rawLogs.split(/\r?\n/);
  const filtered = q ? lines.filter((l) => l.toLowerCase().includes(q)) : lines;
  el("logs-viewer-pre").textContent = filtered.join("\n") || "(no matching log lines)";
}

async function openLiveLogsModal(
  hostId: string,
  targetType: "container" | "service",
  targetName: string
) {
  const dialog = el<HTMLDialogElement>("logs-modal");
  el("logs-modal-title").textContent = `📄 ${hostId} · ${targetType}: ${targetName}`;
  el<HTMLInputElement>("logs-filter-input").value = "";
  el("logs-viewer-pre").textContent = "⏳ Loading logs over SSH...";
  state.activeLogTarget = { hostId, targetType, targetName, rawLogs: "" };
  dialog.returnValue = "";
  dialog.showModal();

  const res = await callAction({
    action: "target_logs",
    hostId,
    targetType,
    targetName,
    tailLines: 150
  });
  const logsPayload = (res?.structuredContent as Partial<DashboardPayload> | undefined)?.targetLogs;
  state.activeLogTarget.rawLogs = logsPayload?.ok
    ? logsPayload.logs || "(empty)"
    : `Error: ${logsPayload?.error ?? "Unable to fetch logs"}`;
  renderLogsModalPre();
}

function renderAll() {
  const tabs: MainTab[] = ["hosts", "files", "snippets", "ssl", "tunnels", "audit"];
  for (const tab of tabs) {
    el(`view-${tab}`).hidden = state.activeTab !== tab;
    el(`tab-${tab}`).classList.toggle("active", state.activeTab === tab);
  }
  el("host-filters").style.display = state.activeTab === "hosts" ? "flex" : "none";

  renderSummaryAndToolbar();
  if (state.activeTab === "hosts") renderHostsGrid();
  else if (state.activeTab === "files") renderFilesView();
  else if (state.activeTab === "snippets") renderSnippetsView();
  else if (state.activeTab === "ssl") renderSslView();
  else if (state.activeTab === "tunnels") renderTunnelsList();
  else renderAuditList();

  if (state.inspectingHostId && el<HTMLDialogElement>("inspect-modal").open) {
    renderInspectorContent();
  }
  if (el<HTMLDialogElement>("doctor-modal").open) {
    renderDoctorContent();
  }
}

async function openInspectModal(hostId: string) {
  state.inspectingHostId = hostId;
  state.inspectSubTab = "containers";
  state.lastDiskFreedNotice = "";
  el("inspect-error").hidden = true;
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
  dialog.addEventListener("close", () => {
    dialog.returnValue = "";
  });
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

async function generateAndShowReport() {
  const format = el<HTMLSelectElement>("report-format-select").value as "markdown" | "html";
  el<HTMLTextAreaElement>("report-preview-area").value = "⏳ Generating Fleet Health & Security Report...";
  const res = await callAction({ action: "export_report", reportFormat: format });
  const rep = (res?.structuredContent as Partial<DashboardPayload> | undefined)?.exportedReport;
  if (!rep) return;

  el<HTMLTextAreaElement>("report-preview-area").value = rep.content;
  if (state.reportBlobUrl) {
    URL.revokeObjectURL(state.reportBlobUrl);
  }
  const mime = rep.format === "html" ? "text/html;charset=utf-8" : "text/markdown;charset=utf-8";
  state.reportBlobUrl = URL.createObjectURL(new Blob([rep.content], { type: mime }));
  const dl = el<HTMLAnchorElement>("report-download-link");
  dl.href = state.reportBlobUrl;
  dl.download = rep.filename;
}

function wireEvents() {
  const hostDialog = el<HTMLDialogElement>("host-modal");
  const inspectDialog = el<HTMLDialogElement>("inspect-modal");
  const logsDialog = el<HTMLDialogElement>("logs-modal");
  const snippetDialog = el<HTMLDialogElement>("snippet-modal");
  const doctorDialog = el<HTMLDialogElement>("doctor-modal");
  const reportDialog = el<HTMLDialogElement>("report-modal");
  const confirmDialog = el<HTMLDialogElement>("confirm-modal");

  for (const d of [
    hostDialog,
    inspectDialog,
    logsDialog,
    snippetDialog,
    doctorDialog,
    reportDialog,
    confirmDialog
  ]) {
    installLightDismissFallback(d);
  }

  // Confirm modal resolution
  const settleConfirm = (accepted: boolean) => {
    const resolver = pendingConfirmResolver;
    pendingConfirmResolver = null;
    if (confirmDialog.open) confirmDialog.close(accepted ? "confirm" : "cancel");
    if (resolver) resolver(accepted);
  };
  el("close-confirm-x-btn").addEventListener("click", () => settleConfirm(false));
  el("confirm-cancel-btn").addEventListener("click", () => settleConfirm(false));
  el("confirm-accept-btn").addEventListener("click", () => settleConfirm(true));
  confirmDialog.addEventListener("close", () => {
    if (pendingConfirmResolver) {
      const resolver = pendingConfirmResolver;
      pendingConfirmResolver = null;
      resolver(false);
    }
  });

  el("close-modal-x-btn").addEventListener("click", () => hostDialog.close("cancel"));
  el("cancel-host-btn").addEventListener("click", () => hostDialog.close("cancel"));
  el("close-inspect-btn").addEventListener("click", () => inspectDialog.close("cancel"));
  el("close-logs-btn").addEventListener("click", () => logsDialog.close("cancel"));
  el("close-snippet-btn").addEventListener("click", () => snippetDialog.close("cancel"));
  el("cancel-snippet-btn").addEventListener("click", () => snippetDialog.close("cancel"));
  el("close-doctor-btn").addEventListener("click", () => doctorDialog.close("cancel"));
  el("close-report-btn").addEventListener("click", () => reportDialog.close("cancel"));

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
      if (e.isComposing || e.keyCode === 229) return;
      e.preventDefault();
      void submitHostModal();
    }
  });

  // Main navigation tabs
  for (const tab of ["hosts", "files", "snippets", "ssl", "tunnels", "audit"] as const) {
    el(`tab-${tab}`).addEventListener("click", () => {
      state.activeTab = tab;
      renderAll();
    });
  }

  // G6 SSH Doctor topbar button & actions
  el("ssh-doctor-btn").addEventListener("click", async () => {
    doctorDialog.returnValue = "";
    doctorDialog.showModal();
    renderDoctorContent();
    await callAction({ action: "ssh_doctor_local" });
  });

  el("doc-refresh-btn").addEventListener("click", async () => {
    const hostname = el<HTMLInputElement>("doc-sample-host").value.trim();
    const user = el<HTMLInputElement>("doc-sample-user").value.trim() || "root";
    await callAction({
      action: "ssh_doctor_local",
      sampleTarget: hostname ? { hostname, user } : undefined
    });
  });

  el("doc-keygen-btn").addEventListener("click", async () => {
    const hostname = el<HTMLInputElement>("doc-sample-host").value.trim();
    const user = el<HTMLInputElement>("doc-sample-user").value.trim() || "root";
    await callAction({
      action: "ssh_doctor_keygen",
      sampleTarget: hostname ? { hostname, user } : undefined
    });
  });

  el("doc-diagnose-btn").addEventListener("click", async () => {
    const hostId = el<HTMLSelectElement>("doc-host-select").value;
    if (!hostId) return;
    await callAction({ action: "ssh_doctor_diagnose", hostId });
  });

  // G8 Export Report topbar button & actions
  el("export-report-btn").addEventListener("click", async () => {
    reportDialog.returnValue = "";
    reportDialog.showModal();
    await generateAndShowReport();
  });
  el("report-generate-btn").addEventListener("click", () => void generateAndShowReport());
  el("report-format-select").addEventListener("change", () => void generateAndShowReport());
  el("report-copy-btn").addEventListener("click", async () => {
    const txt = el<HTMLTextAreaElement>("report-preview-area").value;
    try {
      await navigator.clipboard.writeText(txt);
      el("report-copy-btn").textContent = "✅ Copied";
      setTimeout(() => {
        el("report-copy-btn").textContent = t().reportCopyBtn;
      }, 1600);
    } catch {
      el<HTMLTextAreaElement>("report-preview-area").select();
    }
  });

  // G1 Visual File Explorer & Diff Editor events
  const openRemoteFileInEditor = async (hostId: string, filePath: string) => {
    const errBox = el("files-error");
    errBox.hidden = true;
    const res = await callAction({ action: "file_read", hostId, remotePath: filePath }, true);
    const readData = (res?.structuredContent as Partial<DashboardPayload> | undefined)?.fileRead;
    if (!readData?.ok) {
      errBox.textContent = readData?.error ?? "Unable to open file in text editor.";
      errBox.hidden = false;
      return false;
    }

    state.editingFile = { hostId, filePath: readData.filePath };
    el("files-editor-title").textContent = `📄 ${hostId}:${readData.filePath} (${readData.sizeBytes ?? 0} B)`;
    el<HTMLTextAreaElement>("files-editor-textarea").value = readData.content ?? "";
    el("files-diff-preview").hidden = true;
    el("files-editor-card").hidden = false;
    return true;
  };

  const browseDir = async (dirPath?: string) => {
    const errBox = el("files-error");
    errBox.hidden = true;
    const hostId = el<HTMLSelectElement>("files-host-select").value;
    const targetPath = (dirPath ?? el<HTMLInputElement>("files-path-input").value.trim()) || "/etc";
    if (!hostId) return;
    const browseBtn = el<HTMLButtonElement>("files-browse-btn");
    browseBtn.disabled = true;
    try {
      const res = await callAction({ action: "file_list", hostId, remotePath: targetPath }, true);
      const listing = (res?.structuredContent as Partial<DashboardPayload> | undefined)?.fileListing;
      // If user typed a direct file path (e.g. /etc/nginx/nginx.conf) and pressed Enter, open it directly!
      if (listing && !listing.ok && listing.error?.includes("Not a directory:")) {
        const parts = targetPath.split("/").filter(Boolean);
        parts.pop();
        const parentDir = "/" + parts.join("/");
        await openRemoteFileInEditor(hostId, targetPath);
        await callAction({ action: "file_list", hostId, remotePath: parentDir }, true);
      }
    } catch (err) {
      errBox.textContent = err instanceof Error ? err.message : String(err);
      errBox.hidden = false;
    } finally {
      browseBtn.disabled = false;
    }
  };

  el("files-browse-btn").addEventListener("click", () => void browseDir());

  // IME-safe Enter-to-browse on Remote Directory Path input per Modern Web Guidance
  el<HTMLInputElement>("files-path-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      if (e.isComposing || e.keyCode === 229) return;
      void browseDir();
    }
  });

  el<HTMLSelectElement>("files-host-select").addEventListener("change", () => {
    if (state.fileListing) {
      void browseDir();
    }
  });

  el("files-up-btn").addEventListener("click", () => {
    const cur = el<HTMLInputElement>("files-path-input").value.trim() || "/";
    const parts = cur.split("/").filter(Boolean);
    parts.pop();
    const parent = "/" + parts.join("/");
    el<HTMLInputElement>("files-path-input").value = parent;
    void browseDir(parent);
  });

  const saveRemoteFileToLocalDownloads = async (hostId: string, filePath: string) => {
    const errBox = el("files-error");
    const dlBar = el("files-download-bar");
    errBox.hidden = true;
    dlBar.hidden = false;
    dlBar.innerHTML = `<span>${escapeHtml(t().filesDownloading)} <code>${escapeHtml(filePath)}</code></span>`;
    try {
      const res = await callAction(
        { action: "file_download_local", hostId, remotePath: filePath },
        true
      );
      const saved = (res?.structuredContent as Partial<DashboardPayload> | undefined)
        ?.fileDownloadLocal;
      if (!saved?.ok) {
        dlBar.hidden = true;
        errBox.textContent = saved?.error ?? "Failed to download file to ~/Downloads.";
        errBox.hidden = false;
        return;
      }
      dlBar.innerHTML = `
        <span>✅ <strong>${escapeHtml(saved.fileName)}</strong> (${escapeHtml(formatBytes(saved.sizeBytes ?? 0))}) → <code>${escapeHtml(saved.localPath)}</code></span>
        <button type="button" class="btn btn-sm btn-ghost act-close-dlbar">✕</button>`;
    } catch (err) {
      dlBar.hidden = true;
      errBox.textContent = err instanceof Error ? err.message : String(err);
      errBox.hidden = false;
    }
  };

  const triggerRemoteFileDownload = async (hostId: string, filePath: string) => {
    const errBox = el("files-error");
    const dlBar = el("files-download-bar");
    errBox.hidden = true;
    dlBar.hidden = false;
    dlBar.innerHTML = `<span>${escapeHtml(t().filesDownloading)} <code>${escapeHtml(filePath)}</code></span>`;

    try {
      const res = await callAction(
        { action: "file_download", hostId, remotePath: filePath },
        true
      );
      const dl = (res?.structuredContent as Partial<DashboardPayload> | undefined)?.fileDownload;
      if (!dl) {
        dlBar.hidden = true;
        return;
      }

      if (!dl.ok) {
        if (dl.tooLargeForBrowser) {
          dlBar.innerHTML = `
            <span>📦 <strong>${escapeHtml(dl.fileName)}</strong> (${escapeHtml(formatBytes(dl.sizeBytes ?? 0))}) — ${escapeHtml(dl.error ?? "")}</span>
            <div class="card-actions">
              <button type="button" class="btn btn-sm btn-primary act-save-local-dl" data-host="${escapeHtml(hostId)}" data-path="${escapeHtml(filePath)}">${escapeHtml(t().filesSaveLocalBtn)}</button>
              <button type="button" class="btn btn-sm btn-ghost act-close-dlbar">✕</button>
            </div>`;
          return;
        }
        dlBar.hidden = true;
        errBox.textContent = dl.error ?? "Failed to download file.";
        errBox.hidden = false;
        return;
      }

      if (state.fileDownloadBlobUrl) {
        URL.revokeObjectURL(state.fileDownloadBlobUrl);
      }
      const bytes = base64ToUint8Array(dl.base64 ?? "");
      const blob = new Blob([bytes], { type: dl.mimeType || "application/octet-stream" });
      state.fileDownloadBlobUrl = URL.createObjectURL(blob);

      dlBar.innerHTML = `
        <span>✅ <strong>${escapeHtml(dl.fileName)}</strong> (${escapeHtml(formatBytes(dl.sizeBytes ?? bytes.length))})</span>
        <div class="card-actions">
          <a class="btn btn-sm btn-primary" id="files-blob-dl-link" download="${escapeHtml(dl.fileName)}" href="${state.fileDownloadBlobUrl}">${escapeHtml(t().filesDownloadBtn)}</a>
          <button type="button" class="btn btn-sm btn-secondary act-save-local-dl" data-host="${escapeHtml(hostId)}" data-path="${escapeHtml(filePath)}">${escapeHtml(t().filesSaveLocalBtn)}</button>
          <button type="button" class="btn btn-sm btn-ghost act-close-dlbar">✕</button>
        </div>`;

      // Attempt automatic browser download; clickable link in bar remains as instant fallback
      const a = el<HTMLAnchorElement>("files-blob-dl-link");
      a.click();
    } catch (err) {
      dlBar.hidden = true;
      errBox.textContent = err instanceof Error ? err.message : String(err);
      errBox.hidden = false;
    }
  };

  el("files-download-bar").addEventListener("click", (e) => {
    const target = e.target as HTMLElement;
    if (target.closest(".act-close-dlbar")) {
      el("files-download-bar").hidden = true;
      return;
    }
    const localBtn = target.closest<HTMLButtonElement>(".act-save-local-dl");
    if (localBtn?.dataset.host && localBtn.dataset.path) {
      void saveRemoteFileToLocalDownloads(localBtn.dataset.host, localBtn.dataset.path);
    }
  });

  el("files-editor-download-btn").addEventListener("click", () => {
    if (!state.editingFile) return;
    void triggerRemoteFileDownload(state.editingFile.hostId, state.editingFile.filePath);
  });

  el("files-table-wrap").addEventListener("click", async (e) => {
    const target = e.target as HTMLElement;
    const dlBtn = target.closest<HTMLButtonElement>(".act-file-download");
    if (dlBtn?.dataset.path) {
      e.stopPropagation();
      const hostId = el<HTMLSelectElement>("files-host-select").value;
      if (hostId) {
        await triggerRemoteFileDownload(hostId, dlBtn.dataset.path);
      }
      return;
    }

    const row = target.closest<HTMLElement>(".act-file-entry");
    if (!row || !row.dataset.path) return;
    const entryPath = row.dataset.path;
    const entryType = row.dataset.type;
    const hostId = el<HTMLSelectElement>("files-host-select").value;

    if (entryType === "dir") {
      el<HTMLInputElement>("files-path-input").value = entryPath;
      await browseDir(entryPath);
      return;
    }

    await openRemoteFileInEditor(hostId, entryPath);
  });

  el("files-close-editor-btn").addEventListener("click", () => {
    state.editingFile = null;
    el("files-editor-card").hidden = true;
  });

  el("files-diff-btn").addEventListener("click", async () => {
    if (!state.editingFile) return;
    const content = el<HTMLTextAreaElement>("files-editor-textarea").value;
    const res = await callAction({
      action: "file_diff",
      hostId: state.editingFile.hostId,
      remotePath: state.editingFile.filePath,
      content
    });
    const d = (res?.structuredContent as Partial<DashboardPayload> | undefined)?.fileDiff;
    const pre = el("files-diff-preview");
    pre.textContent = d?.identical ? "No changes from live remote file." : d?.diff ?? "";
    pre.hidden = false;
  });

  el("files-save-btn").addEventListener("click", async () => {
    if (!state.editingFile) return;
    const errBox = el("files-error");
    errBox.hidden = true;
    const content = el<HTMLTextAreaElement>("files-editor-textarea").value;
    const diffRes = await callAction({
      action: "file_diff",
      hostId: state.editingFile.hostId,
      remotePath: state.editingFile.filePath,
      content
    });
    const d = (diffRes?.structuredContent as Partial<DashboardPayload> | undefined)?.fileDiff;
    const ok = await requestConfirmDialog({
      title: `Save ${state.editingFile.hostId}:${state.editingFile.filePath}?`,
      description: `Automatic backup will be saved to ${state.editingFile.filePath}.fleetops.bak (+${d?.added ?? 0} / -${d?.removed ?? 0} lines).`,
      previewText: d?.diff
    });
    if (!ok) return;
    try {
      await callAction(
        {
          action: "file_save",
          hostId: state.editingFile.hostId,
          remotePath: state.editingFile.filePath,
          content
        },
        true
      );
      await browseDir(state.fileListing?.dirPath);
    } catch (err) {
      errBox.textContent = err instanceof Error ? err.message : String(err);
      errBox.hidden = false;
    }
  });

  // G2 Snippets + Natural-Language Command Generator events
  const resetSnippetModalFields = () => {
    el("snippet-modal-error").hidden = true;
    el("sn-gen-hint").hidden = true;
    el<HTMLInputElement>("sn-nl-prompt").value = "";
    el<HTMLInputElement>("sn-title").value = "";
    el<HTMLInputElement>("sn-desc").value = "";
    el<HTMLInputElement>("sn-tag").value = "";
    el<HTMLSelectElement>("sn-category").value = "custom";
    el<HTMLTextAreaElement>("sn-cmd").value = "";
  };

  const applyGeneratedDraftToModal = (
    draft: NonNullable<DashboardPayload["generatedSnippet"]>
  ) => {
    el<HTMLInputElement>("sn-nl-prompt").value = draft.prompt;
    el<HTMLInputElement>("sn-title").value = draft.title;
    el<HTMLInputElement>("sn-desc").value = draft.description;
    el<HTMLSelectElement>("sn-category").value = draft.category;
    if (draft.defaultTag) {
      el<HTMLInputElement>("sn-tag").value = draft.defaultTag;
    }
    el<HTMLTextAreaElement>("sn-cmd").value = draft.command;
    const hint = el("sn-gen-hint");
    hint.textContent = `✨ [${draft.safetyTier}] ${draft.explanation}`;
    hint.hidden = false;
  };

  const synthesizeFromTabAndOpenModal = async (rawText?: string) => {
    const nlErr = el("snip-nl-error");
    nlErr.hidden = true;
    const promptText = (rawText ?? el<HTMLInputElement>("snip-nl-input").value).trim();
    if (!promptText) {
      el<HTMLInputElement>("snip-nl-input").focus();
      return;
    }
    const genBtn = el<HTMLButtonElement>("snip-nl-gen-btn");
    genBtn.disabled = true;
    try {
      const res = await callAction({ action: "snippet_generate", prompt: promptText }, true);
      const draft = (res?.structuredContent as Partial<DashboardPayload> | undefined)
        ?.generatedSnippet;
      if (!draft || !draft.ok) {
        nlErr.textContent = draft?.error ?? "Unable to synthesize command from description.";
        nlErr.hidden = false;
        return;
      }
      resetSnippetModalFields();
      applyGeneratedDraftToModal(draft);
      snippetDialog.returnValue = "";
      snippetDialog.showModal();
    } catch (err) {
      nlErr.textContent = err instanceof Error ? err.message : String(err);
      nlErr.hidden = false;
    } finally {
      genBtn.disabled = false;
    }
  };

  const synthesizeInsideModal = async () => {
    const errBox = el("snippet-modal-error");
    errBox.hidden = true;
    const promptText =
      el<HTMLInputElement>("sn-nl-prompt").value.trim() ||
      el<HTMLInputElement>("sn-desc").value.trim() ||
      el<HTMLInputElement>("sn-title").value.trim();
    if (!promptText) {
      el<HTMLInputElement>("sn-nl-prompt").focus();
      return;
    }
    const btn = el<HTMLButtonElement>("sn-modal-gen-btn");
    btn.disabled = true;
    try {
      const res = await callAction({ action: "snippet_generate", prompt: promptText }, true);
      const draft = (res?.structuredContent as Partial<DashboardPayload> | undefined)
        ?.generatedSnippet;
      if (!draft || !draft.ok) {
        errBox.textContent = draft?.error ?? "Failed to generate command.";
        errBox.hidden = false;
        return;
      }
      applyGeneratedDraftToModal(draft);
    } catch (err) {
      errBox.textContent = err instanceof Error ? err.message : String(err);
      errBox.hidden = false;
    } finally {
      btn.disabled = false;
    }
  };

  el("snip-nl-gen-btn").addEventListener("click", () => {
    void synthesizeFromTabAndOpenModal();
  });

  // IME-safe Enter-to-generate per Modern Web Guidance
  el<HTMLInputElement>("snip-nl-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      if (e.isComposing || e.keyCode === 229) return;
      void synthesizeFromTabAndOpenModal();
    }
  });

  el<HTMLInputElement>("sn-nl-prompt").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      if (e.isComposing || e.keyCode === 229) return;
      void synthesizeInsideModal();
    }
  });

  el("sn-modal-gen-btn").addEventListener("click", () => {
    void synthesizeInsideModal();
  });

  el("snip-example-pills").addEventListener("click", (e) => {
    const pill = (e.target as HTMLElement).closest<HTMLButtonElement>(".act-snip-example");
    if (!pill?.dataset.prompt) return;
    el<HTMLInputElement>("snip-nl-input").value = pill.dataset.prompt;
    void synthesizeFromTabAndOpenModal(pill.dataset.prompt);
  });

  el("snip-nl-ai-btn").addEventListener("click", async () => {
    if (!state.canMessage) return;
    const desc = el<HTMLInputElement>("snip-nl-input").value.trim();
    if (!desc) {
      el<HTMLInputElement>("snip-nl-input").focus();
      return;
    }
    const scope = el<HTMLSelectElement>("snip-target-select").value;
    await app.sendMessage({
      role: "user",
      content: [{ type: "text", text: t().promptAiCreateSnippet(desc, scope) }]
    });
  });

  el("snip-new-btn").addEventListener("click", () => {
    resetSnippetModalFields();
    const pendingText = el<HTMLInputElement>("snip-nl-input").value.trim();
    if (pendingText) {
      el<HTMLInputElement>("sn-nl-prompt").value = pendingText;
    }
    snippetDialog.returnValue = "";
    snippetDialog.showModal();
  });

  const submitSnippetModal = async (alsoRun: boolean) => {
    const errBox = el("snippet-modal-error");
    errBox.hidden = true;
    const title = el<HTMLInputElement>("sn-title").value.trim();
    const command = el<HTMLTextAreaElement>("sn-cmd").value.trim();
    const category = el<HTMLSelectElement>("sn-category").value;
    const defaultTag = el<HTMLInputElement>("sn-tag").value.trim() || undefined;
    const description =
      el<HTMLInputElement>("sn-desc").value.trim() ||
      el<HTMLInputElement>("sn-nl-prompt").value.trim() ||
      undefined;
    if (!title || !command) {
      errBox.textContent = "Title and shell command are required (or click ✨ Generate first).";
      errBox.hidden = false;
      return;
    }
    try {
      const saveRes = await callAction(
        {
          action: "snippet_save",
          snippet: { title, command, category, defaultTag, description }
        },
        true
      );
      const saved = (saveRes?.structuredContent as Partial<DashboardPayload> | undefined)
        ?.savedSnippet;
      snippetDialog.close("save");

      if (alsoRun && saved) {
        const scope = el<HTMLSelectElement>("snip-target-select").value;
        const targets = scope === "all" ? undefined : [scope];
        if (saved.safetyTier !== "SAFE_READ") {
          const ok = await requestConfirmDialog({
            title: `Run Mutating Snippet: ${saved.title}?`,
            description: `Target scope: ${scope}`,
            previewText: saved.command
          });
          if (!ok) return;
        }
        await callAction({ action: "snippet_run", snippetId: saved.id, targets });
      }
    } catch (err) {
      errBox.textContent = err instanceof Error ? err.message : String(err);
      errBox.hidden = false;
    }
  };

  el("save-snippet-btn").addEventListener("click", () => {
    void submitSnippetModal(false);
  });
  el("save-run-snippet-btn").addEventListener("click", () => {
    void submitSnippetModal(true);
  });

  el("snippets-grid").addEventListener("click", async (e) => {
    const target = e.target as HTMLElement;
    const delBtn = target.closest<HTMLButtonElement>(".act-del-snippet");
    if (delBtn?.dataset.sid) {
      await callAction({ action: "snippet_delete", snippetId: delBtn.dataset.sid });
      return;
    }
    const runBtn = target.closest<HTMLButtonElement>(".act-run-snippet");
    if (runBtn?.dataset.sid) {
      const sid = runBtn.dataset.sid;
      const snip = (state.payload.snippets ?? []).find((s) => s.id === sid);
      const scope = el<HTMLSelectElement>("snip-target-select").value;
      const targets = scope === "all" ? undefined : [scope];
      if (snip && snip.safetyTier !== "SAFE_READ") {
        const ok = await requestConfirmDialog({
          title: `Run Mutating Snippet: ${snip.title}?`,
          description: `Target scope: ${scope}`,
          previewText: snip.command
        });
        if (!ok) return;
      }
      runBtn.disabled = true;
      try {
        await callAction({ action: "snippet_run", snippetId: sid, targets });
      } finally {
        runBtn.disabled = false;
      }
    }
  });

  el("snip-output-wrap").addEventListener("click", (e) => {
    if ((e.target as HTMLElement).closest("#snip-clear-out-btn")) {
      state.snippetOutput = null;
      renderSnippetsView();
    }
  });

  // G4 SSL Radar events
  const addSslDomainFromInput = async () => {
    const input = el<HTMLInputElement>("ssl-domain-input");
    const raw = input.value.trim();
    if (!raw) return;
    const hostId = el<HTMLSelectElement>("ssl-host-select").value || undefined;
    input.value = "";
    await callAction({ action: "ssl_add", domains: [raw], hostId });
  };

  el("ssl-add-btn").addEventListener("click", () => void addSslDomainFromInput());
  el<HTMLInputElement>("ssl-domain-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      if (e.isComposing || e.keyCode === 229) return;
      void addSslDomainFromInput();
    }
  });

  el("ssl-discover-btn").addEventListener("click", async () => {
    const btn = el<HTMLButtonElement>("ssl-discover-btn");
    const hostId = el<HTMLSelectElement>("ssl-host-select").value || undefined;
    btn.disabled = true;
    try {
      await callAction({ action: "ssl_discover", hostId });
    } finally {
      btn.disabled = false;
    }
  });

  el("ssl-probe-btn").addEventListener("click", async () => {
    const btn = el<HTMLButtonElement>("ssl-probe-btn");
    btn.disabled = true;
    try {
      await callAction({ action: "ssl_probe" });
    } finally {
      btn.disabled = false;
    }
  });

  el("ssl-list").addEventListener("click", async (e) => {
    const remBtn = (e.target as HTMLElement).closest<HTMLButtonElement>(".act-ssl-remove");
    if (remBtn?.dataset.eid) {
      await callAction({ action: "ssl_remove", domains: [remBtn.dataset.eid] });
    }
  });

  // G5 Live Logs Modal filter & refresh
  el<HTMLInputElement>("logs-filter-input").addEventListener("input", () => renderLogsModalPre());
  el("logs-refresh-btn").addEventListener("click", async () => {
    const act = state.activeLogTarget;
    if (!act) return;
    await openLiveLogsModal(act.hostId, act.targetType, act.targetName);
  });

  // Inspector sub-tabs & actions
  for (const [btnId, tab] of [
    ["itab-containers", "containers"],
    ["itab-services", "services"],
    ["itab-ports", "ports"],
    ["itab-firewall", "firewall"],
    ["itab-cron", "cron"],
    ["itab-disk", "disk"],
    ["itab-security", "security"]
  ] as const) {
    el(btnId).addEventListener("click", async () => {
      state.inspectSubTab = tab;
      el("inspect-error").hidden = true;
      renderInspectorContent();
      const hid = state.inspectingHostId;
      if (!hid) return;
      if (tab === "firewall" && !state.firewallReports[hid]) {
        state.inspectLoading = true;
        renderInspectorContent();
        try {
          await callAction({ action: "firewall_inspect", hostId: hid });
        } finally {
          state.inspectLoading = false;
          renderInspectorContent();
        }
      } else if (tab === "cron" && !state.cronReports[hid]) {
        state.inspectLoading = true;
        renderInspectorContent();
        try {
          await callAction({ action: "cron_list", hostId: hid });
        } finally {
          state.inspectLoading = false;
          renderInspectorContent();
        }
      } else if (tab === "disk" && !state.diskAnalyses[hid]) {
        state.inspectLoading = true;
        renderInspectorContent();
        try {
          await callAction({ action: "disk_analyze", hostId: hid });
        } finally {
          state.inspectLoading = false;
          renderInspectorContent();
        }
      }
    });
  }

  el("inspect-content").addEventListener("click", async (e) => {
    const target = e.target as HTMLElement;
    const hostId = state.inspectingHostId;
    if (!hostId) return;
    const errBox = el("inspect-error");
    errBox.hidden = true;

    const runWithInspectSpinner = async (params: Record<string, unknown>) => {
      state.inspectLoading = true;
      renderInspectorContent();
      try {
        await callAction(params, true);
      } catch (err) {
        errBox.textContent = err instanceof Error ? err.message : String(err);
        errBox.hidden = false;
      } finally {
        state.inspectLoading = false;
        renderInspectorContent();
      }
    };

    if (target.closest("#run-sec-scan-btn")) {
      await runWithInspectSpinner({ action: "security_audit", hostId });
      return;
    }
    if (target.closest("#run-fw-scan-btn")) {
      await runWithInspectSpinner({ action: "firewall_inspect", hostId });
      return;
    }
    if (target.closest("#run-cron-load-btn")) {
      await runWithInspectSpinner({ action: "cron_list", hostId });
      return;
    }
    if (target.closest("#run-disk-scan-btn")) {
      await runWithInspectSpinner({ action: "disk_analyze", hostId });
      return;
    }

    // G3 Clean selected disk categories
    if (target.closest("#run-disk-clean-btn")) {
      const checked = Array.from(
        el("inspect-content").querySelectorAll<HTMLInputElement>(".disk-cat-cb:checked")
      ).map((cb) => cb.value);
      if (checked.length === 0) return;
      const ok = await requestConfirmDialog({
        title: `Clean Disk Space on ${hostId}?`,
        description: `Selected safe categories: ${checked.join(", ")} (Docker volumes are never pruned).`
      });
      if (!ok) return;
      await runWithInspectSpinner({
        action: "disk_clean",
        hostId,
        diskCategories: checked
      });
      return;
    }

    // G7 Upsert / Delete managed cron job
    if (target.closest("#cron-upsert-btn")) {
      const idTag = el<HTMLInputElement>("cron-id-input").value.trim();
      const schedule = el<HTMLInputElement>("cron-sched-input").value.trim();
      const command = el<HTMLInputElement>("cron-cmd-input").value.trim();
      if (!idTag || !schedule || !command) {
        errBox.textContent = "Cron Tag ID, Schedule, and Command are required.";
        errBox.hidden = false;
        return;
      }
      const ok = await requestConfirmDialog({
        title: `Save Managed Cron Job [${idTag}] on ${hostId}?`,
        description: "Previous user crontab will be backed up to ~/.fleetops-crontab.bak.",
        previewText: `# [fleetops:${idTag}]\n${schedule} ${command}`
      });
      if (!ok) return;
      await runWithInspectSpinner({
        action: "cron_upsert",
        hostId,
        cronJob: { idTag, schedule, command }
      });
      return;
    }

    const cronDelBtn = target.closest<HTMLButtonElement>(".act-cron-del");
    if (cronDelBtn?.dataset.ctag) {
      const idTag = cronDelBtn.dataset.ctag;
      const ok = await requestConfirmDialog({
        title: `Remove Cron Job [${idTag}] from ${hostId}?`,
        description: "Previous user crontab will be backed up to ~/.fleetops-crontab.bak."
      });
      if (!ok) return;
      await runWithInspectSpinner({
        action: "cron_remove",
        hostId,
        cronJob: { idTag }
      });
      return;
    }

    // G5 Live Log Viewer
    const liveLogBtn = target.closest<HTMLButtonElement>(".act-live-logs");
    if (liveLogBtn?.dataset.ttype && liveLogBtn?.dataset.tname) {
      await openLiveLogsModal(
        hostId,
        liveLogBtn.dataset.ttype as "container" | "service",
        liveLogBtn.dataset.tname
      );
      return;
    }

    // G5 Lifecycle start/stop/restart
    const lifeBtn = target.closest<HTMLButtonElement>(".act-lifecycle");
    if (lifeBtn?.dataset.ttype && lifeBtn?.dataset.tname && lifeBtn?.dataset.op) {
      const ttype = lifeBtn.dataset.ttype;
      const tname = lifeBtn.dataset.tname;
      const op = lifeBtn.dataset.op;
      const ok = await requestConfirmDialog({
        title: `${op.toUpperCase()} ${ttype} "${tname}" on ${hostId}?`,
        description: `Please confirm executing ${op} on ${ttype} ${tname}.`
      });
      if (!ok) return;
      await runWithInspectSpinner({
        action: "target_control",
        hostId,
        targetType: ttype,
        targetName: tname,
        lifecycleOp: op
      });
      return;
    }

    const logBtn = target.closest<HTMLButtonElement>(".act-container-logs");
    if (logBtn?.dataset.cname && state.canMessage) {
      inspectDialog.close("cancel");
      await app.sendMessage({
        role: "user",
        content: [
          {
            type: "text",
            text: t().promptContainerLogs(hostId, logBtn.dataset.cname)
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
