import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables
} from "@modelcontextprotocol/ext-apps";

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

interface DashboardPayload {
  generatedAt: string;
  globalReadOnly: boolean;
  hosts: FleetHost[];
  telemetry: Record<string, HostTelemetry>;
  recentAudit: AuditLogEntry[];
  activeFilterTag?: string | null;
}

const state: {
  payload: DashboardPayload;
  activeTab: "hosts" | "audit";
  selectedTag: string;
  searchQuery: string;
  selectedHosts: Set<string>;
  probingHosts: Set<string>;
  canMessage: boolean;
  canUpdateContext: boolean;
  editingHostId: string | null;
} = {
  payload: {
    generatedAt: "",
    globalReadOnly: false,
    hosts: [],
    telemetry: {},
    recentAudit: []
  },
  activeTab: "hosts",
  selectedTag: "all",
  searchQuery: "",
  selectedHosts: new Set(),
  probingHosts: new Set(),
  canMessage: false,
  canUpdateContext: false,
  editingHostId: null
};

const app = new App({ name: "Fleet Ops", version: "1.0.0" }, {});

function el<T extends HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

function escapeHtml(text: string): string {
  const div = document.createElement("div");
  div.textContent = text;
  return div.innerHTML;
}

function barLevelClass(pct?: number): string {
  if (pct === undefined) return "";
  if (pct >= 88) return "crit";
  if (pct >= 72) return "warn";
  return "";
}

function applyPayload(raw: unknown) {
  if (!raw || typeof raw !== "object") return;
  const data = raw as Partial<DashboardPayload>;
  state.payload = {
    generatedAt: data.generatedAt ?? new Date().toISOString(),
    globalReadOnly: Boolean(data.globalReadOnly),
    hosts: Array.isArray(data.hosts) ? data.hosts : [],
    telemetry: data.telemetry && typeof data.telemetry === "object" ? data.telemetry : {},
    recentAudit: Array.isArray(data.recentAudit) ? data.recentAudit : []
  };
  if (data.activeFilterTag) {
    state.selectedTag = data.activeFilterTag;
  }
  renderAll();
}

async function callAction(params: Record<string, unknown>) {
  try {
    const res = await app.callServerTool({
      name: "fleet_app_action",
      arguments: params
    });
    if (res?.structuredContent) {
      applyPayload(res.structuredContent);
    }
  } catch (err) {
    const sub = el("subtitle-text");
    sub.textContent = `操作失败：${err instanceof Error ? err.message : String(err)}`;
  }
}

async function probeTargets(targets?: string[]) {
  const ids =
    targets && targets.length > 0
      ? targets
      : state.payload.hosts.map((h) => h.id);
  if (ids.length === 0) return;

  for (const id of ids) state.probingHosts.add(id);
  const probeBtn = el<HTMLButtonElement>("probe-all-btn");
  probeBtn.disabled = true;
  probeBtn.textContent = "⏳ 巡检中...";
  renderHostsGrid();

  try {
    await callAction({
      action: "probe_hosts",
      targets: targets && targets.length > 0 ? targets : undefined
    });
  } finally {
    state.probingHosts.clear();
    probeBtn.disabled = false;
    probeBtn.textContent = "⚡ 并发巡检";
    renderAll();
  }
}

function renderSummaryAndToolbar() {
  const { hosts, telemetry, recentAudit, globalReadOnly } = state.payload;
  const probed = hosts.map((h) => telemetry[h.id]).filter(Boolean);
  const online = probed.filter((t) => t.reachable).length;
  const offline = probed.filter((t) => !t.reachable).length;
  const roCount = globalReadOnly ? hosts.length : hosts.filter((h) => h.readOnly).length;

  el("stat-total").textContent = String(hosts.length);
  el("stat-online").textContent = String(online);
  el("stat-offline").textContent = String(offline);
  el("stat-readonly").textContent = String(roCount);
  el("stat-audit").textContent = String(recentAudit.length);

  const roToggle = el<HTMLInputElement>("global-ro-toggle");
  roToggle.checked = globalReadOnly;
  el("global-ro-label").textContent = globalReadOnly ? "🔒 全局只读已锁定" : "🔓 分级护栏";

  // Tag pills
  const allTags = new Set<string>();
  for (const h of hosts) {
    for (const t of h.tags) allTags.add(t);
  }
  const pillsContainer = el("tag-pills");
  const tagsList = ["all", ...Array.from(allTags).sort()];
  pillsContainer.innerHTML = tagsList
    .map(
      (tag) =>
        `<button type="button" class="tag-pill ${state.selectedTag === tag ? "active" : ""}" data-tag="${escapeHtml(tag)}">${
          tag === "all" ? "全部" : `#${escapeHtml(tag)}`
        }</button>`
    )
    .join("");

  // Selection bar
  const selBar = el("selection-bar");
  const count = state.selectedHosts.size;
  selBar.hidden = count === 0 || state.activeTab !== "hosts";
  el("selection-count").textContent = `已选 ${count} 台主机`;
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
    const t = state.payload.telemetry[h.id];
    const hay = [
      h.id,
      h.hostname,
      h.user ?? "",
      h.group,
      h.notes,
      ...h.tags,
      t?.osPrettyName ?? "",
      t?.initSystem ?? ""
    ]
      .join(" ")
      .toLowerCase();
    return hay.includes(q);
  });
}

function renderHostsGrid() {
  const grid = el("hosts-grid");
  const filtered = getFilteredHosts();

  if (state.payload.hosts.length === 0) {
    grid.innerHTML = `
      <div class="empty-state">
        <p><strong>尚未发现远程 Linux 服务器</strong></p>
        <p>Fleet Ops 会自动读取本机 <code>~/.ssh/config</code> 中的主机别名；你也可以点击右上角 <strong>+ 添加主机</strong> 录入服务器 IP、角色标签（web/db/gateway）与只读策略。</p>
      </div>`;
    return;
  }

  if (filtered.length === 0) {
    grid.innerHTML = `<div class="empty-state"><p>没有匹配当前筛选条件的主机。</p></div>`;
    return;
  }

  grid.innerHTML = filtered
    .map((h) => {
      const t = state.payload.telemetry[h.id];
      const isProbing = state.probingHosts.has(h.id);
      const isSelected = state.selectedHosts.has(h.id);
      const isRo = state.payload.globalReadOnly || h.readOnly;

      let statusHtml = `<span class="status-badge status-idle">待巡检</span>`;
      if (isProbing) {
        statusHtml = `<span class="status-badge status-idle">⏳ 探测中...</span>`;
      } else if (t?.reachable) {
        statusHtml = `<span class="status-badge status-online">● ${t.latencyMs}ms</span>`;
      } else if (t && !t.reachable) {
        statusHtml = `<span class="status-badge status-offline">● 离线</span>`;
      }

      const chips: string[] = [];
      if (isRo) chips.push(`<span class="chip chip-ro">🔒 只读锁定</span>`);
      for (const tag of h.tags) {
        chips.push(`<span class="chip">#${escapeHtml(tag)}</span>`);
      }
      if (t?.osPrettyName) {
        chips.push(`<span class="chip">${escapeHtml(t.osPrettyName)}</span>`);
      }
      if (t?.initSystem) {
        chips.push(
          `<span class="chip">${escapeHtml(t.initSystem)}${t.libc === "musl" ? " · musl" : ""}</span>`
        );
      }
      if (typeof t?.runningContainers === "number" && t.runningContainers > 0) {
        chips.push(`<span class="chip">🐳 ${t.runningContainers} 容器</span>`);
      }
      if (typeof t?.failedUnits === "number" && t.failedUnits > 0) {
        chips.push(`<span class="chip chip-alert">⚠ ${t.failedUnits} 失败服务</span>`);
      }

      let bodyHtml = "";
      if (t && !t.reachable) {
        bodyHtml = `<div class="error-box">${escapeHtml(t.error ?? "SSH 连接失败")}</div>`;
      } else if (t && t.reachable) {
        const cpuPct = t.cpuPercent ?? 0;
        const memPct = t.memPercent ?? 0;
        const diskPct = t.diskPercent ?? 0;
        bodyHtml = `
          <div class="metrics">
            <div class="metric-row">
              <div class="metric-header">
                <span>CPU (${t.cpuCores ?? 1}C · Load ${t.load1 ?? "-"})</span>
                <span>${t.cpuPercent !== undefined ? `${t.cpuPercent}%` : "-"}</span>
              </div>
              <div class="metric-bar"><div class="metric-fill ${barLevelClass(t.cpuPercent)}" style="width:${Math.min(100, cpuPct)}%"></div></div>
            </div>
            <div class="metric-row">
              <div class="metric-header">
                <span>内存 (${t.memUsedMb ?? "-"} / ${t.memTotalMb ?? "-"} MB)</span>
                <span>${t.memPercent !== undefined ? `${t.memPercent}%` : "-"}</span>
              </div>
              <div class="metric-bar"><div class="metric-fill ${barLevelClass(t.memPercent)}" style="width:${Math.min(100, memPct)}%"></div></div>
            </div>
            <div class="metric-row">
              <div class="metric-header">
                <span>根分区 / (${t.diskUsedGb ?? "-"} / ${t.diskTotalGb ?? "-"} GB)</span>
                <span>${t.diskPercent !== undefined ? `${t.diskPercent}%` : "-"}</span>
              </div>
              <div class="metric-bar"><div class="metric-fill ${barLevelClass(t.diskPercent)}" style="width:${Math.min(100, diskPct)}%"></div></div>
            </div>
          </div>`;
      } else {
        bodyHtml = `<div class="host-addr">${escapeHtml(h.notes || "点击“巡检”通过无侵入 SSH 采集实时指标")}</div>`;
      }

      const addrDisplay = `${h.user ? `${h.user}@` : ""}${h.hostname}:${h.port}${h.jumpHost ? ` (跳板 ${h.jumpHost})` : ""}`;

      return `
        <article class="host-card ${isSelected ? "selected" : ""}" data-host-id="${escapeHtml(h.id)}">
          <div class="card-head">
            <div class="card-title-row">
              <input type="checkbox" class="host-select-cb" data-id="${escapeHtml(h.id)}" ${isSelected ? "checked" : ""} aria-label="选择主机 ${escapeHtml(h.id)}" />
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
            <span class="host-addr">${t?.uptimeHuman ? `⏱ 运行 ${escapeHtml(t.uptimeHuman)}` : ""}</span>
            <div class="card-actions">
              <button type="button" class="btn btn-sm btn-secondary act-probe" data-id="${escapeHtml(h.id)}">巡检</button>
              <button type="button" class="btn btn-sm btn-secondary act-ro" data-id="${escapeHtml(h.id)}" data-ro="${h.readOnly ? "1" : "0"}" title="切换单机只读保护">${h.readOnly ? "🔓 解锁" : "🔒 只读"}</button>
              <button type="button" class="btn btn-sm btn-secondary act-edit" data-id="${escapeHtml(h.id)}">编辑</button>
              ${
                state.canMessage
                  ? `<button type="button" class="btn btn-sm btn-primary act-diagnose" data-id="${escapeHtml(h.id)}">AI 诊断</button>`
                  : ""
              }
            </div>
          </div>
        </article>`;
    })
    .join("");
}

function renderAuditList() {
  const container = el("audit-list");
  const entries = state.payload.recentAudit;
  if (entries.length === 0) {
    container.innerHTML = `<div class="empty-state"><p>暂无命令执行或安全拦截记录。</p></div>`;
    return;
  }

  container.innerHTML = entries
    .map((item) => {
      let badgeClass = "txt-ok";
      let badgeLabel = "已执行";
      if (item.status === "blocked") {
        badgeClass = "txt-err";
        badgeLabel = "🛑 已拦截";
      } else if (item.status === "confirm_required") {
        badgeClass = "txt-warn";
        badgeLabel = "⚠️ 待确认";
      } else if (item.status === "failed") {
        badgeClass = "txt-err";
        badgeLabel = "执行失败";
      }
      const timeStr = item.timestamp.replace("T", " ").slice(0, 19);
      return `
        <div class="audit-item">
          <div class="audit-top">
            <span><strong>${escapeHtml(item.action)}</strong> · 目标: <code>${escapeHtml(item.targets.join(", "))}</code></span>
            <span class="${badgeClass}"><strong>${badgeLabel}</strong> (${escapeHtml(item.safetyTier)}${item.durationMs !== undefined ? ` · ${item.durationMs}ms` : ""}) · ${escapeHtml(timeStr)}</span>
          </div>
          <div class="audit-cmd">${escapeHtml(item.detail)}</div>
          ${item.reason ? `<div class="host-addr">原因：${escapeHtml(item.reason)}</div>` : ""}
        </div>`;
    })
    .join("");
}

function renderAll() {
  el("view-hosts").hidden = state.activeTab !== "hosts";
  el("view-audit").hidden = state.activeTab !== "audit";
  el("host-filters").style.display = state.activeTab === "hosts" ? "flex" : "none";
  el("tab-hosts").classList.toggle("active", state.activeTab === "hosts");
  el("tab-audit").classList.toggle("active", state.activeTab === "audit");

  renderSummaryAndToolbar();
  if (state.activeTab === "hosts") {
    renderHostsGrid();
  } else {
    renderAuditList();
  }
}

function openHostModal(existing?: FleetHost) {
  const dialog = el<HTMLDialogElement>("host-modal");
  state.editingHostId = existing?.id ?? null;
  el("host-modal-title").textContent = existing ? `编辑主机：${existing.id}` : "添加远程 Linux 主机";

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
    ? existing.tags.filter((t) => t !== "ssh-config" && t !== "custom").join(", ")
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
  const dialog = el<HTMLDialogElement>("host-modal");
  const errBox = el("modal-error");
  const idInput = el<HTMLInputElement>("f-id");
  const portInput = el<HTMLInputElement>("f-port");

  const id = idInput.value.trim();
  if (!id || !/^[A-Za-z0-9._-]+$/.test(id)) {
    errBox.textContent = "请输入有效的主机标识（仅支持字母、数字、点、下划线和连字符）。";
    errBox.hidden = false;
    idInput.focus();
    return;
  }

  const portStr = portInput.value.trim();
  let port: number | undefined;
  if (portStr) {
    const parsed = Number.parseInt(portStr, 10);
    if (!Number.isFinite(parsed) || parsed < 1 || parsed > 65535) {
      errBox.textContent = "SSH 端口必须在 1 到 65535 之间。";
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

function wireEvents() {
  // Light-dismiss fallback for browsers without native <dialog closedby="any">
  const dialog = el<HTMLDialogElement>("host-modal");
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

  // Use explicit type="button" handlers so cancel/close/save work reliably inside
  // sandboxed MCP App iframes (where <form> submission is blocked without allow-forms
  // and required inputs would block type="submit" cancel buttons).
  el("close-modal-x-btn").addEventListener("click", () => dialog.close("cancel"));
  el("cancel-host-btn").addEventListener("click", () => dialog.close("cancel"));
  el("delete-host-btn").addEventListener("click", async () => {
    const targetId = state.editingHostId;
    dialog.close("delete");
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

  dialog.addEventListener("close", () => {
    dialog.returnValue = "";
  });

  el("add-host-btn").addEventListener("click", () => openHostModal());
  el("probe-all-btn").addEventListener("click", () => probeTargets());

  el<HTMLInputElement>("global-ro-toggle").addEventListener("change", async (e) => {
    const checked = (e.currentTarget as HTMLInputElement).checked;
    await callAction({ action: "set_global_readonly", readOnly: checked });
  });

  el("tab-hosts").addEventListener("click", () => {
    state.activeTab = "hosts";
    renderAll();
  });
  el("tab-audit").addEventListener("click", () => {
    state.activeTab = "audit";
    renderAll();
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
    el("subtitle-text").textContent = `已将 ${ids.length} 台主机上下文附加到下一条对话消息`;
  });

  el("compare-chat-btn").addEventListener("click", async () => {
    if (!state.canMessage) return;
    const ids = Array.from(state.selectedHosts);
    if (ids.length === 0) return;
    await app.sendMessage({
      role: "user",
      content: [
        {
          type: "text",
          text: `请对以下选中的远程 Linux 服务器进行健康对比巡检与异常排查：${ids.join(", ")}`
        }
      ]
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
        content: [
          {
            type: "text",
            text: `请帮我深入巡检并诊断远程服务器 ${diagBtn.dataset.id} 的系统负载、资源瓶颈、服务运行状态与近期错误日志。`
          }
        ]
      });
    }
  });
}

// Register MCP App lifecycle handlers BEFORE connecting so no initial notifications are missed
app.ontoolinput = () => {
  el("subtitle-text").textContent = "正在加载远程服务器资产与状态...";
};

app.ontoolresult = (result) => {
  el("subtitle-text").textContent = "零侵入 OpenSSH 多机运维与安全护栏";
  if (result?.structuredContent) {
    applyPayload(result.structuredContent);
  }
};

app.onhostcontextchanged = (ctx) => {
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
};

async function bootstrap() {
  wireEvents();
  await app.connect();

  const ctx = app.getHostContext();
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);

  const caps = app.getHostCapabilities();
  state.canMessage = Boolean(caps?.message);
  state.canUpdateContext = Boolean(caps?.updateModelContext);

  renderAll();

  // If opened from global sidebar or aux_pane "+" menu before structuredContent arrives, pull initial state
  if (state.payload.hosts.length === 0) {
    await callAction({ action: "refresh_state" });
  }
}

bootstrap().catch((err) => {
  el("subtitle-text").textContent = `UI 初始化异常: ${err instanceof Error ? err.message : String(err)}`;
});
