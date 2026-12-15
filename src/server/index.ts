#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  registerAppResource,
  registerAppTool,
  RESOURCE_MIME_TYPE
} from "@modelcontextprotocol/ext-apps/server";
import { z } from "zod";
import { createUnifiedDiff, sha256Hex } from "../shared/diff.js";
import { normalizeLocale, type SupportedLocale } from "../shared/i18n.js";
import { redactSecrets } from "../shared/redact.js";
import { classifyCommand, classifyRemoteWritePath } from "../shared/safety.js";
import { AuditLogger } from "./audit.js";
import { listHostCronAndTimers, mutateUserCronEntry } from "./cron-manager.js";
import {
  analyzeHostDiskUsage,
  cleanHostDiskCategories,
  type CleanupCategoryId
} from "./disk-cleaner.js";
import {
  downloadRemoteFileBytes,
  downloadRemoteFileToLocal,
  listRemoteDirectory,
  previewRemoteFileEditDiff,
  readRemoteFileForEdit,
  saveRemoteEditedFile
} from "./files.js";
import {
  generateExportableFleetReport,
  inspectHostFirewall
} from "./firewall-report.js";
import { MetricsHistoryManager } from "./history.js";
import {
  controlTargetLifecycle,
  fetchTargetLogs,
  inspectHostDeep,
  type LifecycleOperation,
  type LifecycleTargetType
} from "./inspector.js";
import { InventoryManager, type FleetHost } from "./inventory.js";
import {
  killRemoteBackgroundJob,
  listRemoteBackgroundJobs,
  queryRemoteBackgroundJob,
  startRemoteBackgroundJob
} from "./jobs.js";
import {
  diagnoseHostSshConnection,
  generateFleetOpsSshKey,
  inspectLocalSshSetup
} from "./onboarding.js";
import { runSecurityAuditOnHost, type HostSecurityAuditReport } from "./security-audit.js";
import { generateSnippetFromDescription, SnippetManager } from "./snippets.js";
import {
  discoverDomainsFromHost,
  normalizeDomainInput,
  probeSslEndpoint,
  SslRadarManager,
  type SslProbeResult
} from "./ssl-radar.js";
import {
  atomicDeployRemoteFile,
  execOnHost,
  probeHostTelemetry,
  readRemoteFile,
  rollbackRemoteFile,
  runAcrossHosts,
  transferFileScp,
  writeRemoteFile,
  type HostTelemetry
} from "./ssh.js";
import { TunnelManager } from "./tunnels.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PLUGIN_ROOT = process.env.PLUGIN_ROOT || path.resolve(__dirname, "..");

function parseCliArgs(argv: string[]): { dataDir: string; sshConfigPath?: string } {
  let dataDir =
    process.env.PLUGIN_DATA ||
    path.join(os.homedir(), ".gemini", "antigravity", "plugin-data", "fleet-ops");
  let sshConfigPath = process.env.FLEET_OPS_SSH_CONFIG;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--data-dir" && argv[i + 1]) {
      dataDir = argv[++i];
    } else if (arg.startsWith("--data-dir=")) {
      dataDir = arg.slice("--data-dir=".length);
    } else if (arg === "--ssh-config" && argv[i + 1]) {
      sshConfigPath = argv[++i];
    } else if (arg.startsWith("--ssh-config=")) {
      sshConfigPath = arg.slice("--ssh-config=".length);
    }
  }

  return { dataDir, sshConfigPath };
}

const { dataDir, sshConfigPath } = parseCliArgs(process.argv.slice(2));
const inventory = new InventoryManager(dataDir, sshConfigPath);
const audit = new AuditLogger(dataDir);
const history = new MetricsHistoryManager(dataDir);
const tunnelMgr = new TunnelManager();
const snippetMgr = new SnippetManager(dataDir);
const sslMgr = new SslRadarManager(dataDir);
const telemetryCache = new Map<string, HostTelemetry>();
const sslResultsCache = new Map<string, SslProbeResult>();

const DASHBOARD_URI = "ui://fleet-ops/dashboard.html";

function tr(locale: SupportedLocale, en: string, zh: string, ja?: string): string {
  if (locale === "zh-CN") return zh;
  if (locale === "ja") return ja ?? en;
  return en;
}

function scrub(text: string): string {
  return redactSecrets(text, inventory.getRedactSecrets()).text;
}

function loadDashboardHtml(): string {
  const customHtmlPath = process.env.FLEET_OPS_APP_HTML;
  const candidatePaths = [
    ...(customHtmlPath ? [customHtmlPath] : []),
    path.join(__dirname, "dashboard.html"),
    path.join(PLUGIN_ROOT, "dist", "dashboard.html")
  ];
  for (const p of candidatePaths) {
    if (fs.existsSync(p)) {
      return fs.readFileSync(p, "utf8");
    }
  }
  return "<!doctype html><html><body><p>Fleet Ops UI bundle not found. Run npm run build.</p></body></html>";
}

function buildDashboardPayload(hosts: FleetHost[], extra?: Record<string, unknown>) {
  const telemetry: Record<string, HostTelemetry> = {};
  for (const h of hosts) {
    const cached = telemetryCache.get(h.id);
    if (cached) telemetry[h.id] = cached;
  }

  const probedList = Object.values(telemetry);
  const onlineCount = probedList.filter((t) => t.reachable).length;
  const offlineCount = probedList.filter((t) => !t.reachable).length;
  const readOnlyCount = hosts.filter((h) => h.readOnly).length;
  const tunnels = tunnelMgr.list();

  return {
    generatedAt: new Date().toISOString(),
    locale: inventory.getLocale(),
    globalReadOnly: inventory.getGlobalReadOnly(),
    redactSecrets: inventory.getRedactSecrets(),
    thresholds: inventory.getThresholds(),
    hosts,
    telemetry,
    history: history.getAllSeries(hosts.map((h) => h.id)),
    tunnels,
    snippets: snippetMgr.listSnippets(),
    sslEndpoints: sslMgr.listEndpoints(),
    sslResults: Object.fromEntries(sslResultsCache),
    recentAudit: audit.queryRecent(35),
    summary: {
      totalHosts: hosts.length,
      probedHosts: probedList.length,
      onlineCount,
      offlineCount,
      readOnlyCount,
      activeTunnels: tunnels.filter((tun) => tun.status === "active").length
    },
    ...(extra ?? {})
  };
}

function formatTelemetryMarkdown(
  hosts: FleetHost[],
  telemetryMap: Map<string, HostTelemetry>,
  locale: SupportedLocale
): string {
  if (hosts.length === 0) {
    return tr(
      locale,
      [
        "No remote Linux servers discovered yet.",
        "- Fleet Ops automatically discovers non-wildcard host aliases from `~/.ssh/config`.",
        "- You can also click **+ Add Host** in the Fleet Ops dashboard or call `fleet_manage_host` to register hosts and role tags (`web`, `db`, `gateway`)."
      ].join("\n"),
      [
        "当前尚未发现任何远程 Linux 主机。",
        "- 插件会自动读取 `~/.ssh/config` 中的非通配主机别名；",
        "- 你也可以在 Fleet Ops 仪表盘点击 **+ 添加主机**，或调用 `fleet_manage_host` 添加主机与角色标签（如 `web`、`db`、`gateway`）。"
      ].join("\n")
    );
  }

  const globalRo = inventory.getGlobalReadOnly();
  const redactOn = inventory.getRedactSecrets();
  const lines: string[] = [
    tr(
      locale,
      `### Fleet Ops Status Overview (${hosts.length} host${hosts.length === 1 ? "" : "s"}, Global Read-Only: ${globalRo ? "ON" : "OFF"}, Secret Redaction: ${redactOn ? "ON" : "OFF"})`,
      `### Fleet Ops 集群状态概览（共 ${hosts.length} 台主机，全局只读：${globalRo ? "开启" : "关闭"}，凭据脱敏：${redactOn ? "开启" : "关闭"}）`
    ),
    "",
    tr(
      locale,
      "| Host ID | Address | Tags | Mode | Status / Latency | OS / Init | CPU (Load 1m) | Memory | Root Disk `/` | Uptime |",
      "| 主机 ID | 地址 | 标签 | 模式 | 状态 / 延迟 | 系统 / Init | CPU (Load 1m) | 内存 | 根分区 `/` | 运行时间 |"
    ),
    "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |"
  ];

  for (const h of hosts) {
    const t = telemetryMap.get(h.id);
    const mode =
      globalRo || h.readOnly
        ? tr(locale, "🔒 Read-Only", "🔒 只读")
        : tr(locale, "🔓 Guarded", "🔓 分级护栏");
    const tags = h.tags.join(", ") || "-";
    if (!t) {
      lines.push(
        `| \`${h.id}\` | \`${h.user ? `${h.user}@` : ""}${h.hostname}:${h.port}\` | ${tags} | ${mode} | ${tr(locale, "⏳ Not probed", "⏳ 未探测")} | - | - | - | - | - |`
      );
      continue;
    }
    if (!t.reachable) {
      const shortErr = (t.error ?? "Connection failed")
        .replace(/\|/g, "\\|")
        .split("\n")[0]
        .slice(0, 60);
      lines.push(
        `| \`${h.id}\` | \`${h.hostname}:${h.port}\` | ${tags} | ${mode} | 🔴 ${tr(locale, "Offline", "离线")} (${shortErr}) | - | - | - | - | - |`
      );
      continue;
    }
    const osInit = `${t.osPrettyName ?? "Linux"} (${t.initSystem ?? "?"}${t.libc === "musl" ? "/musl" : ""})`;
    const cpuCell =
      t.cpuPercent !== undefined
        ? `${t.cpuPercent}% (${t.load1 ?? "-"})`
        : `Load ${t.load1 ?? "-"}`;
    const memCell =
      t.memPercent !== undefined
        ? `${t.memPercent}% (${t.memUsedMb}/${t.memTotalMb} MB)`
        : "-";
    const diskCell =
      t.diskPercent !== undefined
        ? `${t.diskPercent}% (${t.diskUsedGb}/${t.diskTotalGb} GB)`
        : "-";
    lines.push(
      `| \`${h.id}\` | \`${h.hostname}:${h.port}\` | ${tags} | ${mode} | 🟢 ${t.latencyMs}ms | ${osInit} | ${cpuCell} | ${memCell} | ${diskCell} | ${t.uptimeHuman ?? "-"} |`
    );
  }

  return lines.join("\n");
}

function checkWriteAllowed(hosts: FleetHost[], locale: SupportedLocale): { ok: boolean; errorText?: string } {
  if (inventory.getGlobalReadOnly()) {
    return {
      ok: false,
      errorText: tr(
        locale,
        "🔒 [Global Read-Only Lock Active] All state-changing remote operations are currently locked. Unlock Global Read-Only in the Fleet Ops dashboard or via `fleet_manage_host` first.",
        "🔒 [全局只读保护已开启] 当前已锁定所有远程状态变更与写入操作，请先在仪表盘或通过 `fleet_manage_host` 解除全局只读。"
      )
    };
  }
  const locked = hosts.filter((h) => h.readOnly);
  if (locked.length > 0) {
    return {
      ok: false,
      errorText: tr(
        locale,
        `🔒 [Host Read-Only Lock Blocked] Target host(s) locked in Read-Only mode: ${locked.map((h) => `\`${h.id}\``).join(", ")}.`,
        `🔒 [单机只读保护拦截] 以下目标主机处于只读锁定状态：${locked.map((h) => `\`${h.id}\``).join(", ")}。`
      )
    };
  }
  return { ok: true };
}

const server = new McpServer({
  name: "fleet-ops",
  version: "1.2.0"
});

// 1. Register MCP App UI HTML Resource
registerAppResource(
  server,
  "Fleet Ops Dashboard",
  DASHBOARD_URI,
  {
    mimeType: RESOURCE_MIME_TYPE,
    description:
      "Interactive multi-host Linux server telemetry, sparklines, container/service inspector, SSH tunnels, and safety audit dashboard.",
    _meta: {
      ui: {
        prefersBorder: false
      }
    }
  },
  async () => ({
    contents: [
      {
        uri: DASHBOARD_URI,
        mimeType: RESOURCE_MIME_TYPE,
        text: loadDashboardHtml(),
        _meta: {
          ui: {
            prefersBorder: false
          }
        }
      }
    ]
  })
);

// 2. Register UI Entrypoint Tool (`fleet_dashboard`)
registerAppTool(
  server,
  "fleet_dashboard",
  {
    title: "Fleet Ops",
    description:
      "Open the interactive Fleet Ops multi-host Linux server dashboard (CPU/RAM/Disk sparklines, Docker/systemd inspector, SSH tunnel manager, read-only locks, secret redaction, and audit logs). Every argument is optional.",
    inputSchema: {
      targets: z
        .array(z.string())
        .optional()
        .describe("Optional host IDs or tag:<name> selectors to focus on."),
      tag: z.string().optional().describe("Optional role tag filter such as web, db, gateway, prod."),
      group: z.string().optional().describe("Optional host group filter."),
      probe: z
        .boolean()
        .optional()
        .describe(
          "Set true to actively probe SSH telemetry before rendering. Defaults to true when <= 8 hosts are matched, false when launched empty with large fleets."
        ),
      timeoutSec: z
        .number()
        .min(2)
        .max(30)
        .optional()
        .describe("Per-host SSH probe timeout in seconds (default 8).")
    },
    _meta: {
      ui: {
        resourceUri: DASHBOARD_URI,
        visibility: ["model", "app"]
      },
      "com.google.antigravity/ui": {
        entrypoints: [
          { type: "aux_pane", title: "Fleet Ops" },
          { type: "global", title: "Fleet Ops" }
        ]
      }
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const matched = inventory.resolveTargets({
      targets: args?.targets,
      tag: args?.tag,
      group: args?.group
    });
    const allHosts = inventory.listHosts();
    const shouldProbe =
      args?.probe !== undefined
        ? args.probe
        : matched.length > 0 &&
          matched.length <= 8 &&
          Boolean(args?.targets || args?.tag || args?.group);

    if (shouldProbe && matched.length > 0) {
      const timeoutMs = (args?.timeoutSec ?? 8) * 1000;
      const started = Date.now();
      const probed = await runAcrossHosts(matched, 8, (h) =>
        probeHostTelemetry(h, {
          timeoutMs,
          connectTimeoutSec: Math.min(6, args?.timeoutSec ?? 6)
        })
      );
      for (const item of probed) {
        telemetryCache.set(item.hostId, item);
      }
      history.recordBatch(probed);
      audit.record({
        action: "fleet_probe",
        targets: matched.map((h) => h.id),
        detail: `Dashboard telemetry probe (${matched.length} hosts)`,
        safetyTier: "SAFE_READ",
        status: "executed",
        durationMs: Date.now() - started
      });
    }

    const payload = buildDashboardPayload(allHosts, {
      activeFilterTag: args?.tag ?? null,
      activeTargets: args?.targets ?? null
    });
    return {
      content: [
        {
          type: "text",
          text: formatTelemetryMarkdown(
            matched.length > 0 ? matched : allHosts,
            telemetryCache,
            locale
          )
        }
      ],
      structuredContent: payload
    };
  }
);

// 3. App-only interactive action handler for the Dashboard UI
registerAppTool(
  server,
  "fleet_app_action",
  {
    title: "Fleet Ops UI Action",
    description: "Internal interactive RPC endpoint for the Fleet Ops MCP App view.",
    inputSchema: {
      action: z.enum([
        "refresh_state",
        "probe_hosts",
        "upsert_host",
        "remove_host",
        "toggle_host_readonly",
        "set_global_readonly",
        "set_redact_secrets",
        "set_locale",
        "set_thresholds",
        "create_tunnel",
        "close_tunnel",
        "inspect_host",
        "security_audit",
        "file_list",
        "file_read",
        "file_diff",
        "file_save",
        "file_download",
        "file_download_local",
        "snippet_generate",
        "snippet_save",
        "snippet_delete",
        "snippet_run",
        "disk_analyze",
        "disk_clean",
        "ssl_discover",
        "ssl_add",
        "ssl_remove",
        "ssl_probe",
        "target_logs",
        "target_control",
        "ssh_doctor_local",
        "ssh_doctor_keygen",
        "ssh_doctor_diagnose",
        "cron_list",
        "cron_upsert",
        "cron_remove",
        "firewall_inspect",
        "export_report"
      ]),
      targets: z.array(z.string()).optional(),
      remotePath: z.string().optional(),
      content: z.string().optional(),
      snippet: z
        .object({
          id: z.string().optional(),
          title: z.string(),
          description: z.string().optional(),
          command: z.string(),
          category: z.enum(["system", "network", "docker", "logs", "custom"]).optional(),
          defaultTag: z.string().optional()
        })
        .optional(),
      snippetId: z.string().optional(),
      prompt: z.string().optional(),
      diskCategories: z
        .array(z.enum(["docker_unused", "journal_logs", "pkg_cache", "rotated_logs"]))
        .optional(),
      domains: z.array(z.string()).optional(),
      targetType: z.enum(["container", "service"]).optional(),
      targetName: z.string().optional(),
      lifecycleOp: z.enum(["restart", "start", "stop", "reload"]).optional(),
      tailLines: z.number().int().optional(),
      cronJob: z
        .object({
          idTag: z.string(),
          schedule: z.string().optional(),
          command: z.string().optional()
        })
        .optional(),
      reportFormat: z.enum(["markdown", "html"]).optional(),
      sampleTarget: z
        .object({
          alias: z.string().optional(),
          hostname: z.string().optional(),
          user: z.string().optional(),
          port: z.number().int().optional()
        })
        .optional(),
      host: z
        .object({
          id: z.string(),
          hostname: z.string().optional(),
          user: z.string().optional(),
          port: z.number().optional(),
          identityFile: z.string().optional(),
          jumpHost: z.string().optional(),
          tags: z.array(z.string()).optional(),
          group: z.string().optional(),
          readOnly: z.boolean().optional(),
          notes: z.string().optional()
        })
        .optional(),
      hostId: z.string().optional(),
      readOnly: z.boolean().optional(),
      redactSecrets: z.boolean().optional(),
      locale: z.enum(["en", "zh-CN", "ja"]).optional(),
      thresholds: z
        .object({
          cpuWarn: z.number().optional(),
          cpuCrit: z.number().optional(),
          memWarn: z.number().optional(),
          memCrit: z.number().optional(),
          diskWarn: z.number().optional(),
          diskCrit: z.number().optional()
        })
        .optional(),
      tunnel: z
        .object({
          hostId: z.string(),
          localPort: z.number().int(),
          remoteHost: z.string().optional(),
          remotePort: z.number().int(),
          label: z.string().optional(),
          ttlMinutes: z.number().int().optional()
        })
        .optional(),
      tunnelId: z.string().optional()
    },
    _meta: {
      ui: {
        resourceUri: DASHBOARD_URI,
        visibility: ["app"]
      }
    }
  },
  async (args) => {
    const extra: Record<string, unknown> = {};

    if (args.action === "set_locale" && args.locale) {
      inventory.setLocale(normalizeLocale(args.locale));
    } else if (args.action === "set_redact_secrets" && typeof args.redactSecrets === "boolean") {
      inventory.setRedactSecrets(args.redactSecrets);
      audit.record({
        action: "policy_change",
        targets: ["*"],
        detail: `Set redactSecrets=${args.redactSecrets}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (args.action === "set_thresholds" && args.thresholds) {
      inventory.setThresholds(args.thresholds);
    } else if (args.action === "upsert_host" && args.host) {
      const saved = inventory.upsertHost(args.host);
      audit.record({
        action: "policy_change",
        targets: [saved.id],
        detail: `Upserted host ${saved.id} (${saved.hostname}:${saved.port}, readOnly=${saved.readOnly})`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (args.action === "remove_host" && args.hostId) {
      inventory.removeHost(args.hostId);
      telemetryCache.delete(args.hostId);
      audit.record({
        action: "policy_change",
        targets: [args.hostId],
        detail: `Removed custom host overlay ${args.hostId}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (
      args.action === "toggle_host_readonly" &&
      args.hostId &&
      typeof args.readOnly === "boolean"
    ) {
      inventory.setHostReadOnly(args.hostId, args.readOnly);
      audit.record({
        action: "policy_change",
        targets: [args.hostId],
        detail: `Set host ${args.hostId} readOnly=${args.readOnly}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (args.action === "set_global_readonly" && typeof args.readOnly === "boolean") {
      inventory.setGlobalReadOnly(args.readOnly);
      audit.record({
        action: "policy_change",
        targets: ["*"],
        detail: `Set globalReadOnly=${args.readOnly}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (args.action === "probe_hosts") {
      const targets = inventory.resolveTargets({ targets: args.targets });
      const started = Date.now();
      const probed = await runAcrossHosts(targets, 8, (h) =>
        probeHostTelemetry(h, { timeoutMs: 10_000, connectTimeoutSec: 5 })
      );
      for (const item of probed) {
        telemetryCache.set(item.hostId, item);
      }
      history.recordBatch(probed);
      audit.record({
        action: "fleet_probe",
        targets: targets.map((h) => h.id),
        detail: `UI triggered live probe (${targets.length} hosts)`,
        safetyTier: "SAFE_READ",
        status: "executed",
        durationMs: Date.now() - started
      });
    } else if (args.action === "create_tunnel" && args.tunnel) {
      const host = inventory.listHosts().find((h) => h.id === args.tunnel!.hostId);
      if (!host) {
        throw new Error(`Host "${args.tunnel.hostId}" not found.`);
      }
      const created = await tunnelMgr.create({
        host,
        localPort: args.tunnel.localPort,
        remoteHost: args.tunnel.remoteHost,
        remotePort: args.tunnel.remotePort,
        label: args.tunnel.label,
        ttlMinutes: args.tunnel.ttlMinutes
      });
      audit.record({
        action: "tunnel",
        targets: [host.id],
        detail: `Created SSH tunnel 127.0.0.1:${created.localPort} -> ${created.remoteHost}:${created.remotePort}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (args.action === "close_tunnel" && args.tunnelId) {
      tunnelMgr.close(args.tunnelId);
      audit.record({
        action: "tunnel",
        targets: ["*"],
        detail: `Closed SSH tunnel ${args.tunnelId}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (args.action === "inspect_host" && args.hostId) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        const started = Date.now();
        const inspection = await inspectHostDeep(host);
        extra.hostInspection = inspection;
        audit.record({
          action: "host_inspect",
          targets: [host.id],
          detail: `Deep container/service/port inspection`,
          safetyTier: "SAFE_READ",
          status: inspection.ok ? "executed" : "failed",
          durationMs: Date.now() - started
        });
      }
    } else if (args.action === "security_audit" && args.hostId) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        const started = Date.now();
        const secReport = await runSecurityAuditOnHost(host);
        extra.securityReport = secReport;
        audit.record({
          action: "security_audit",
          targets: [host.id],
          detail: `Security baseline audit (score=${secReport.score})`,
          safetyTier: "SAFE_READ",
          status: secReport.ok ? "executed" : "failed",
          durationMs: Date.now() - started
        });
      }
    } else if (args.action === "file_list" && args.hostId) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        const listing = await listRemoteDirectory(host, args.remotePath || "/etc");
        extra.fileListing = listing;
        audit.record({
          action: "file_explorer",
          targets: [host.id],
          detail: `List directory ${listing.dirPath}`,
          safetyTier: "SAFE_READ",
          status: listing.ok ? "executed" : "failed"
        });
      }
    } else if (args.action === "file_read" && args.hostId && args.remotePath) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        const payloadFile = await readRemoteFileForEdit(host, args.remotePath, false);
        extra.fileRead = payloadFile;
        audit.record({
          action: "file_explorer",
          targets: [host.id],
          detail: `Open file ${payloadFile.filePath}`,
          safetyTier: "SAFE_READ",
          status: payloadFile.ok ? "executed" : "failed"
        });
      }
    } else if (
      args.action === "file_diff" &&
      args.hostId &&
      args.remotePath &&
      typeof args.content === "string"
    ) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        extra.fileDiff = await previewRemoteFileEditDiff(
          host,
          args.remotePath,
          args.content,
          inventory.getRedactSecrets()
        );
      }
    } else if (
      args.action === "file_save" &&
      args.hostId &&
      args.remotePath &&
      typeof args.content === "string"
    ) {
      const locale = inventory.getLocale();
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (!host) throw new Error(`Host "${args.hostId}" not found.`);
      const pathVerdict = classifyRemoteWritePath(args.remotePath, locale);
      if (pathVerdict.tier === "CRITICAL_BLOCKED") {
        audit.record({
          action: "file_explorer",
          targets: [host.id],
          detail: `Blocked file write ${args.remotePath}`,
          safetyTier: "CRITICAL_BLOCKED",
          status: "blocked",
          reason: pathVerdict.reason
        });
        throw new Error(pathVerdict.reason);
      }
      const writeCheck = checkWriteAllowed([host], locale);
      if (!writeCheck.ok) {
        throw new Error(writeCheck.errorText);
      }
      const saveRes = await saveRemoteEditedFile(host, args.remotePath, args.content);
      audit.record({
        action: "file_explorer",
        targets: [host.id],
        detail: `Saved file ${args.remotePath} (with .fleetops.bak)`,
        safetyTier: "MUTATING_CONFIRM",
        status: saveRes.ok ? "executed" : "failed"
      });
      if (!saveRes.ok) {
        throw new Error(saveRes.stderr || `Failed to save ${args.remotePath}`);
      }
      extra.fileSaved = { hostId: host.id, filePath: args.remotePath };
    } else if (args.action === "file_download" && args.hostId && args.remotePath) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        const dlRes = await downloadRemoteFileBytes(host, args.remotePath);
        extra.fileDownload = dlRes;
        audit.record({
          action: "file_explorer",
          targets: [host.id],
          detail: `Download file ${dlRes.filePath} (${dlRes.sizeBytes ?? 0} B)`,
          safetyTier: "SAFE_READ",
          status: dlRes.ok ? "executed" : "failed",
          reason: dlRes.error
        });
      }
    } else if (args.action === "file_download_local" && args.hostId && args.remotePath) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        const localRes = await downloadRemoteFileToLocal(host, args.remotePath);
        extra.fileDownloadLocal = localRes;
        audit.record({
          action: "file_explorer",
          targets: [host.id],
          detail: `Download file ${localRes.remotePath} -> ${localRes.localPath} (${localRes.sizeBytes ?? 0} B)`,
          safetyTier: "SAFE_READ",
          status: localRes.ok ? "executed" : "failed",
          reason: localRes.error
        });
      }
    } else if (args.action === "snippet_generate" && typeof args.prompt === "string") {
      extra.generatedSnippet = generateSnippetFromDescription(args.prompt, inventory.getLocale());
    } else if (args.action === "snippet_save" && args.snippet) {
      const saved = snippetMgr.saveCustomSnippet(args.snippet);
      extra.savedSnippet = saved;
      audit.record({
        action: "policy_change",
        targets: ["*"],
        detail: `Saved custom snippet "${saved.title}" (${saved.id})`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (args.action === "snippet_delete" && args.snippetId) {
      snippetMgr.deleteCustomSnippet(args.snippetId);
      audit.record({
        action: "policy_change",
        targets: ["*"],
        detail: `Deleted custom snippet ${args.snippetId}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (args.action === "snippet_run" && args.snippetId) {
      const locale = inventory.getLocale();
      const snip = snippetMgr.getSnippet(args.snippetId);
      if (!snip) throw new Error(`Snippet "${args.snippetId}" not found.`);
      const verdict = classifyCommand(snip.command, locale);
      if (verdict.tier === "CRITICAL_BLOCKED") {
        throw new Error(verdict.reason);
      }
      const matched = inventory.resolveTargets({ targets: args.targets });
      if (verdict.tier === "MUTATING_CONFIRM") {
        const writeCheck = checkWriteAllowed(matched, locale);
        if (!writeCheck.ok) throw new Error(writeCheck.errorText);
      }
      const started = Date.now();
      const runs = await runAcrossHosts(matched, 6, (h) =>
        execOnHost(h, snip.command, { timeoutMs: 25_000 })
      );
      extra.snippetRunResult = {
        snippetId: snip.id,
        title: snip.title,
        command: snip.command,
        results: runs.map((r) => ({
          hostId: r.hostId,
          ok: r.ok,
          exitCode: r.exitCode,
          durationMs: r.durationMs,
          output: scrub(((r.stdout || "") + (r.stderr ? `\n${r.stderr}` : "")).trim())
        }))
      };
      audit.record({
        action: "snippet_run",
        targets: matched.map((h) => h.id),
        detail: `Snippet "${snip.title}": ${scrub(snip.command)}`,
        safetyTier: verdict.tier,
        status: "executed",
        durationMs: Date.now() - started
      });
    } else if (args.action === "disk_analyze" && args.hostId) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        const analysis = await analyzeHostDiskUsage(host);
        extra.diskAnalysis = analysis;
        audit.record({
          action: "disk_cleanup",
          targets: [host.id],
          detail: `Disk reclaimable scan (est ${analysis.totalEstimatedReclaimableMb} MB)`,
          safetyTier: "SAFE_READ",
          status: analysis.ok ? "executed" : "failed"
        });
      }
    } else if (
      args.action === "disk_clean" &&
      args.hostId &&
      args.diskCategories &&
      args.diskCategories.length > 0
    ) {
      const locale = inventory.getLocale();
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (!host) throw new Error(`Host "${args.hostId}" not found.`);
      const writeCheck = checkWriteAllowed([host], locale);
      if (!writeCheck.ok) throw new Error(writeCheck.errorText);
      const cleanRes = await cleanHostDiskCategories(
        host,
        args.diskCategories as CleanupCategoryId[]
      );
      extra.diskCleanupResult = cleanRes;
      extra.diskAnalysis = await analyzeHostDiskUsage(host);
      audit.record({
        action: "disk_cleanup",
        targets: [host.id],
        detail: `Cleaned [${cleanRes.categoriesCleaned.join(", ")}] -> freed ${cleanRes.freedMb} MB`,
        safetyTier: "MUTATING_CONFIRM",
        status: cleanRes.ok ? "executed" : "failed"
      });
    } else if (args.action === "ssl_discover") {
      const targets = args.hostId
        ? inventory.listHosts().filter((h) => h.id === args.hostId)
        : inventory.listHosts();
      const discoveredAll: string[] = [];
      for (const h of targets.slice(0, 8)) {
        const d = await discoverDomainsFromHost(h);
        if (d.ok && d.domains.length > 0) {
          sslMgr.addEndpoints(
            d.domains.map((dom) => ({
              domainOrUrl: dom,
              viaHostId: h.id,
              source: "discovered" as const
            }))
          );
          discoveredAll.push(...d.domains);
        }
      }
      extra.sslDiscovered = Array.from(new Set(discoveredAll));
      audit.record({
        action: "ssl_radar",
        targets: targets.map((h) => h.id),
        detail: `Auto-discovered ${discoveredAll.length} domain(s) from web configs`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (args.action === "ssl_add" && args.domains) {
      sslMgr.addEndpoints(
        args.domains.map((d) => ({
          domainOrUrl: d,
          viaHostId: args.hostId,
          source: "manual" as const
        }))
      );
    } else if (args.action === "ssl_remove" && args.domains) {
      for (const d of args.domains) sslMgr.removeEndpoint(d);
      for (const d of args.domains) sslResultsCache.delete(d);
    } else if (args.action === "ssl_probe") {
      const endpoints = sslMgr.listEndpoints();
      const hostsMap = new Map(inventory.listHosts().map((h) => [h.id, h]));
      const fallbackHost = inventory.listHosts()[0];
      for (const ep of endpoints) {
        const via = ep.viaHostId ? hostsMap.get(ep.viaHostId) : undefined;
        const r = await probeSslEndpoint(
          { domain: ep.domain, port: ep.port, path: ep.path },
          { viaHost: via, fallbackHost }
        );
        sslResultsCache.set(ep.id, r);
      }
      audit.record({
        action: "ssl_radar",
        targets: endpoints.map((e) => e.domain),
        detail: `Probed ${endpoints.length} SSL endpoint(s)`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (
      args.action === "target_logs" &&
      args.hostId &&
      args.targetType &&
      args.targetName
    ) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        extra.targetLogs = await fetchTargetLogs(
          host,
          args.targetType as LifecycleTargetType,
          args.targetName,
          args.tailLines ?? 120,
          inventory.getRedactSecrets()
        );
      }
    } else if (
      args.action === "target_control" &&
      args.hostId &&
      args.targetType &&
      args.targetName &&
      args.lifecycleOp
    ) {
      const locale = inventory.getLocale();
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (!host) throw new Error(`Host "${args.hostId}" not found.`);
      const writeCheck = checkWriteAllowed([host], locale);
      if (!writeCheck.ok) throw new Error(writeCheck.errorText);
      const ctrlRes = await controlTargetLifecycle(
        host,
        args.targetType as LifecycleTargetType,
        args.targetName,
        args.lifecycleOp as LifecycleOperation
      );
      audit.record({
        action: "lifecycle_control",
        targets: [host.id],
        detail: `${args.lifecycleOp} ${args.targetType} ${args.targetName}`,
        safetyTier: "MUTATING_CONFIRM",
        status: ctrlRes.ok ? "executed" : "failed",
        reason: ctrlRes.error
      });
      if (!ctrlRes.ok) throw new Error(ctrlRes.error || "Operation failed");
      extra.targetControlResult = ctrlRes;
      extra.hostInspection = await inspectHostDeep(host);
    } else if (args.action === "ssh_doctor_local") {
      extra.sshDoctorLocal = await inspectLocalSshSetup(args.sampleTarget);
    } else if (args.action === "ssh_doctor_keygen") {
      extra.sshDoctorKeygen = await generateFleetOpsSshKey();
      extra.sshDoctorLocal = await inspectLocalSshSetup(args.sampleTarget);
      audit.record({
        action: "ssh_doctor",
        targets: ["local"],
        detail: "Ensured local Ed25519 Fleet Ops SSH keypair",
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    } else if (args.action === "ssh_doctor_diagnose" && args.hostId) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        const diag = await diagnoseHostSshConnection(host);
        extra.sshDoctorDiagnosis = diag;
        audit.record({
          action: "ssh_doctor",
          targets: [host.id],
          detail: `SSH connection doctor: ${diag.category}`,
          safetyTier: "SAFE_READ",
          status: diag.ok ? "executed" : "failed"
        });
      }
    } else if (args.action === "cron_list" && args.hostId) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        extra.cronReport = await listHostCronAndTimers(host, inventory.getLocale());
      }
    } else if (args.action === "cron_upsert" && args.hostId && args.cronJob) {
      const locale = inventory.getLocale();
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (!host) throw new Error(`Host "${args.hostId}" not found.`);
      const writeCheck = checkWriteAllowed([host], locale);
      if (!writeCheck.ok) throw new Error(writeCheck.errorText);
      const mut = await mutateUserCronEntry(host, {
        mode: "apply",
        op: "upsert",
        idTag: args.cronJob.idTag,
        schedule: args.cronJob.schedule || "0 * * * *",
        command: args.cronJob.command || ""
      });
      if (!mut.ok) throw new Error(mut.error || "Failed to update crontab");
      audit.record({
        action: "cron_manage",
        targets: [host.id],
        detail: `Upserted cron [${args.cronJob.idTag}]: ${args.cronJob.schedule} ${scrub(args.cronJob.command || "")}`,
        safetyTier: "MUTATING_CONFIRM",
        status: "executed"
      });
      extra.cronReport = await listHostCronAndTimers(host, locale);
    } else if (args.action === "cron_remove" && args.hostId && args.cronJob?.idTag) {
      const locale = inventory.getLocale();
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (!host) throw new Error(`Host "${args.hostId}" not found.`);
      const writeCheck = checkWriteAllowed([host], locale);
      if (!writeCheck.ok) throw new Error(writeCheck.errorText);
      const mut = await mutateUserCronEntry(host, {
        mode: "apply",
        op: "remove",
        idTag: args.cronJob.idTag
      });
      if (!mut.ok) throw new Error(mut.error || "Failed to remove cron entry");
      audit.record({
        action: "cron_manage",
        targets: [host.id],
        detail: `Removed managed cron [${args.cronJob.idTag}]`,
        safetyTier: "MUTATING_CONFIRM",
        status: "executed"
      });
      extra.cronReport = await listHostCronAndTimers(host, locale);
    } else if (args.action === "firewall_inspect" && args.hostId) {
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (host) {
        const fw = await inspectHostFirewall(host);
        extra.firewallReport = fw;
        audit.record({
          action: "firewall_inspect",
          targets: [host.id],
          detail: `Inspected firewall (${fw.engine}, ${fw.rules.length} rules, ${fw.riskyRuleCount} risky)`,
          safetyTier: "SAFE_READ",
          status: fw.ok ? "executed" : "failed"
        });
      }
    } else if (args.action === "export_report") {
      const all = inventory.listHosts();
      const missing = all.filter((h) => !telemetryCache.has(h.id));
      if (missing.length > 0 && missing.length <= 8) {
        const probed = await runAcrossHosts(missing, 6, (h) =>
          probeHostTelemetry(h, { timeoutMs: 10_000, connectTimeoutSec: 5 })
        );
        for (const p of probed) telemetryCache.set(p.hostId, p);
      }
      const format = args.reportFormat ?? "markdown";
      const exported = generateExportableFleetReport({
        hosts: all,
        telemetry: all
          .map((h) => telemetryCache.get(h.id))
          .filter((v): v is HostTelemetry => Boolean(v)),
        sslResults: Array.from(sslResultsCache.values()),
        format,
        locale: inventory.getLocale()
      });
      extra.exportedReport = exported;
      audit.record({
        action: "report_export",
        targets: all.map((h) => h.id),
        detail: `Exported ${format} Fleet Health & Security Report`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
    }

    const allHosts = inventory.listHosts();
    const payload = buildDashboardPayload(allHosts, extra);
    return {
      content: [{ type: "text", text: "OK" }],
      structuredContent: payload
    };
  }
);

// 4. Model Tool: List Hosts
server.registerTool(
  "fleet_list_hosts",
  {
    title: "List Fleet Linux Hosts",
    description:
      "List all remote Linux hosts discovered from ~/.ssh/config and Fleet Ops inventory, including role tags (web, db, gateway), jump hosts, read-only locks, and active safety policies.",
    inputSchema: {
      tag: z.string().optional().describe("Filter hosts by tag (e.g., web, db, prod)."),
      group: z.string().optional().describe("Filter hosts by group name.")
    }
  },
  async (args) => {
    const hosts = inventory.resolveTargets({ tag: args.tag, group: args.group });
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              locale: inventory.getLocale(),
              globalReadOnly: inventory.getGlobalReadOnly(),
              redactSecrets: inventory.getRedactSecrets(),
              count: hosts.length,
              hosts
            },
            null,
            2
          )
        }
      ]
    };
  }
);

// 5. Model Tool: Manage Host Inventory & Safety Policies
server.registerTool(
  "fleet_manage_host",
  {
    title: "Manage Fleet Host & Safety Policy",
    description:
      "Add or update a remote Linux server in the Fleet Ops inventory (tags, group, user, port, jumpHost, identityFile, readOnly lock), remove a custom host, or toggle per-host / global read-only protection and automatic secret redaction.",
    inputSchema: {
      action: z
        .enum([
          "upsert",
          "remove",
          "set_readonly",
          "set_global_readonly",
          "set_redact_secrets"
        ])
        .describe("Management operation to perform."),
      id: z
        .string()
        .optional()
        .describe("Host alias / identifier."),
      hostname: z.string().optional().describe("IP address or DNS hostname for custom hosts."),
      user: z.string().optional().describe("SSH login username."),
      port: z.number().int().min(1).max(65535).optional().describe("SSH port (default 22)."),
      identityFile: z.string().optional().describe("Optional path to SSH private key."),
      jumpHost: z.string().optional().describe("Optional ProxyJump bastion host."),
      tags: z.array(z.string()).optional().describe("Role/environment tags such as ['web', 'prod']."),
      group: z.string().optional().describe("Logical group name."),
      readOnly: z.boolean().optional().describe("Lock host (or global fleet) into strict read-only mode."),
      redactSecrets: z.boolean().optional().describe("Enable or disable automatic secret redaction on outputs."),
      notes: z.string().optional().describe("Short operational notes for this host.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    if (args.action === "set_redact_secrets") {
      if (typeof args.redactSecrets !== "boolean") {
        return {
          isError: true,
          content: [{ type: "text", text: "Boolean parameter `redactSecrets` is required." }]
        };
      }
      inventory.setRedactSecrets(args.redactSecrets);
      audit.record({
        action: "policy_change",
        targets: ["*"],
        detail: `Set redactSecrets=${args.redactSecrets}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
      return {
        content: [
          {
            type: "text",
            text: `Automatic Secret Redaction is now ${args.redactSecrets ? "ENABLED 🛡️" : "DISABLED"}.`
          }
        ]
      };
    }

    if (args.action === "set_global_readonly") {
      if (typeof args.readOnly !== "boolean") {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: tr(
                locale,
                "Boolean parameter `readOnly` is required when setting global read-only mode.",
                "设置全局只读模式时必须提供布尔参数 readOnly。"
              )
            }
          ]
        };
      }
      const updated = inventory.setGlobalReadOnly(args.readOnly);
      audit.record({
        action: "policy_change",
        targets: ["*"],
        detail: `Set globalReadOnly=${args.readOnly}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
      return {
        content: [
          {
            type: "text",
            text: tr(
              locale,
              `Global Read-Only mode is now: ${updated.globalReadOnly ? "ON (all remote writes & mutating commands are locked)" : "OFF (tiered safety guardrails active)"}.`,
              `已将全局严格只读模式设为：${updated.globalReadOnly ? "开启 (所有写操作与变更命令已锁定)" : "关闭 (恢复智能分级护栏)"}`
            )
          }
        ]
      };
    }

    if (!args.id) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: tr(
              locale,
              `Host identifier \`id\` is required for action "${args.action}".`,
              `执行 ${args.action} 操作时必须提供主机标识 id。`
            )
          }
        ]
      };
    }

    if (args.action === "remove") {
      const res = inventory.removeHost(args.id);
      telemetryCache.delete(args.id);
      audit.record({
        action: "policy_change",
        targets: [args.id],
        detail: `Removed host overlay ${args.id}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
      return {
        content: [
          {
            type: "text",
            text: res.stillInSshConfig
              ? tr(
                  locale,
                  `Removed custom Fleet Ops overlay for "${args.id}" (host still exists in ~/.ssh/config).`,
                  `已移除主机 "${args.id}" 的自定义标签与策略覆盖（该主机仍存在于 ~/.ssh/config 中）。`
                )
              : tr(
                  locale,
                  `Removed host "${args.id}" from Fleet Ops inventory.`,
                  `已从 Fleet Ops 清单中移除主机 "${args.id}"。`
                )
          }
        ]
      };
    }

    if (args.action === "set_readonly") {
      if (typeof args.readOnly !== "boolean") {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: tr(
                locale,
                "Boolean parameter `readOnly` is required for `set_readonly`.",
                "执行 set_readonly 时必须提供布尔参数 readOnly。"
              )
            }
          ]
        };
      }
      const host = inventory.setHostReadOnly(args.id, args.readOnly);
      audit.record({
        action: "policy_change",
        targets: [host.id],
        detail: `Set host ${host.id} readOnly=${args.readOnly}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
      return {
        content: [
          {
            type: "text",
            text: tr(
              locale,
              `Read-Only lock for host "${host.id}" is now ${host.readOnly ? "ENABLED 🔒" : "DISABLED 🔓"}.`,
              `主机 "${host.id}" 只读保护已${host.readOnly ? "开启 🔒" : "解除 🔓"}。`
            )
          }
        ]
      };
    }

    const host = inventory.upsertHost({
      id: args.id,
      hostname: args.hostname,
      user: args.user,
      port: args.port,
      identityFile: args.identityFile,
      jumpHost: args.jumpHost,
      tags: args.tags,
      group: args.group,
      readOnly: args.readOnly,
      notes: args.notes
    });
    audit.record({
      action: "policy_change",
      targets: [host.id],
      detail: `Upserted host ${host.id}`,
      safetyTier: "SAFE_READ",
      status: "executed"
    });
    return {
      content: [
        {
          type: "text",
          text: `${tr(locale, "Saved host configuration:", "已保存主机配置：")}\n\`\`\`json\n${JSON.stringify(host, null, 2)}\n\`\`\``
        }
      ]
    };
  }
);

// 6. Model Tool: Probe Multi-Host Telemetry
server.registerTool(
  "fleet_probe_status",
  {
    title: "Probe Multi-Host Linux Telemetry",
    description:
      "Run an agentless POSIX /bin/sh health probe over SSH (accelerated via OpenSSH ControlMaster multiplexing) across one or multiple Linux hosts. Records samples into the local sparkline metrics history.",
    inputSchema: {
      targets: z
        .array(z.string())
        .optional()
        .describe("Host IDs, hostnames, 'all', or 'tag:<role>' selectors. Omit to probe all hosts."),
      tag: z.string().optional().describe("Optional tag filter (e.g., web, db, gateway)."),
      group: z.string().optional().describe("Optional group filter."),
      concurrency: z.number().int().min(1).max(20).optional().describe("Max parallel SSH sessions (default 8)."),
      timeoutSec: z.number().min(3).max(30).optional().describe("Per-host timeout in seconds (default 10).")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const hosts = inventory.resolveTargets({
      targets: args.targets,
      tag: args.tag,
      group: args.group
    });
    if (hosts.length === 0) {
      return {
        content: [
          {
            type: "text",
            text: tr(
              locale,
              "No matching hosts found. Check your inventory via `fleet_list_hosts` or `fleet_manage_host`.",
              "未匹配到任何目标主机，请先通过 fleet_list_hosts 或 fleet_manage_host 检查资产清单。"
            )
          }
        ]
      };
    }

    const started = Date.now();
    const results = await runAcrossHosts(hosts, args.concurrency ?? 8, (h) =>
      probeHostTelemetry(h, {
        timeoutMs: (args.timeoutSec ?? 10) * 1000,
        connectTimeoutSec: Math.min(8, args.timeoutSec ?? 8)
      })
    );

    const resultMap = new Map<string, HostTelemetry>();
    for (const r of results) {
      telemetryCache.set(r.hostId, r);
      resultMap.set(r.hostId, r);
    }
    history.recordBatch(results);

    audit.record({
      action: "fleet_probe",
      targets: hosts.map((h) => h.id),
      detail: `Probed telemetry on ${hosts.length} host(s)`,
      safetyTier: "SAFE_READ",
      status: "executed",
      durationMs: Date.now() - started
    });

    const rawLabel = tr(locale, "Raw JSON Telemetry", "原始 JSON 指标数据");
    return {
      content: [
        {
          type: "text",
          text: `${formatTelemetryMarkdown(hosts, resultMap, locale)}\n\n<details><summary>${rawLabel}</summary>\n\n\`\`\`json\n${JSON.stringify(results, null, 2)}\n\`\`\`\n</details>`
        }
      ]
    };
  }
);

// 7. Model Tool: Dry-Run Safety Classification
server.registerTool(
  "fleet_check_command",
  {
    title: "Dry-Run Safety Check for Remote Command",
    description:
      "Classify a Linux shell command against Fleet Ops tiered safety guardrails (SAFE_READ, MUTATING_CONFIRM, or CRITICAL_BLOCKED) without executing it.",
    inputSchema: {
      command: z.string().describe("Shell command line to inspect.")
    }
  },
  async ({ command }) => {
    const verdict = classifyCommand(command, inventory.getLocale());
    return {
      content: [{ type: "text", text: JSON.stringify(verdict, null, 2) }]
    };
  }
);

// 8. Model Tool: Multi-Host SSH Command Execution with Safety Guardrails & Secret Redaction (F1, F2, F3)
server.registerTool(
  "fleet_exec",
  {
    title: "Execute Command Across Remote Linux Hosts",
    description:
      "Execute a shell command concurrently across remote Linux servers over OpenSSH with tiered safety guardrails, circuit-breaker protection, and automatic secret redaction.",
    inputSchema: {
      targets: z
        .array(z.string())
        .min(1)
        .describe("Target host IDs, 'all', or 'tag:<role>' selectors."),
      command: z.string().min(1).describe("POSIX/Bash command to execute on each target host."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Set true ONLY AFTER asking the user and receiving explicit confirmation."),
      concurrency: z.number().int().min(1).max(20).optional().describe("Max parallel SSH executions (default 6)."),
      timeoutSec: z.number().min(2).max(300).optional().describe("Per-host execution timeout in seconds (default 25).")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const hosts = inventory.resolveTargets({ targets: args.targets });
    if (hosts.length === 0) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: tr(
              locale,
              `No hosts matched ${JSON.stringify(args.targets)}. Run \`fleet_list_hosts\` to inspect available hosts.`,
              `未找到与 ${JSON.stringify(args.targets)} 匹配的主机。请先调用 fleet_list_hosts 查看可用主机。`
            )
          }
        ]
      };
    }

    const verdict = classifyCommand(args.command, locale);
    const hostIds = hosts.map((h) => h.id);

    if (verdict.tier === "CRITICAL_BLOCKED") {
      audit.record({
        action: "ssh_exec",
        targets: hostIds,
        detail: args.command,
        safetyTier: verdict.tier,
        status: "blocked",
        reason: `[${verdict.matchedRule}] ${verdict.reason}`
      });
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: tr(
              locale,
              `🛑 [Fleet Ops Safety Guardrail Hard Block]\n- Rule: \`${verdict.matchedRule}\`\n- Reason: ${verdict.reason}\n- Target hosts: ${hostIds.join(", ")}\n- Command: \`${args.command}\`\n\nThis destructive command is permanently blocked and has been recorded in the safety audit log.`,
              `🛑 [Fleet Ops 安全护栏硬拦截]\n- 拦截规则：\`${verdict.matchedRule}\`\n- 原因：${verdict.reason}\n- 目标主机：${hostIds.join(", ")}\n- 命令：\`${args.command}\`\n\n此命令属于致命高危操作，已被系统强制拒绝执行并写入安全审计日志。`
            )
          }
        ]
      };
    }

    if (verdict.tier === "MUTATING_CONFIRM") {
      const writeCheck = checkWriteAllowed(hosts, locale);
      if (!writeCheck.ok) {
        audit.record({
          action: "ssh_exec",
          targets: hostIds,
          detail: args.command,
          safetyTier: verdict.tier,
          status: "blocked",
          reason: "Read-only lock active"
        });
        return {
          isError: true,
          content: [{ type: "text", text: `${writeCheck.errorText}\nReason: ${verdict.reason}` }]
        };
      }

      if (!args.confirmMutating) {
        audit.record({
          action: "ssh_exec",
          targets: hostIds,
          detail: args.command,
          safetyTier: verdict.tier,
          status: "confirm_required",
          reason: verdict.reason
        });
        return {
          content: [
            {
              type: "text",
              text: tr(
                locale,
                [
                  "⚠️ [User Confirmation Required for Mutating Operation]",
                  `- Safety tier: \`MUTATING_CONFIRM\``,
                  `- Reason: ${verdict.reason}`,
                  `- Target hosts (${hostIds.length}): ${hostIds.map((id) => `\`${id}\``).join(", ")}`,
                  `- Command: \`${args.command}\``,
                  "",
                  "Present the exact target hosts and command to the user first, and only re-call `fleet_exec` with `confirmMutating: true` after explicit user approval."
                ].join("\n"),
                [
                  "⚠️ [需要用户确认变更操作]",
                  `- 风险分级：\`MUTATING_CONFIRM\``,
                  `- 触发原因：${verdict.reason}`,
                  `- 影响主机（共 ${hostIds.length} 台）：${hostIds.map((id) => `\`${id}\``).join(", ")}`,
                  `- 待执行命令：\`${args.command}\``,
                  "",
                  "请先向用户明确展示上述目标主机与待执行命令；在获得用户明确同意后，再携带 `confirmMutating: true` 重新调用 `fleet_exec`。"
                ].join("\n")
              )
            }
          ]
        };
      }
    }

    const started = Date.now();
    const timeoutMs = (args.timeoutSec ?? 25) * 1000;
    const results = await runAcrossHosts(hosts, args.concurrency ?? 6, (h) =>
      execOnHost(h, args.command, { timeoutMs })
    );

    const exitCodes: Record<string, number | null> = {};
    for (const r of results) exitCodes[r.hostId] = r.exitCode;

    const allOk = results.every((r) => r.ok);
    audit.record({
      action: "ssh_exec",
      targets: hostIds,
      detail: scrub(args.command),
      safetyTier: verdict.tier,
      status: allOk ? "executed" : "failed",
      durationMs: Date.now() - started,
      exitCodes
    });

    const blocks = results.map((r) => {
      const badge = r.ok ? "🟢 EXIT 0" : `🔴 EXIT ${r.exitCode ?? "ERR"}`;
      const out = scrub(r.stdout.trim());
      const err = scrub(r.stderr.trim());
      const parts = [`#### \`${r.hostId}\` (${r.hostname}) — ${badge} (${r.durationMs}ms)`];
      if (out) parts.push(`\`\`\`text\n${out}\n\`\`\``);
      if (err) parts.push(`*stderr:*\n\`\`\`text\n${err}\n\`\`\``);
      if (!out && !err) parts.push(tr(locale, "*(no output)*", "*(无输出)*"));
      return parts.join("\n");
    });

    return {
      isError: !allOk && results.every((r) => !r.ok),
      content: [
        {
          type: "text",
          text: `${tr(
            locale,
            `### Multi-Host Execution Result (\`${verdict.tier}\`, ${Date.now() - started}ms)\nCommand: \`${scrub(args.command)}\``,
            `### 多机命令执行结果（\`${verdict.tier}\`，耗时 ${Date.now() - started}ms）\n命令：\`${scrub(args.command)}\``
          )}\n\n${blocks.join("\n\n")}`
        }
      ]
    };
  }
);

// 9. Model Tool: Read Remote File Across Hosts (with F1 Secret Redaction)
server.registerTool(
  "fleet_sftp_read",
  {
    title: "Read Remote File Across Linux Hosts",
    description:
      "Read a text configuration or log file from one or multiple remote Linux servers with automatic secret redaction.",
    inputSchema: {
      targets: z.array(z.string()).min(1).describe("Target host IDs or 'tag:<role>' selectors."),
      remotePath: z.string().min(1).describe("Absolute remote file path (e.g., /etc/nginx/nginx.conf)."),
      maxBytes: z
        .number()
        .int()
        .min(512)
        .max(262144)
        .optional()
        .describe("Maximum bytes to read per host (default 65536).")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const hosts = inventory.resolveTargets({ targets: args.targets });
    if (hosts.length === 0) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: tr(
              locale,
              `No hosts matched: ${args.targets.join(", ")}`,
              `未匹配到主机：${args.targets.join(", ")}`
            )
          }
        ]
      };
    }

    const started = Date.now();
    const results = await runAcrossHosts(hosts, 6, (h) =>
      readRemoteFile(h, args.remotePath, args.maxBytes ?? 65_536)
    );

    const exitCodes: Record<string, number | null> = {};
    for (const r of results) exitCodes[r.hostId] = r.exitCode;

    audit.record({
      action: "sftp_read",
      targets: hosts.map((h) => h.id),
      detail: `Read ${args.remotePath}`,
      safetyTier: "SAFE_READ",
      status: results.every((r) => r.ok) ? "executed" : "failed",
      durationMs: Date.now() - started,
      exitCodes
    });

    const formatted = results
      .map((r) =>
        r.ok
          ? `#### \`${r.hostId}\` — \`${args.remotePath}\`\n\`\`\`text\n${scrub(r.stdout)}\n\`\`\``
          : `#### \`${r.hostId}\` — 🔴 ${tr(locale, "Read failed", "读取失败")}\n\`\`\`text\n${scrub(r.stderr || `exit ${r.exitCode}`)}\n\`\`\``
      )
      .join("\n\n");

    return { content: [{ type: "text", text: formatted }] };
  }
);

// 10. Model Tool: Cross-Host Configuration Drift Diff (F5)
server.registerTool(
  "fleet_diff",
  {
    title: "Compare Remote Configuration Drift Across Hosts",
    description:
      "Compare a remote configuration file across multiple Linux hosts (SHA-256 grouping + Unified Diff `diff -u` against the baseline host), or compare a single host's current file against its `.fleetops.bak` backup or proposed text.",
    inputSchema: {
      targets: z
        .array(z.string())
        .min(1)
        .describe("Target host IDs or 'tag:<role>' selectors (pass 2+ hosts for cross-host drift diff, or 1 host with compareBackup/proposedContent)."),
      remotePath: z.string().min(1).describe("Absolute remote file path (e.g., /etc/nginx/nginx.conf)."),
      proposedContent: z
        .string()
        .optional()
        .describe("Optional proposed file text to diff against each target host's live file."),
      compareBackup: z
        .boolean()
        .optional()
        .describe("When true on a single host, diffs `<remotePath>.fleetops.bak` against live `<remotePath>`.")
    }
  },
  async (args) => {
    const hosts = inventory.resolveTargets({ targets: args.targets });
    if (hosts.length === 0) {
      return {
        isError: true,
        content: [{ type: "text", text: `No hosts matched: ${args.targets.join(", ")}` }]
      };
    }

    const started = Date.now();
    const reads = await runAcrossHosts(hosts, 6, (h) => readRemoteFile(h, args.remotePath, 131_072));

    audit.record({
      action: "config_diff",
      targets: hosts.map((h) => h.id),
      detail: `Diff ${args.remotePath} across ${hosts.length} host(s)`,
      safetyTier: "SAFE_READ",
      status: "executed",
      durationMs: Date.now() - started
    });

    if (typeof args.proposedContent === "string") {
      const sections = reads.map((r) => {
        const oldContent = r.ok ? r.stdout : "";
        const d = createUnifiedDiff(
          scrub(oldContent),
          scrub(args.proposedContent!),
          `${r.hostId}:${args.remotePath} (live)`,
          `${r.hostId}:${args.remotePath} (proposed)`
        );
        if (d.identical) {
          return `#### \`${r.hostId}\` — ✅ Identical to proposed content`;
        }
        return `#### \`${r.hostId}\` — ⚠️ +${d.added} / -${d.removed} lines\n\`\`\`diff\n${d.diff}\n\`\`\``;
      });
      return { content: [{ type: "text", text: sections.join("\n\n") }] };
    }

    if (hosts.length === 1 && args.compareBackup) {
      const live = reads[0];
      const bak = await readRemoteFile(hosts[0], `${args.remotePath}.fleetops.bak`, 131_072);
      if (!bak.ok) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Backup file \`${args.remotePath}.fleetops.bak\` not found or unreadable on \`${hosts[0].id}\`.`
            }
          ]
        };
      }
      const d = createUnifiedDiff(
        scrub(bak.stdout),
        scrub(live.ok ? live.stdout : ""),
        `${hosts[0].id}:${args.remotePath}.fleetops.bak`,
        `${hosts[0].id}:${args.remotePath}`
      );
      return {
        content: [
          {
            type: "text",
            text: d.identical
              ? `✅ \`${args.remotePath}\` is identical to \`.fleetops.bak\` on \`${hosts[0].id}\`.`
              : `### Backup vs Live Diff on \`${hosts[0].id}\` (+${d.added} / -${d.removed})\n\`\`\`diff\n${d.diff}\n\`\`\``
          }
        ]
      };
    }

    if (hosts.length < 2) {
      return {
        content: [
          {
            type: "text",
            text: "Provide at least 2 hosts for cross-host drift comparison, or supply `proposedContent` / `compareBackup: true`."
          }
        ]
      };
    }

    const okReads = reads.filter((r) => r.ok);
    const failedReads = reads.filter((r) => !r.ok);
    if (okReads.length === 0) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `Failed to read \`${args.remotePath}\` on all targeted hosts:\n${failedReads.map((f) => `- \`${f.hostId}\`: ${f.stderr.trim()}`).join("\n")}`
          }
        ]
      };
    }

    const baseline = okReads[0];
    const hashGroups = new Map<string, string[]>();
    for (const r of okReads) {
      const hash = sha256Hex(r.stdout).slice(0, 12);
      const list = hashGroups.get(hash) ?? [];
      list.push(r.hostId);
      hashGroups.set(hash, list);
    }

    const summaryLines: string[] = [
      `### Cross-Host Configuration Drift Report: \`${args.remotePath}\``,
      `- Baseline host: \`${baseline.hostId}\``,
      `- Distinct SHA-256 versions: **${hashGroups.size}**${hashGroups.size === 1 && failedReads.length === 0 ? " (✅ All nodes in sync)" : " (⚠️ Configuration drift detected)"}`
    ];
    for (const [hash, ids] of hashGroups.entries()) {
      summaryLines.push(`  - \`sha256:${hash}\`: ${ids.map((id) => `\`${id}\``).join(", ")}`);
    }
    for (const f of failedReads) {
      summaryLines.push(`  - 🔴 \`${f.hostId}\` (unreadable): ${f.stderr.trim()}`);
    }

    if (hashGroups.size > 1) {
      summaryLines.push("");
      for (const r of okReads.slice(1)) {
        const d = createUnifiedDiff(
          scrub(baseline.stdout),
          scrub(r.stdout),
          `${baseline.hostId}:${args.remotePath}`,
          `${r.hostId}:${args.remotePath}`
        );
        if (!d.identical) {
          summaryLines.push(
            `#### Diff: \`${baseline.hostId}\` vs \`${r.hostId}\` (+${d.added} / -${d.removed})`,
            `\`\`\`diff\n${d.diff}\n\`\`\``
          );
        }
      }
    }

    return { content: [{ type: "text", text: summaryLines.join("\n") }] };
  }
);

// 11. Model Tool: SFTP / SCP File Write, Upload, Download & Rollback (F5 Pre-Write Diff + Rollback)
server.registerTool(
  "fleet_sftp_transfer",
  {
    title: "Transfer, Write, or Rollback Files Over SFTP/SCP",
    description:
      "Download files, upload/write configuration files with automatic pre-write Unified Diff preview and `.fleetops.bak` backups, or rollback a remote file from `.fleetops.bak`.",
    inputSchema: {
      operation: z
        .enum(["download", "upload", "write_text", "rollback"])
        .describe(
          "'download' (remote -> local), 'upload' (local -> remote), 'write_text' (inline string -> remote with pre-write diff), or 'rollback' (restore <remotePath>.fleetops.bak)."
        ),
      targets: z.array(z.string()).min(1).describe("Target host IDs or 'tag:<role>' selectors."),
      remotePath: z.string().min(1).describe("Remote file path."),
      localPath: z
        .string()
        .optional()
        .describe("Local file path (required for 'upload' and 'download')."),
      textContent: z.string().optional().describe("UTF-8 text content when operation is 'write_text'."),
      createBackup: z
        .boolean()
        .optional()
        .describe("Create <remotePath>.fleetops.bak before overwriting when using 'write_text' (default true)."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Required true after user approval for 'upload', 'write_text', and 'rollback'.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const hosts = inventory.resolveTargets({ targets: args.targets });
    if (hosts.length === 0) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: tr(
              locale,
              `No hosts matched: ${args.targets.join(", ")}`,
              `未匹配到主机：${args.targets.join(", ")}`
            )
          }
        ]
      };
    }
    const hostIds = hosts.map((h) => h.id);

    if (args.operation === "download") {
      if (!args.localPath) {
        return {
          isError: true,
          content: [{ type: "text", text: "`localPath` is required when `operation` is `download`." }]
        };
      }
      const started = Date.now();
      const multi = hosts.length > 1;
      const results = await runAcrossHosts(hosts, 4, (h) => {
        const destLocal = multi
          ? path.join(args.localPath!, `${h.id}_${path.basename(args.remotePath)}`)
          : args.localPath!;
        return transferFileScp(h, "download", destLocal, args.remotePath);
      });

      audit.record({
        action: "sftp_download",
        targets: hostIds,
        detail: `Download ${args.remotePath} -> ${args.localPath}`,
        safetyTier: "SAFE_READ",
        status: results.every((r) => r.ok) ? "executed" : "failed",
        durationMs: Date.now() - started
      });

      return {
        content: [
          {
            type: "text",
            text: results
              .map((r) =>
                r.ok
                  ? `- 🟢 \`${r.hostId}\`: Downloaded \`${args.remotePath}\` (${r.durationMs}ms)`
                  : `- 🔴 \`${r.hostId}\`: Download failed — ${r.stderr.trim()}`
              )
              .join("\n")
          }
        ]
      };
    }

    const actionTag =
      args.operation === "upload"
        ? "sftp_upload"
        : args.operation === "rollback"
          ? "sftp_rollback"
          : "sftp_write";

    const pathVerdict = classifyRemoteWritePath(args.remotePath, locale);
    if (pathVerdict.tier === "CRITICAL_BLOCKED") {
      audit.record({
        action: actionTag,
        targets: hostIds,
        detail: `${args.operation} -> ${args.remotePath}`,
        safetyTier: "CRITICAL_BLOCKED",
        status: "blocked",
        reason: pathVerdict.reason
      });
      return {
        isError: true,
        content: [{ type: "text", text: `🛑 [SFTP Critical Path Blocked] ${pathVerdict.reason}` }]
      };
    }

    const writeCheck = checkWriteAllowed(hosts, locale);
    if (!writeCheck.ok) {
      audit.record({
        action: actionTag,
        targets: hostIds,
        detail: `${args.operation} -> ${args.remotePath}`,
        safetyTier: "MUTATING_CONFIRM",
        status: "blocked",
        reason: "Read-only lock active"
      });
      return {
        isError: true,
        content: [{ type: "text", text: writeCheck.errorText! }]
      };
    }

    if (!args.confirmMutating) {
      let diffPreviewSection = "";
      if (args.operation === "write_text" && typeof args.textContent === "string") {
        // F5: Generate pre-write Unified Diff preview against live remote file
        const sampleHosts = hosts.slice(0, 3);
        const existingReads = await runAcrossHosts(sampleHosts, 3, (h) =>
          readRemoteFile(h, args.remotePath, 131_072)
        );
        const previews = existingReads.map((r) => {
          const oldText = r.ok ? r.stdout : "";
          const d = createUnifiedDiff(
            scrub(oldText),
            scrub(args.textContent!),
            `${r.hostId}:${args.remotePath}${r.ok ? "" : " (new file)"}`,
            `${r.hostId}:${args.remotePath} (proposed)`
          );
          return d.identical
            ? `#### \`${r.hostId}\`: No line changes detected`
            : `#### Pre-Write Unified Diff on \`${r.hostId}\` (+${d.added} / -${d.removed})\n\`\`\`diff\n${d.diff}\n\`\`\``;
        });
        diffPreviewSection = `\n\n${previews.join("\n\n")}`;
      }

      audit.record({
        action: actionTag,
        targets: hostIds,
        detail: `${args.operation} -> ${args.remotePath}`,
        safetyTier: "MUTATING_CONFIRM",
        status: "confirm_required",
        reason: pathVerdict.reason
      });
      return {
        content: [
          {
            type: "text",
            text: tr(
              locale,
              `⚠️ [User Confirmation Required for Remote File Operation]\n- Operation: \`${args.operation}\`\n- Remote path: \`${args.remotePath}\`\n- Target hosts: ${hostIds.map((id) => `\`${id}\``).join(", ")}${diffPreviewSection}\n\nPresent the target hosts and diff preview to the user first, then re-call with \`confirmMutating: true\`.`,
              `⚠️ [需要用户确认远程文件操作]\n- 操作：\`${args.operation}\`\n- 远端路径：\`${args.remotePath}\`\n- 目标主机：${hostIds.map((id) => `\`${id}\``).join(", ")}${diffPreviewSection}\n\n请先向用户展示变更差异并征得同意，随后携带 \`confirmMutating: true\` 重新调用。`
            )
          }
        ]
      };
    }

    const started = Date.now();
    if (args.operation === "rollback") {
      const results = await runAcrossHosts(hosts, 6, (h) =>
        rollbackRemoteFile(h, args.remotePath)
      );
      audit.record({
        action: "sftp_rollback",
        targets: hostIds,
        detail: `Rollback ${args.remotePath} from .fleetops.bak`,
        safetyTier: "MUTATING_CONFIRM",
        status: results.every((r) => r.ok) ? "executed" : "failed",
        durationMs: Date.now() - started
      });
      return {
        isError: results.some((r) => !r.ok),
        content: [
          {
            type: "text",
            text: results
              .map((r) =>
                r.ok
                  ? `- 🟢 \`${r.hostId}\`: Restored \`${args.remotePath}\` from \`.fleetops.bak\``
                  : `- 🔴 \`${r.hostId}\`: Rollback failed — ${r.stderr.trim()}`
              )
              .join("\n")
          }
        ]
      };
    }

    if (args.operation === "upload") {
      if (!args.localPath || !fs.existsSync(args.localPath)) {
        return {
          isError: true,
          content: [{ type: "text", text: `Local file does not exist: ${args.localPath ?? "(not provided)"}` }]
        };
      }
      const results = await runAcrossHosts(hosts, 4, (h) =>
        transferFileScp(h, "upload", args.localPath!, args.remotePath)
      );
      audit.record({
        action: "sftp_upload",
        targets: hostIds,
        detail: `Upload ${args.localPath} -> ${args.remotePath}`,
        safetyTier: "MUTATING_CONFIRM",
        status: results.every((r) => r.ok) ? "executed" : "failed",
        durationMs: Date.now() - started
      });
      return {
        content: [
          {
            type: "text",
            text: results
              .map((r) =>
                r.ok
                  ? `- 🟢 \`${r.hostId}\`: Uploaded to \`${args.remotePath}\` (${r.durationMs}ms)`
                  : `- 🔴 \`${r.hostId}\`: Upload failed — ${r.stderr.trim()}`
              )
              .join("\n")
          }
        ]
      };
    }

    if (typeof args.textContent !== "string") {
      return {
        isError: true,
        content: [{ type: "text", text: "`textContent` string is required when `operation` is `write_text`." }]
      };
    }
    const results = await runAcrossHosts(hosts, 6, (h) =>
      writeRemoteFile(h, args.remotePath, args.textContent!, args.createBackup ?? true)
    );
    audit.record({
      action: "sftp_write",
      targets: hostIds,
      detail: `Write ${args.remotePath} (${Buffer.byteLength(args.textContent, "utf8")} bytes)`,
      safetyTier: "MUTATING_CONFIRM",
      status: results.every((r) => r.ok) ? "executed" : "failed",
      durationMs: Date.now() - started
    });
    return {
      content: [
        {
          type: "text",
          text: results
            .map((r) =>
              r.ok
                ? `- 🟢 \`${r.hostId}\`: Wrote \`${args.remotePath}\`${args.createBackup !== false ? " (backed up .fleetops.bak)" : ""}`
                : `- 🔴 \`${r.hostId}\`: Write failed — ${r.stderr.trim()}`
            )
            .join("\n")
        }
      ]
    };
  }
);

// 12. Model Tool: Transactional Atomic Config Deploy with Canary & Auto-Rollback (F6)
server.registerTool(
  "fleet_atomic_deploy",
  {
    title: "Transactional Atomic Config Deploy (Validate & Auto-Rollback)",
    description:
      "Deploy a configuration file transactionally across one or multiple Linux hosts: stages to a temp file, backs up `.fleetops.bak`, validates syntax (e.g. `nginx -t` or `docker compose config`), automatically rolls back `.fleetops.bak` if validation or reload fails, and runs on a canary host first for multi-host rollouts.",
    inputSchema: {
      targets: z.array(z.string()).min(1).describe("Target host IDs or 'tag:<role>' selectors."),
      remotePath: z.string().min(1).describe("Destination remote configuration file path."),
      textContent: z.string().describe("Full UTF-8 configuration file content to deploy."),
      validateCommand: z
        .string()
        .optional()
        .describe("Syntax validation command run immediately after replacement (e.g. 'nginx -t'); non-zero exit triggers instant auto-rollback."),
      reloadCommand: z
        .string()
        .optional()
        .describe("Optional service reload command run only after validation succeeds (e.g. 'systemctl reload nginx')."),
      canaryFirst: z
        .boolean()
        .optional()
        .describe("When deploying to multiple hosts, deploy and verify the first host before rolling out to remaining hosts (default true)."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Set true ONLY after presenting the diff preview and obtaining user confirmation.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const hosts = inventory.resolveTargets({ targets: args.targets });
    if (hosts.length === 0) {
      return {
        isError: true,
        content: [{ type: "text", text: `No hosts matched: ${args.targets.join(", ")}` }]
      };
    }
    const hostIds = hosts.map((h) => h.id);

    const pathVerdict = classifyRemoteWritePath(args.remotePath, locale);
    if (pathVerdict.tier === "CRITICAL_BLOCKED") {
      audit.record({
        action: "atomic_deploy",
        targets: hostIds,
        detail: `Atomic deploy -> ${args.remotePath}`,
        safetyTier: "CRITICAL_BLOCKED",
        status: "blocked",
        reason: pathVerdict.reason
      });
      return {
        isError: true,
        content: [{ type: "text", text: `🛑 [Critical Path Blocked] ${pathVerdict.reason}` }]
      };
    }

    for (const [label, cmd] of [
      ["validateCommand", args.validateCommand],
      ["reloadCommand", args.reloadCommand]
    ] as const) {
      if (cmd) {
        const cv = classifyCommand(cmd, locale);
        if (cv.tier === "CRITICAL_BLOCKED") {
          audit.record({
            action: "atomic_deploy",
            targets: hostIds,
            detail: `${label}: ${cmd}`,
            safetyTier: "CRITICAL_BLOCKED",
            status: "blocked",
            reason: cv.reason
          });
          return {
            isError: true,
            content: [{ type: "text", text: `🛑 [Blocked ${label}] ${cv.reason}` }]
          };
        }
      }
    }

    const writeCheck = checkWriteAllowed(hosts, locale);
    if (!writeCheck.ok) {
      audit.record({
        action: "atomic_deploy",
        targets: hostIds,
        detail: `Atomic deploy -> ${args.remotePath}`,
        safetyTier: "MUTATING_CONFIRM",
        status: "blocked",
        reason: "Read-only lock active"
      });
      return { isError: true, content: [{ type: "text", text: writeCheck.errorText! }] };
    }

    if (!args.confirmMutating) {
      const canary = hosts[0];
      const liveRead = await readRemoteFile(canary, args.remotePath, 131_072);
      const d = createUnifiedDiff(
        scrub(liveRead.ok ? liveRead.stdout : ""),
        scrub(args.textContent),
        `${canary.id}:${args.remotePath}${liveRead.ok ? "" : " (new)"}`,
        `${canary.id}:${args.remotePath} (proposed)`
      );
      audit.record({
        action: "atomic_deploy",
        targets: hostIds,
        detail: `Atomic deploy preview -> ${args.remotePath}`,
        safetyTier: "MUTATING_CONFIRM",
        status: "confirm_required"
      });
      return {
        content: [
          {
            type: "text",
            text: [
              "⚠️ [User Confirmation Required for Atomic Config Deploy]",
              `- Target hosts (${hostIds.length}): ${hostIds.map((id) => `\`${id}\``).join(", ")}${hosts.length > 1 && args.canaryFirst !== false ? ` (Canary first: \`${canary.id}\`)` : ""}`,
              `- Remote path: \`${args.remotePath}\` (auto-backup & auto-rollback enabled)`,
              `- Validate command: \`${args.validateCommand || "(none)"}\``,
              `- Reload command: \`${args.reloadCommand || "(none)"}\``,
              "",
              d.identical ? "*(Proposed content is identical to canary host)*" : `\`\`\`diff\n${d.diff}\n\`\`\``,
              "",
              "Ask the user to approve this deployment first, then re-call `fleet_atomic_deploy` with `confirmMutating: true`."
            ].join("\n")
          }
        ]
      };
    }

    const started = Date.now();
    const lines: string[] = [];
    const useCanary = hosts.length > 1 && args.canaryFirst !== false;

    if (useCanary) {
      const canary = hosts[0];
      const canaryRes = await atomicDeployRemoteFile(
        canary,
        args.remotePath,
        args.textContent,
        args.validateCommand,
        args.reloadCommand
      );
      if (!canaryRes.ok) {
        audit.record({
          action: "atomic_deploy",
          targets: hostIds,
          detail: `Canary failed & auto-rolled back on ${canary.id} (${args.remotePath})`,
          safetyTier: "MUTATING_CONFIRM",
          status: "failed",
          durationMs: Date.now() - started
        });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `🔴 **Canary Deploy Failed on \`${canary.id}\` (Auto-Rolled Back \`.fleetops.bak\`)**\nRemaining ${hosts.length - 1} host(s) were NOT touched.\n\`\`\`text\n${scrub(canaryRes.stderr || canaryRes.stdout)}\n\`\`\``
            }
          ]
        };
      }
      lines.push(`- 🟢 \`${canary.id}\` (Canary): Validated & deployed (${canaryRes.durationMs}ms)`);
      const rest = await runAcrossHosts(hosts.slice(1), 6, (h) =>
        atomicDeployRemoteFile(
          h,
          args.remotePath,
          args.textContent,
          args.validateCommand,
          args.reloadCommand
        )
      );
      for (const r of rest) {
        lines.push(
          r.ok
            ? `- 🟢 \`${r.hostId}\`: Validated & deployed (${r.durationMs}ms)`
            : `- 🔴 \`${r.hostId}\`: Failed & auto-rolled back — ${scrub(r.stderr.trim())}`
        );
      }
      const allOk = rest.every((r) => r.ok);
      audit.record({
        action: "atomic_deploy",
        targets: hostIds,
        detail: `Atomic deploy ${args.remotePath}`,
        safetyTier: "MUTATING_CONFIRM",
        status: allOk ? "executed" : "failed",
        durationMs: Date.now() - started
      });
      return {
        isError: !allOk,
        content: [{ type: "text", text: `### Atomic Config Deployment Summary\n${lines.join("\n")}` }]
      };
    }

    const results = await runAcrossHosts(hosts, 6, (h) =>
      atomicDeployRemoteFile(
        h,
        args.remotePath,
        args.textContent,
        args.validateCommand,
        args.reloadCommand
      )
    );
    const allOk = results.every((r) => r.ok);
    audit.record({
      action: "atomic_deploy",
      targets: hostIds,
      detail: `Atomic deploy ${args.remotePath}`,
      safetyTier: "MUTATING_CONFIRM",
      status: allOk ? "executed" : "failed",
      durationMs: Date.now() - started
    });
    return {
      isError: !allOk,
      content: [
        {
          type: "text",
          text: results
            .map((r) =>
              r.ok
                ? `- 🟢 \`${r.hostId}\`: Validated & deployed \`${args.remotePath}\` (${r.durationMs}ms)`
                : `- 🔴 \`${r.hostId}\`: Failed & auto-rolled back \`.fleetops.bak\` — ${scrub(r.stderr.trim())}`
            )
            .join("\n")
        }
      ]
    };
  }
);

// 13. Model Tool: Managed SSH Port Forwarding Tunnels (F4)
server.registerTool(
  "fleet_tunnel",
  {
    title: "Manage Local SSH Port-Forwarding Tunnels",
    description:
      "Create, list, or close secure local SSH port-forwarding tunnels (bound strictly to 127.0.0.1:<localPort> -> <hostId> -> <remoteHost>:<remotePort>) to access internal remote databases or dashboards without exposing public ports.",
    inputSchema: {
      action: z.enum(["list", "create", "close", "close_all"]).describe("Tunnel operation."),
      hostId: z.string().optional().describe("Target SSH host ID (required for 'create')."),
      localPort: z
        .number()
        .int()
        .min(1024)
        .max(65535)
        .optional()
        .describe("Local port on 127.0.0.1 to bind (required for 'create')."),
      remoteHost: z
        .string()
        .optional()
        .describe("Target host relative to the remote server (default '127.0.0.1')."),
      remotePort: z
        .number()
        .int()
        .min(1)
        .max(65535)
        .optional()
        .describe("Remote service port (required for 'create', e.g. 5432, 3306, 6379)."),
      label: z.string().optional().describe("Friendly label such as 'prod-postgres'."),
      ttlMinutes: z
        .number()
        .int()
        .min(1)
        .max(720)
        .optional()
        .describe("Auto-close timeout in minutes (default 60)."),
      tunnelId: z.string().optional().describe("Tunnel ID to close when action is 'close'.")
    }
  },
  async (args) => {
    if (args.action === "list") {
      return {
        content: [{ type: "text", text: JSON.stringify(tunnelMgr.list(), null, 2) }]
      };
    }

    if (args.action === "close_all") {
      const closed = tunnelMgr.closeAll();
      audit.record({
        action: "tunnel",
        targets: ["*"],
        detail: `Closed all SSH tunnels (${closed})`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
      return { content: [{ type: "text", text: `Closed ${closed} active SSH tunnel(s).` }] };
    }

    if (args.action === "close") {
      if (!args.tunnelId) {
        return {
          isError: true,
          content: [{ type: "text", text: "`tunnelId` is required for `close`." }]
        };
      }
      const ok = tunnelMgr.close(args.tunnelId);
      audit.record({
        action: "tunnel",
        targets: ["*"],
        detail: `Closed tunnel ${args.tunnelId}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
      return {
        content: [
          {
            type: "text",
            text: ok ? `Closed tunnel \`${args.tunnelId}\`.` : `Tunnel \`${args.tunnelId}\` was not active.`
          }
        ]
      };
    }

    if (!args.hostId || !args.localPort || !args.remotePort) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: "`hostId`, `localPort`, and `remotePort` are required when creating an SSH tunnel."
          }
        ]
      };
    }

    const host = inventory.listHosts().find((h) => h.id === args.hostId);
    if (!host) {
      return {
        isError: true,
        content: [{ type: "text", text: `Host "${args.hostId}" not found in inventory.` }]
      };
    }

    try {
      const created = await tunnelMgr.create({
        host,
        localPort: args.localPort,
        remoteHost: args.remoteHost,
        remotePort: args.remotePort,
        label: args.label,
        ttlMinutes: args.ttlMinutes
      });
      audit.record({
        action: "tunnel",
        targets: [host.id],
        detail: `Opened tunnel 127.0.0.1:${created.localPort} -> ${created.remoteHost}:${created.remotePort}`,
        safetyTier: "SAFE_READ",
        status: "executed"
      });
      return {
        content: [
          {
            type: "text",
            text: `🟢 SSH Tunnel Active: \`127.0.0.1:${created.localPort}\` -> \`${host.id}\` -> \`${created.remoteHost}:${created.remotePort}\` (ID: \`${created.id}\`, auto-expires ${created.expiresAt})`
          }
        ]
      };
    } catch (err) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `🔴 Failed to establish SSH tunnel: ${err instanceof Error ? err.message : String(err)}`
          }
        ]
      };
    }
  }
);

// 14. Model Tool: Deep Host Inspector — Containers, Services & Listening Ports (F7)
server.registerTool(
  "fleet_inspect_host",
  {
    title: "Inspect Host Containers, System Services & Listening Ports",
    description:
      "Perform an agentless deep inspection of a remote Linux server's Docker/Podman containers (with live CPU/RAM usage), systemd/OpenRC services (highlighting failed units), and listening TCP/UDP ports.",
    inputSchema: {
      hostId: z.string().describe("Target host ID to inspect.")
    }
  },
  async ({ hostId }) => {
    const host = inventory.listHosts().find((h) => h.id === hostId);
    if (!host) {
      return {
        isError: true,
        content: [{ type: "text", text: `Host "${hostId}" not found.` }]
      };
    }

    const started = Date.now();
    const report = await inspectHostDeep(host);
    audit.record({
      action: "host_inspect",
      targets: [host.id],
      detail: `Deep container/service/port inspection`,
      safetyTier: "SAFE_READ",
      status: report.ok ? "executed" : "failed",
      durationMs: Date.now() - started
    });

    if (!report.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: `🔴 Failed to inspect \`${host.id}\`: ${scrub(report.error ?? "")}` }]
      };
    }

    const lines: string[] = [
      `### Deep Host Inspection: \`${host.id}\` (Runtime: \`${report.containerRuntime}\`, Init: \`${report.initSystem}\`)`
    ];

    lines.push(`\n#### 🐳 Containers (${report.containers.length})`);
    if (report.containers.length === 0) {
      lines.push("*(No containers detected)*");
    } else {
      lines.push("| Name | Image | Status | CPU | Memory | Ports |", "| :--- | :--- | :--- | :--- | :--- | :--- |");
      for (const c of report.containers) {
        lines.push(
          `| \`${c.name}\` | \`${c.image}\` | ${c.status} | ${c.cpuPercent || "-"} | ${c.memUsage || "-"} | ${c.ports || "-"} |`
        );
      }
    }

    const failedSvcs = report.services.filter((s) => s.failed);
    lines.push(`\n#### ⚙️ Services (${report.services.length} shown, ${failedSvcs.length} failed)`);
    if (report.services.length === 0) {
      lines.push("*(No service manager units listed)*");
    } else {
      for (const s of report.services.slice(0, 25)) {
        lines.push(
          `- ${s.failed ? "🔴 **[FAILED]**" : "🟢"} \`${s.name}\` (${s.state}/${s.subState}) — ${s.description}`
        );
      }
    }

    lines.push(`\n#### 🔌 Listening Ports (${report.listeningPorts.length})`);
    if (report.listeningPorts.length === 0) {
      lines.push("*(No listening sockets reported or requires elevated privileges for PID names)*");
    } else {
      for (const p of report.listeningPorts) {
        lines.push(`- \`${p.proto}\` **${p.localAddress}** ${p.process ? `— \`${p.process}\`` : ""}`);
      }
    }

    return { content: [{ type: "text", text: scrub(lines.join("\n")) }] };
  }
);

// 15. Model Tool: Persistent Remote Background Jobs via tmux / nohup (F8)
server.registerTool(
  "fleet_bg_job",
  {
    title: "Manage Persistent Remote Background Jobs (tmux / nohup)",
    description:
      "Start, monitor, read incremental logs from, list, or terminate long-running background jobs on a remote Linux host (survives SSH disconnects using tmux or POSIX nohup).",
    inputSchema: {
      action: z.enum(["start", "status", "logs", "list", "kill"]).describe("Background job operation."),
      hostId: z.string().describe("Target remote host ID."),
      command: z.string().optional().describe("Command to run in background (required for 'start')."),
      label: z.string().optional().describe("Short label describing the background task."),
      jobId: z.string().optional().describe("Job ID returned by 'start' (required for 'status', 'logs', 'kill')."),
      tailLines: z.number().int().min(5).max(400).optional().describe("Number of log lines to fetch (default 80)."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Required true after user approval when starting a mutating command or killing a job.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const host = inventory.listHosts().find((h) => h.id === args.hostId);
    if (!host) {
      return {
        isError: true,
        content: [{ type: "text", text: `Host "${args.hostId}" not found.` }]
      };
    }

    if (args.action === "list") {
      const jobs = await listRemoteBackgroundJobs(host);
      return {
        content: [{ type: "text", text: JSON.stringify(jobs, null, 2) }]
      };
    }

    if (args.action === "status" || args.action === "logs") {
      if (!args.jobId) {
        return { isError: true, content: [{ type: "text", text: "`jobId` is required." }] };
      }
      const st = await queryRemoteBackgroundJob(host, args.jobId, args.tailLines ?? 80);
      if (st.logTail) st.logTail = scrub(st.logTail);
      return {
        content: [{ type: "text", text: JSON.stringify(st, null, 2) }]
      };
    }

    if (args.action === "kill") {
      if (!args.jobId) {
        return { isError: true, content: [{ type: "text", text: "`jobId` is required for `kill`." }] };
      }
      const writeCheck = checkWriteAllowed([host], locale);
      if (!writeCheck.ok) {
        return { isError: true, content: [{ type: "text", text: writeCheck.errorText! }] };
      }
      if (!args.confirmMutating) {
        return {
          content: [
            {
              type: "text",
              text: `⚠️ Ask the user to confirm terminating background job \`${args.jobId}\` on \`${host.id}\`, then re-call with \`confirmMutating: true\`.`
            }
          ]
        };
      }
      const res = await killRemoteBackgroundJob(host, args.jobId);
      audit.record({
        action: "bg_job",
        targets: [host.id],
        detail: `Kill job ${args.jobId}`,
        safetyTier: "MUTATING_CONFIRM",
        status: res.killed ? "executed" : "failed"
      });
      return { content: [{ type: "text", text: res.message }] };
    }

    // action === "start"
    if (!args.command) {
      return { isError: true, content: [{ type: "text", text: "`command` is required for `start`." }] };
    }
    const verdict = classifyCommand(args.command, locale);
    if (verdict.tier === "CRITICAL_BLOCKED") {
      audit.record({
        action: "bg_job",
        targets: [host.id],
        detail: args.command,
        safetyTier: "CRITICAL_BLOCKED",
        status: "blocked",
        reason: verdict.reason
      });
      return {
        isError: true,
        content: [{ type: "text", text: `🛑 [Fleet Ops Guardrail Blocked] ${verdict.reason}` }]
      };
    }
    if (verdict.tier === "MUTATING_CONFIRM") {
      const writeCheck = checkWriteAllowed([host], locale);
      if (!writeCheck.ok) {
        return { isError: true, content: [{ type: "text", text: writeCheck.errorText! }] };
      }
      if (!args.confirmMutating) {
        return {
          content: [
            {
              type: "text",
              text: `⚠️ [User Confirmation Required for Background Job]\n- Host: \`${host.id}\`\n- Command: \`${args.command}\`\n- Reason: ${verdict.reason}\n\nObtain explicit user confirmation first, then re-call with \`confirmMutating: true\`.`
            }
          ]
        };
      }
    }

    const startedJob = await startRemoteBackgroundJob(host, args.command, args.label);
    audit.record({
      action: "bg_job",
      targets: [host.id],
      detail: `Started ${startedJob.jobId} (${startedJob.runner}): ${scrub(args.command)}`,
      safetyTier: verdict.tier,
      status: "executed"
    });
    return {
      content: [
        {
          type: "text",
          text: `🟢 Started background job \`${startedJob.jobId}\` on \`${host.id}\` via \`${startedJob.runner}\` (PID: ${startedJob.pid ?? "pending"}).\nUse \`fleet_bg_job\` with \`action: "status"\` or \`"logs"\` and \`jobId: "${startedJob.jobId}"\` to monitor progress.`
        }
      ]
    };
  }
);

// 16. Model Tool: Agentless Linux Security Baseline & Hardening Audit (F10)
server.registerTool(
  "fleet_security_audit",
  {
    title: "Run Agentless Linux Security Hardening Audit",
    description:
      "Perform a 100% read-only security posture assessment across one or multiple Linux servers (SSH daemon hardening, active firewall detection, wildcard public ports, UID-0 accounts, /etc/shadow permissions, fail2ban, and pending security reboots) with a 0-100 security score.",
    inputSchema: {
      targets: z
        .array(z.string())
        .optional()
        .describe("Target host IDs, 'all', or 'tag:<role>' selectors. Omit to scan all hosts.")
    }
  },
  async (args) => {
    const hosts = inventory.resolveTargets({ targets: args.targets });
    if (hosts.length === 0) {
      return {
        isError: true,
        content: [{ type: "text", text: "No hosts matched for security audit." }]
      };
    }

    const started = Date.now();
    const reports = await runAcrossHosts(hosts, 6, (h) => runSecurityAuditOnHost(h));
    audit.record({
      action: "security_audit",
      targets: hosts.map((h) => h.id),
      detail: `Security baseline audit on ${hosts.length} host(s)`,
      safetyTier: "SAFE_READ",
      status: "executed",
      durationMs: Date.now() - started
    });

    const blocks = reports.map((rep) => {
      if (!rep.ok) {
        return `#### \`${rep.hostId}\` — 🔴 Scan Failed\n${scrub(rep.error ?? "")}`;
      }
      const gradeIcon = rep.score >= 85 ? "🟢" : rep.score >= 65 ? "🟡" : "🔴";
      const rows = rep.findings.map((f) => {
        const icon =
          f.severity === "high"
            ? "🔴 [HIGH]"
            : f.severity === "medium"
              ? "🟠 [MEDIUM]"
              : f.severity === "low"
                ? "🟡 [LOW]"
                : "✅ [PASS]";
        return `- ${icon} **${f.title}** — \`${f.observed}\`${f.severity !== "pass" ? `\n  *Recommendation:* ${f.recommendation}` : ""}`;
      });
      const pubSection =
        rep.publicPorts.length > 0
          ? `\n- **Wildcard Public Listeners (\`0.0.0.0\` / \`::\`)**: ${rep.publicPorts.map((p) => `\`${p}\``).join(", ")}`
          : "\n- **Wildcard Public Listeners**: *(none reported)*";
      return `#### \`${rep.hostId}\` — ${gradeIcon} Security Score: **${rep.score} / 100**\n${rows.join("\n")}${pubSection}`;
    });

    return {
      content: [
        {
          type: "text",
          text: `### Fleet Ops Linux Security Baseline Report\n\n${blocks.join("\n\n")}`
        }
      ]
    };
  }
);

// 17. Model Tool: Query Safety Audit Logs
server.registerTool(
  "fleet_audit_logs",
  {
    title: "Query Fleet Ops Safety & Execution Audit Logs",
    description:
      "Read recent SSH command executions, SFTP transfers, atomic deployments, tunnels, background jobs, security scans, and blocked command attempts from the persistent Fleet Ops audit log.",
    inputSchema: {
      limit: z.number().int().min(1).max(200).optional().describe("Number of most recent entries (default 30)."),
      hostId: z.string().optional().describe("Optional host ID to filter logs.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const entries = audit.queryRecent(args.limit ?? 30, args.hostId);
    return {
      content: [
        {
          type: "text",
          text:
            entries.length === 0
              ? tr(locale, "No audit log entries recorded yet.", "当前暂无审计日志记录。")
              : `${tr(locale, "Audit log file:", "审计日志文件：")} \`${audit.getLogPath()}\`\n\n\`\`\`json\n${JSON.stringify(entries, null, 2)}\n\`\`\``
        }
      ]
    };
  }
);

// 18. G1: Visual SFTP File Explorer & Online Diff Editor
server.registerTool(
  "fleet_files",
  {
    title: "Browse, Download & Safely Edit Remote Files with Unified Diff Backup",
    description:
      "Browse remote Linux directories (list files, permissions, owners, sizes), open text configuration files (<=128 KiB, binary-safe), download any remote file (text or binary) to local disk, preview a Unified Diff of proposed edits, or save changes atomically with an automatic .fleetops.bak backup.",
    inputSchema: {
      action: z
        .enum(["list", "read", "diff", "write", "download"])
        .describe("Directory/file explorer operation."),
      hostId: z.string().describe("Target remote host ID."),
      remotePath: z.string().describe("Absolute remote directory or file path."),
      localPath: z
        .string()
        .optional()
        .describe("Optional local destination file/directory path for 'download' (defaults to ~/Downloads/<filename>)."),
      content: z
        .string()
        .optional()
        .describe("New file text content (required for 'diff' and 'write')."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Set true only after user explicitly confirms saving edits for 'write'.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const host = inventory.listHosts().find((h) => h.id === args.hostId);
    if (!host) {
      return { isError: true, content: [{ type: "text", text: `Host "${args.hostId}" not found.` }] };
    }

    if (args.action === "list") {
      const listing = await listRemoteDirectory(host, args.remotePath);
      audit.record({
        action: "file_explorer",
        targets: [host.id],
        detail: `List directory ${listing.dirPath}`,
        safetyTier: "SAFE_READ",
        status: listing.ok ? "executed" : "failed"
      });
      if (!listing.ok) {
        return { isError: true, content: [{ type: "text", text: `🔴 ${scrub(listing.error ?? "Failed")}` }] };
      }
      const rows = listing.entries.map(
        (e) =>
          `| ${e.type === "dir" ? "📁" : e.type === "link" ? "🔗" : "📄"} \`${e.name}\` | \`${e.permissions}\` | \`${e.owner}\` | ${e.sizeBytes} B | ${e.mtime} |`
      );
      return {
        content: [
          {
            type: "text",
            text: [
              `### Remote Directory \`${host.id}:${listing.dirPath}\` (${listing.entries.length} entries)`,
              "",
              "| Name | Permissions | Owner | Size | Modified |",
              "| :--- | :--- | :--- | :--- | :--- |",
              ...(rows.length > 0 ? rows : ["| *(empty directory)* | - | - | - | - |"])
            ].join("\n")
          }
        ]
      };
    }

    if (args.action === "read") {
      const readRes = await readRemoteFileForEdit(host, args.remotePath, inventory.getRedactSecrets());
      audit.record({
        action: "file_explorer",
        targets: [host.id],
        detail: `Read file ${readRes.filePath}`,
        safetyTier: "SAFE_READ",
        status: readRes.ok ? "executed" : "failed"
      });
      if (!readRes.ok) {
        return { isError: true, content: [{ type: "text", text: `🔴 ${readRes.error}` }] };
      }
      return {
        content: [
          {
            type: "text",
            text: `### \`${host.id}:${readRes.filePath}\` (${readRes.sizeBytes} bytes${readRes.backupExists ? ", .fleetops.bak available" : ""})\n\n\`\`\`\n${readRes.content ?? ""}\n\`\`\``
          }
        ]
      };
    }

    if (args.action === "download") {
      const dlRes = await downloadRemoteFileToLocal(host, args.remotePath, args.localPath);
      audit.record({
        action: "file_explorer",
        targets: [host.id],
        detail: `Download ${dlRes.remotePath} -> ${dlRes.localPath}`,
        safetyTier: "SAFE_READ",
        status: dlRes.ok ? "executed" : "failed",
        reason: dlRes.error
      });
      if (!dlRes.ok) {
        return {
          isError: true,
          content: [{ type: "text", text: `🔴 Failed to download \`${dlRes.remotePath}\`: ${scrub(dlRes.error ?? "")}` }]
        };
      }
      return {
        content: [
          {
            type: "text",
            text: `🟢 Downloaded \`${host.id}:${dlRes.remotePath}\` (${dlRes.sizeBytes ?? 0} bytes) → \`${dlRes.localPath}\`.`
          }
        ]
      };
    }

    if (typeof args.content !== "string") {
      return {
        isError: true,
        content: [{ type: "text", text: "`content` string is required for `diff` and `write`." }]
      };
    }

    const preview = await previewRemoteFileEditDiff(
      host,
      args.remotePath,
      args.content,
      inventory.getRedactSecrets()
    );

    if (args.action === "diff") {
      return {
        content: [
          {
            type: "text",
            text: preview.identical
              ? `No changes detected against \`${host.id}:${preview.filePath}\`.`
              : `### Unified Diff Preview: \`${host.id}:${preview.filePath}\` (+${preview.added} / -${preview.removed})\n\n\`\`\`diff\n${preview.diff}\n\`\`\``
          }
        ]
      };
    }

    // action === "write"
    const pathVerdict = classifyRemoteWritePath(preview.filePath, locale);
    if (pathVerdict.tier === "CRITICAL_BLOCKED") {
      audit.record({
        action: "file_explorer",
        targets: [host.id],
        detail: `Blocked write to ${preview.filePath}`,
        safetyTier: "CRITICAL_BLOCKED",
        status: "blocked",
        reason: pathVerdict.reason
      });
      return {
        isError: true,
        content: [{ type: "text", text: `🛑 [Fleet Ops Guardrail Blocked] ${pathVerdict.reason}` }]
      };
    }

    const writeCheck = checkWriteAllowed([host], locale);
    if (!writeCheck.ok) {
      return { isError: true, content: [{ type: "text", text: writeCheck.errorText! }] };
    }

    if (!args.confirmMutating) {
      return {
        content: [
          {
            type: "text",
            text: `⚠️ [User Confirmation Required for File Save]\n- Target: \`${host.id}:${preview.filePath}\`\n- Backup: \`${preview.filePath}.fleetops.bak\`\n- Changes: +${preview.added} / -${preview.removed} lines\n\n\`\`\`diff\n${preview.diff}\n\`\`\`\n\nShow this diff to the user and re-call with \`confirmMutating: true\` once approved.`
          }
        ]
      };
    }

    const saved = await saveRemoteEditedFile(host, preview.filePath, args.content);
    audit.record({
      action: "file_explorer",
      targets: [host.id],
      detail: `Saved ${preview.filePath} (+${preview.added}/-${preview.removed}, .fleetops.bak created)`,
      safetyTier: "MUTATING_CONFIRM",
      status: saved.ok ? "executed" : "failed"
    });
    if (!saved.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: `🔴 Failed to write \`${preview.filePath}\`: ${scrub(saved.stderr)}` }]
      };
    }
    return {
      content: [
        {
          type: "text",
          text: `🟢 Saved \`${host.id}:${preview.filePath}\` (+${preview.added} / -${preview.removed} lines; previous version backed up to \`${preview.filePath}.fleetops.bak\`).`
        }
      ]
    };
  }
);

// 19. G2: Command Snippets & Multi-Host Playbooks (+ Natural-Language Command Synthesis)
server.registerTool(
  "fleet_snippets",
  {
    title: "Manage, Generate & Run Multi-Host Command Snippets / Playbooks",
    description:
      "List curated built-in & custom Linux/Docker/Nginx/Systemd operational command snippets, synthesize safe POSIX commands from a natural-language text description ('generate'), save or delete custom reusable snippets, or execute a snippet concurrently across selected hosts or role tags.",
    inputSchema: {
      action: z
        .enum(["list", "generate", "save", "delete", "run"])
        .describe("Snippet operation ('generate' turns a text description into a shell command)."),
      prompt: z
        .string()
        .optional()
        .describe(
          "Natural-language text description of the operational check (for 'generate', or auto-generates command in 'save' if 'command' is omitted)."
        ),
      snippetId: z.string().optional().describe("Snippet ID (required for 'delete' and 'run')."),
      title: z.string().optional().describe("Snippet title (for 'save')."),
      description: z.string().optional().describe("Short description for 'save'."),
      command: z.string().optional().describe("Shell command string (for 'save')."),
      category: z
        .enum(["system", "network", "docker", "logs", "custom"])
        .optional()
        .describe("Category for 'save'."),
      defaultTag: z.string().optional().describe("Optional default role tag (e.g., web, db)."),
      targets: z
        .array(z.string())
        .optional()
        .describe("Target host IDs or tag:<role> selectors for 'run'."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Required true after user approval if running a state-changing custom snippet.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();

    if (args.action === "list") {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(snippetMgr.listSnippets(), null, 2)
          }
        ]
      };
    }

    if (args.action === "generate") {
      const descText = args.prompt ?? args.description ?? "";
      const draft = generateSnippetFromDescription(descText, locale);
      if (!draft.ok) {
        return {
          isError: true,
          content: [{ type: "text", text: `🔴 ${draft.error ?? "Failed to generate command."}` }]
        };
      }
      return {
        content: [
          {
            type: "text",
            text: [
              `### Generated Command Snippet`,
              `- **Suggested Title**: ${draft.title}`,
              `- **Category**: \`${draft.category}\` · **Safety Tier**: \`${draft.safetyTier}\``,
              `- **Explanation**: ${draft.explanation}`,
              "",
              "```sh",
              draft.command,
              "```"
            ].join("\n")
          }
        ]
      };
    }

    if (args.action === "save") {
      let effectiveTitle = args.title?.trim() ?? "";
      let effectiveCommand = args.command?.trim() ?? "";
      let effectiveCategory = args.category;
      let effectiveTag = args.defaultTag;
      const effectiveDesc = args.description ?? args.prompt;

      if (!effectiveCommand && effectiveDesc) {
        const draft = generateSnippetFromDescription(effectiveDesc, locale);
        if (!draft.ok) {
          return {
            isError: true,
            content: [{ type: "text", text: `🔴 ${draft.error}` }]
          };
        }
        effectiveCommand = draft.command;
        if (!effectiveTitle) effectiveTitle = draft.title;
        if (!effectiveCategory) effectiveCategory = draft.category;
        if (!effectiveTag && draft.defaultTag) effectiveTag = draft.defaultTag;
      }

      if (!effectiveTitle || !effectiveCommand) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: "`title` + `command` (or a natural-language `prompt` / `description`) are required for `save`."
            }
          ]
        };
      }
      try {
        const saved = snippetMgr.saveCustomSnippet({
          id: args.snippetId,
          title: effectiveTitle,
          description: effectiveDesc,
          command: effectiveCommand,
          category: effectiveCategory,
          defaultTag: effectiveTag
        });
        return {
          content: [
            {
              type: "text",
              text: `🟢 Saved snippet \`${saved.id}\` (**${saved.title}**, tier: \`${saved.safetyTier}\`):\n\`\`\`sh\n${saved.command}\n\`\`\``
            }
          ]
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: "text", text: `🔴 ${err instanceof Error ? err.message : String(err)}` }]
        };
      }
    }

    if (args.action === "delete") {
      if (!args.snippetId) {
        return { isError: true, content: [{ type: "text", text: "`snippetId` is required." }] };
      }
      const ok = snippetMgr.deleteCustomSnippet(args.snippetId);
      return {
        content: [
          {
            type: "text",
            text: ok
              ? `Deleted custom snippet \`${args.snippetId}\`.`
              : `Custom snippet \`${args.snippetId}\` was not found (built-in snippets cannot be deleted).`
          }
        ]
      };
    }

    // action === "run"
    if (!args.snippetId) {
      return { isError: true, content: [{ type: "text", text: "`snippetId` is required for `run`." }] };
    }
    const snip = snippetMgr.getSnippet(args.snippetId);
    if (!snip) {
      return { isError: true, content: [{ type: "text", text: `Snippet "${args.snippetId}" not found.` }] };
    }

    const hosts = inventory.resolveTargets({
      targets: args.targets,
      tag: !args.targets && snip.defaultTag ? snip.defaultTag : undefined
    });
    if (hosts.length === 0) {
      return { isError: true, content: [{ type: "text", text: "No target hosts matched." }] };
    }

    const verdict = classifyCommand(snip.command, locale);
    if (verdict.tier === "CRITICAL_BLOCKED") {
      return {
        isError: true,
        content: [{ type: "text", text: `🛑 [Blocked] ${verdict.reason}` }]
      };
    }
    if (verdict.tier === "MUTATING_CONFIRM") {
      const writeCheck = checkWriteAllowed(hosts, locale);
      if (!writeCheck.ok) {
        return { isError: true, content: [{ type: "text", text: writeCheck.errorText! }] };
      }
      if (!args.confirmMutating) {
        return {
          content: [
            {
              type: "text",
              text: `⚠️ [Confirmation Required] Snippet **${snip.title}** executes mutating command \`${snip.command}\` on ${hosts.map((h) => `\`${h.id}\``).join(", ")}. Obtain user approval and re-call with \`confirmMutating: true\`.`
            }
          ]
        };
      }
    }

    const started = Date.now();
    const results = await runAcrossHosts(hosts, 6, (h) =>
      execOnHost(h, snip.command, { timeoutMs: 25_000 })
    );
    audit.record({
      action: "snippet_run",
      targets: hosts.map((h) => h.id),
      detail: `Snippet "${snip.title}" (${snip.id})`,
      safetyTier: verdict.tier,
      status: "executed",
      durationMs: Date.now() - started
    });

    const blocks = results.map(
      (r) =>
        `#### \`${r.hostId}\` — ${r.ok ? "🟢 OK" : `🔴 Exit ${r.exitCode}`} (${r.durationMs}ms)\n\`\`\`\n${scrub(((r.stdout || "") + (r.stderr ? `\n${r.stderr}` : "")).trim()) || "(no output)"}\n\`\`\``
    );

    return {
      content: [
        {
          type: "text",
          text: `### Snippet Result: **${snip.title}** (\`${snip.id}\`)\n\n${blocks.join("\n\n")}`
        }
      ]
    };
  }
);

// 20. G3: Disk Space Analyzer & Safe Cleanup Wizard
server.registerTool(
  "fleet_disk_cleanup",
  {
    title: "Analyze Reclaimable Disk Space & Run Safe Cleanup Wizard",
    description:
      "Perform a 100% read-only scan of root disk/inode utilization, largest /var directories, and estimated reclaimable disk space across 4 safe categories (docker_unused, journal_logs, pkg_cache, rotated_logs), or execute whitelisted cleanup with exact MB freed measurement.",
    inputSchema: {
      action: z.enum(["analyze", "clean"]).describe("'analyze' (read-only) or 'clean' (requires confirmMutating)."),
      hostId: z.string().describe("Target remote host ID."),
      categories: z
        .array(z.enum(["docker_unused", "journal_logs", "pkg_cache", "rotated_logs"]))
        .optional()
        .describe("Categories to clean when action='clean' (docker volumes are never pruned)."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Set true only after user explicitly approves cleaning the selected categories.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const host = inventory.listHosts().find((h) => h.id === args.hostId);
    if (!host) {
      return { isError: true, content: [{ type: "text", text: `Host "${args.hostId}" not found.` }] };
    }

    if (args.action === "analyze") {
      const started = Date.now();
      const rep = await analyzeHostDiskUsage(host);
      audit.record({
        action: "disk_cleanup",
        targets: [host.id],
        detail: `Disk analysis (est reclaimable: ${rep.totalEstimatedReclaimableMb} MB)`,
        safetyTier: "SAFE_READ",
        status: rep.ok ? "executed" : "failed",
        durationMs: Date.now() - started
      });
      if (!rep.ok) {
        return { isError: true, content: [{ type: "text", text: `🔴 ${scrub(rep.error ?? "Failed")}` }] };
      }

      const catLines = rep.categories.map(
        (c) =>
          `- **\`${c.id}\`** (${c.label}): **~${c.reclaimableMb} MB** — ${c.detail}`
      );
      const dirLines = rep.topVarDirs.map((d) => `- \`${d.path}\`: **${d.sizeMb} MB**`);

      return {
        content: [
          {
            type: "text",
            text: [
              `### Disk Space Analysis: \`${host.id}\``,
              `- **Root Filesystem \`/\`**: **${rep.rootUsedGb} / ${rep.rootTotalGb} GB (${rep.rootPercent}%)** (${rep.rootAvailGb} GB free, Inodes: ${rep.inodePercent}%)`,
              `- **Estimated Safely Reclaimable**: **~${rep.totalEstimatedReclaimableMb} MB**`,
              "",
              "#### Safe Cleanup Categories",
              ...catLines,
              "",
              "#### Largest `/var` Directories",
              ...(dirLines.length > 0 ? dirLines : ["- *(unavailable)*"])
            ].join("\n")
          }
        ]
      };
    }

    // action === "clean"
    const cats = (args.categories ?? []) as CleanupCategoryId[];
    if (cats.length === 0) {
      return {
        isError: true,
        content: [{ type: "text", text: "Provide at least one category in `categories` for `clean`." }]
      };
    }

    const writeCheck = checkWriteAllowed([host], locale);
    if (!writeCheck.ok) {
      return { isError: true, content: [{ type: "text", text: writeCheck.errorText! }] };
    }

    if (!args.confirmMutating) {
      return {
        content: [
          {
            type: "text",
            text: `⚠️ [User Confirmation Required for Disk Cleanup]\n- Host: \`${host.id}\`\n- Categories: \`${cats.join(", ")}\` *(Docker volumes are strictly preserved)*\n\nAsk the user to confirm, then re-call with \`confirmMutating: true\`.`
          }
        ]
      };
    }

    const started = Date.now();
    const cleaned = await cleanHostDiskCategories(host, cats);
    audit.record({
      action: "disk_cleanup",
      targets: [host.id],
      detail: `Cleaned [${cleaned.categoriesCleaned.join(", ")}] -> freed ${cleaned.freedMb} MB`,
      safetyTier: "MUTATING_CONFIRM",
      status: cleaned.ok ? "executed" : "failed",
      durationMs: Date.now() - started
    });

    return {
      content: [
        {
          type: "text",
          text: [
            `### Disk Cleanup Complete on \`${host.id}\``,
            `- **Categories Cleaned**: \`${cleaned.categoriesCleaned.join(", ")}\``,
            `- **Measured Space Freed**: **${cleaned.freedMb} MB** (Used before: ${cleaned.beforeUsedMb} MB → after: ${cleaned.afterUsedMb} MB)`,
            ...cleaned.logs.map(
              (l) => `- \`${l.category}\`: ${l.ok ? "🟢 OK" : "🔴 Error"} ${l.output ? `— \`${scrub(l.output).split("\n")[0]}\`` : ""}`
            )
          ].join("\n")
        }
      ]
    };
  }
);

// 21. G4: HTTPS / SSL Certificate Expiry Radar & HTTP Endpoint Probe
server.registerTool(
  "fleet_ssl_radar",
  {
    title: "HTTPS / SSL Certificate Expiry Radar & Domain Discovery",
    description:
      "Auto-discover hosted domains from remote Nginx/OpenResty/1Panel/Caddy server configs, manage monitored HTTPS endpoints, and probe HTTP status, latency, TLS certificate issuer, expiration date, and days remaining (<14d warning, <7d critical).",
    inputSchema: {
      action: z
        .enum(["list", "add", "remove", "discover_from_host", "probe"])
        .describe("SSL Radar operation."),
      domains: z
        .array(z.string())
        .optional()
        .describe("Domain names or HTTPS URLs (for 'add', 'remove', or ad-hoc 'probe')."),
      hostId: z
        .string()
        .optional()
        .describe("Host ID to discover Nginx/Caddy domains from (for 'discover_from_host') or probe via."),
      autoAddDiscovered: z
        .boolean()
        .optional()
        .describe("Automatically add discovered domains to the persistent radar list (default true).")
    }
  },
  async (args) => {
    const hosts = inventory.listHosts();
    const hostsMap = new Map(hosts.map((h) => [h.id, h]));

    if (args.action === "list") {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                endpoints: sslMgr.listEndpoints(),
                latestResults: Object.fromEntries(sslResultsCache)
              },
              null,
              2
            )
          }
        ]
      };
    }

    if (args.action === "add") {
      if (!args.domains || args.domains.length === 0) {
        return { isError: true, content: [{ type: "text", text: "`domains` array is required." }] };
      }
      const added = sslMgr.addEndpoints(
        args.domains.map((d) => ({
          domainOrUrl: d,
          viaHostId: args.hostId,
          source: "manual" as const
        }))
      );
      return {
        content: [
          {
            type: "text",
            text: `Added ${added.length} HTTPS endpoint(s): ${added.map((a) => `\`${a.id}\``).join(", ") || "none valid"}.`
          }
        ]
      };
    }

    if (args.action === "remove") {
      for (const d of args.domains ?? []) {
        sslMgr.removeEndpoint(d);
      }
      return { content: [{ type: "text", text: `Removed specified domain(s) from SSL Radar.` }] };
    }

    if (args.action === "discover_from_host") {
      const targetHosts = args.hostId
        ? hosts.filter((h) => h.id === args.hostId)
        : hosts.slice(0, 8);
      if (targetHosts.length === 0) {
        return { isError: true, content: [{ type: "text", text: "No matching host found." }] };
      }
      const lines: string[] = ["### Discovered Web Domains"];
      for (const h of targetHosts) {
        const disc = await discoverDomainsFromHost(h);
        if (!disc.ok) {
          lines.push(`- \`${h.id}\`: 🔴 ${scrub(disc.error ?? "Failed")}`);
          continue;
        }
        if (args.autoAddDiscovered !== false && disc.domains.length > 0) {
          sslMgr.addEndpoints(
            disc.domains.map((dom) => ({
              domainOrUrl: dom,
              viaHostId: h.id,
              source: "discovered" as const
            }))
          );
        }
        lines.push(
          `- \`${h.id}\`: ${disc.domains.length > 0 ? disc.domains.map((d) => `\`${d}\``).join(", ") : "*(no FQDNs found in Nginx/Caddy configs)*"}`
        );
      }
      audit.record({
        action: "ssl_radar",
        targets: targetHosts.map((h) => h.id),
        detail: "Auto-discovered web server domains",
        safetyTier: "SAFE_READ",
        status: "executed"
      });
      return { content: [{ type: "text", text: lines.join("\n") }] };
    }

    // action === "probe"
    const viaOverride = args.hostId ? hostsMap.get(args.hostId) : undefined;
    const fallbackHost = viaOverride ?? hosts[0];

    const targetsToProbe: Array<{
      domain: string;
      port: number;
      path: string;
      viaHost?: FleetHost;
    }> = [];

    if (args.domains && args.domains.length > 0) {
      for (const raw of args.domains) {
        const parsed = normalizeDomainInput(raw);
        if (parsed) {
          targetsToProbe.push({ ...parsed, viaHost: viaOverride });
        }
      }
    } else {
      for (const ep of sslMgr.listEndpoints()) {
        targetsToProbe.push({
          domain: ep.domain,
          port: ep.port,
          path: ep.path,
          viaHost: viaOverride ?? (ep.viaHostId ? hostsMap.get(ep.viaHostId) : undefined)
        });
      }
    }

    if (targetsToProbe.length === 0) {
      return {
        content: [
          {
            type: "text",
            text: "No domains configured yet. Pass `domains: ['example.com']` or run `action: 'discover_from_host'` first."
          }
        ]
      };
    }

    const results: SslProbeResult[] = [];
    for (const item of targetsToProbe) {
      const r = await probeSslEndpoint(
        { domain: item.domain, port: item.port, path: item.path },
        { viaHost: item.viaHost, fallbackHost }
      );
      sslResultsCache.set(r.id, r);
      results.push(r);
    }

    audit.record({
      action: "ssl_radar",
      targets: results.map((r) => r.domain),
      detail: `Probed ${results.length} HTTPS/SSL endpoint(s)`,
      safetyTier: "SAFE_READ",
      status: "executed"
    });

    const rows = results.map((r) => {
      const badge =
        r.level === "healthy"
          ? "🟢 Healthy"
          : r.level === "warning"
            ? "🟡 Expiring (<14d)"
            : r.level === "critical"
              ? "🔴 Critical (<7d)"
              : "🔴 Error";
      return `| \`${r.domain}:${r.port}\` | ${badge} | ${r.httpStatus ?? "-"} | ${r.latencyMs}ms | **${r.daysRemaining !== null ? `${r.daysRemaining}d` : "-"}** | ${r.validTo ? r.validTo.slice(0, 10) : "-"} | ${r.issuer ? r.issuer.replace(/\|/g, "/") : r.error ?? "-"} |`;
    });

    return {
      content: [
        {
          type: "text",
          text: [
            "### HTTPS / SSL Certificate Expiry Radar",
            "",
            "| Endpoint | Status | HTTP | Latency | Days Left | Valid Until | Issuer / Note |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ...rows
          ].join("\n")
        }
      ]
    };
  }
);

// 22. G5: Interactive Container & Service Lifecycle Control + Live Log Viewer
server.registerTool(
  "fleet_container_service_action",
  {
    title: "Fetch Container / Service Logs or Guarded Lifecycle Control",
    description:
      "Read recent timestamped Docker/Podman container or systemd/OpenRC service logs (with automatic secret redaction), or perform guarded start / stop / restart / reload lifecycle actions (requires confirmMutating: true; blocks stopping sshd).",
    inputSchema: {
      action: z
        .enum(["logs", "restart", "start", "stop", "reload"])
        .describe("'logs' (read-only) or lifecycle operation."),
      hostId: z.string().describe("Target remote host ID."),
      targetType: z.enum(["container", "service"]).describe("Target unit type."),
      targetName: z.string().describe("Container name or service unit name (e.g., nginx, postiz)."),
      tailLines: z
        .number()
        .int()
        .min(20)
        .max(500)
        .optional()
        .describe("Number of log lines to fetch for 'logs' (default 120)."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Required true after explicit user confirmation for start/stop/restart/reload.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const host = inventory.listHosts().find((h) => h.id === args.hostId);
    if (!host) {
      return { isError: true, content: [{ type: "text", text: `Host "${args.hostId}" not found.` }] };
    }

    if (args.action === "logs") {
      const logRes = await fetchTargetLogs(
        host,
        args.targetType,
        args.targetName,
        args.tailLines ?? 120,
        inventory.getRedactSecrets()
      );
      audit.record({
        action: "host_inspect",
        targets: [host.id],
        detail: `Read ${args.targetType} logs: ${args.targetName} (${logRes.tailLines} lines)`,
        safetyTier: "SAFE_READ",
        status: logRes.ok ? "executed" : "failed"
      });
      if (!logRes.ok) {
        return {
          isError: true,
          content: [{ type: "text", text: `🔴 ${scrub(logRes.error ?? "Failed to read logs")}` }]
        };
      }
      return {
        content: [
          {
            type: "text",
            text: `### Logs: \`${host.id}\` · ${args.targetType} \`${args.targetName}\` (last ${logRes.tailLines} lines)\n\n\`\`\`\n${logRes.logs || "(empty log output)"}\n\`\`\``
          }
        ]
      };
    }

    // Lifecycle operation
    if (
      args.targetType === "service" &&
      args.action === "stop" &&
      /^(ssh|sshd|networking|systemd-networkd|networkmanager)(\.service)?$/i.test(
        args.targetName.trim()
      )
    ) {
      audit.record({
        action: "lifecycle_control",
        targets: [host.id],
        detail: `Blocked stop ${args.targetName}`,
        safetyTier: "CRITICAL_BLOCKED",
        status: "blocked",
        reason: "Protected SSH/network access service"
      });
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `🛑 [Fleet Ops Guardrail Blocked] Refusing to stop critical remote access service \`${args.targetName}\`.`
          }
        ]
      };
    }

    const writeCheck = checkWriteAllowed([host], locale);
    if (!writeCheck.ok) {
      return { isError: true, content: [{ type: "text", text: writeCheck.errorText! }] };
    }

    if (!args.confirmMutating) {
      return {
        content: [
          {
            type: "text",
            text: `⚠️ [User Confirmation Required]\n- Host: \`${host.id}\`\n- Action: **${args.action.toUpperCase()}** ${args.targetType} \`${args.targetName}\`\n\nAsk the user for confirmation, then re-call with \`confirmMutating: true\`.`
          }
        ]
      };
    }

    const res = await controlTargetLifecycle(
      host,
      args.targetType,
      args.targetName,
      args.action as LifecycleOperation
    );
    audit.record({
      action: "lifecycle_control",
      targets: [host.id],
      detail: `${args.action} ${args.targetType} ${args.targetName}`,
      safetyTier: "MUTATING_CONFIRM",
      status: res.ok ? "executed" : "failed",
      reason: res.error
    });

    if (!res.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: `🔴 Failed to ${args.action} \`${args.targetName}\`: ${scrub(res.error ?? "")}` }]
      };
    }
    return {
      content: [
        {
          type: "text",
          text: `🟢 Executed **${args.action}** on ${args.targetType} \`${args.targetName}\` (\`${host.id}\`).\n${res.output ? `\n\`\`\`\n${res.output}\n\`\`\`` : ""}`
        }
      ]
    };
  }
);

// 23. G6: 1-Click SSH Key Onboarding & Connection Doctor
server.registerTool(
  "fleet_ssh_doctor",
  {
    title: "SSH Key Onboarding & Connection Failure Doctor",
    description:
      "Inspect local ~/.ssh public keys and file permissions (never reads private keys), generate a dedicated non-passphrase Ed25519 keypair (~/.ssh/id_ed25519_fleetops) without overwriting existing keys, build copy-ready ssh-copy-id / ~/.ssh/config snippets, or diagnose verbose SSH connection failures for a host.",
    inputSchema: {
      action: z
        .enum(["inspect_local", "generate_key", "diagnose_host"])
        .describe("SSH Doctor operation."),
      hostId: z
        .string()
        .optional()
        .describe("Host ID to diagnose when action='diagnose_host'."),
      sampleHostname: z
        .string()
        .optional()
        .describe("Optional server IP/hostname to generate copy-ready ssh-copy-id & ~/.ssh/config commands."),
      sampleUser: z.string().optional().describe("Optional SSH username (default root)."),
      samplePort: z.number().int().min(1).max(65535).optional().describe("Optional SSH port (default 22)."),
      keyComment: z.string().optional().describe("Optional key comment for 'generate_key'.")
    }
  },
  async (args) => {
    if (args.action === "inspect_local") {
      const rep = await inspectLocalSshSetup(
        args.sampleHostname
          ? {
              hostname: args.sampleHostname,
              user: args.sampleUser,
              port: args.samplePort
            }
          : undefined
      );
      return {
        content: [{ type: "text", text: JSON.stringify(rep, null, 2) }]
      };
    }

    if (args.action === "generate_key") {
      const gen = await generateFleetOpsSshKey(args.keyComment);
      audit.record({
        action: "ssh_doctor",
        targets: ["local"],
        detail: `SSH key check/gen (${gen.keyName}, created=${gen.created})`,
        safetyTier: "SAFE_READ",
        status: gen.ok ? "executed" : "failed"
      });
      if (!gen.ok) {
        return { isError: true, content: [{ type: "text", text: `🔴 ${gen.error}` }] };
      }
      return {
        content: [
          {
            type: "text",
            text: [
              gen.created
                ? `🟢 Created new Ed25519 SSH keypair at \`${gen.privateKeyPath}\`.`
                : `ℹ️ Existing Fleet Ops Ed25519 keypair preserved at \`${gen.privateKeyPath}\`.`,
              `- **Public Key (\`${gen.publicKeyPath}\`)**:`,
              `\`\`\`\n${gen.publicKeyText}\n\`\`\``
            ].join("\n")
          }
        ]
      };
    }

    // diagnose_host
    if (!args.hostId) {
      return {
        isError: true,
        content: [{ type: "text", text: "`hostId` is required for `diagnose_host`." }]
      };
    }
    const host = inventory.listHosts().find((h) => h.id === args.hostId);
    if (!host) {
      return { isError: true, content: [{ type: "text", text: `Host "${args.hostId}" not found.` }] };
    }
    const diag = await diagnoseHostSshConnection(host);
    audit.record({
      action: "ssh_doctor",
      targets: [host.id],
      detail: `Diagnosed SSH connection -> ${diag.category}`,
      safetyTier: "SAFE_READ",
      status: diag.ok ? "executed" : "failed"
    });

    return {
      content: [
        {
          type: "text",
          text: [
            `### SSH Connection Diagnosis: \`${host.id}\` (\`${diag.hostname}:${diag.port}\`)`,
            `- **Verdict**: ${diag.ok ? "🟢 **Connected & Authenticated**" : `🔴 **${diag.category}**`}`,
            `- **Summary**: ${diag.summary}`,
            ...(diag.suggestedFixes.length > 0
              ? ["", "#### Recommended Remediation", ...diag.suggestedFixes.map((f) => `- ${f}`)]
              : []),
            "",
            "#### Verbose Handshake Excerpt",
            `\`\`\`\n${scrub(diag.diagnosticExcerpt)}\n\`\`\``
          ].join("\n")
        }
      ]
    };
  }
);

// 24. G7: Visual Crontab & Systemd Timers Manager
server.registerTool(
  "fleet_cron_manager",
  {
    title: "Inspect & Safely Manage Crontab Jobs and Systemd Timers",
    description:
      "List user crontab jobs, /etc/crontab + /etc/cron.d/* system jobs, and active systemd timers with human-readable schedule translations, or preview/upsert/remove managed user crontab entries (# [fleetops:<idTag>]) with Unified Diff and automatic ~/.fleetops-crontab.bak backup.",
    inputSchema: {
      action: z
        .enum(["list", "preview_upsert", "upsert", "remove"])
        .describe("Cron manager operation."),
      hostId: z.string().describe("Target remote host ID."),
      idTag: z
        .string()
        .optional()
        .describe("Managed job identifier (2-48 alphanumeric/hyphen/underscore chars, e.g. 'nightly-db-backup')."),
      schedule: z
        .string()
        .optional()
        .describe("5-field cron expression (e.g. '0 3 * * *') or @daily/@hourly macro."),
      command: z.string().optional().describe("Single-line cron command for 'preview_upsert' or 'upsert'."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Required true after user confirms the Unified Diff for 'upsert' or 'remove'.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
    const host = inventory.listHosts().find((h) => h.id === args.hostId);
    if (!host) {
      return { isError: true, content: [{ type: "text", text: `Host "${args.hostId}" not found.` }] };
    }

    if (args.action === "list") {
      const rep = await listHostCronAndTimers(host, locale);
      audit.record({
        action: "cron_manage",
        targets: [host.id],
        detail: `Listed cron & systemd timers (${rep.userCronJobs.length} user, ${rep.systemCronJobs.length} system, ${rep.systemdTimers.length} timers)`,
        safetyTier: "SAFE_READ",
        status: rep.ok ? "executed" : "failed"
      });
      if (!rep.ok) {
        return { isError: true, content: [{ type: "text", text: `🔴 ${scrub(rep.error ?? "Failed")}` }] };
      }

      const lines: string[] = [`### Scheduled Tasks & Timers on \`${host.id}\``];
      lines.push(`\n#### User Crontab (${rep.userCronJobs.length})`);
      if (rep.userCronJobs.length === 0) {
        lines.push("*(No user crontab entries)*");
      } else {
        for (const j of rep.userCronJobs) {
          lines.push(
            `- \`${j.schedule}\` (${j.humanSchedule})${j.managedTag ? ` **[tag: ${j.managedTag}]**` : ""} → \`${scrub(j.command)}\``
          );
        }
      }

      lines.push(`\n#### System Cron \`/etc/crontab\` & \`/etc/cron.d/*\` (${rep.systemCronJobs.length})`);
      if (rep.systemCronJobs.length === 0) {
        lines.push("*(No system cron entries)*");
      } else {
        for (const j of rep.systemCronJobs.slice(0, 25)) {
          lines.push(
            `- \`${j.schedule}\` (${j.humanSchedule}) as \`${j.runAsUser ?? "root"}\` in \`${j.sourceFile}\` → \`${scrub(j.command)}\``
          );
        }
      }

      lines.push(`\n#### Active Systemd Timers (${rep.systemdTimers.length})`);
      if (rep.systemdTimers.length === 0) {
        lines.push("*(No systemd timers listed)*");
      } else {
        for (const tmr of rep.systemdTimers.slice(0, 20)) {
          lines.push(`- \`${tmr.unit}\` → activates \`${tmr.activates}\` (Next: ${tmr.nextRun})`);
        }
      }

      return { content: [{ type: "text", text: lines.join("\n") }] };
    }

    if (!args.idTag) {
      return { isError: true, content: [{ type: "text", text: "`idTag` is required." }] };
    }

    if (args.action === "preview_upsert") {
      if (!args.schedule || !args.command) {
        return {
          isError: true,
          content: [{ type: "text", text: "`schedule` and `command` are required." }]
        };
      }
      const prev = await mutateUserCronEntry(host, {
        mode: "preview",
        op: "upsert",
        idTag: args.idTag,
        schedule: args.schedule,
        command: args.command
      });
      if (!prev.ok) {
        return { isError: true, content: [{ type: "text", text: `🔴 ${prev.error}` }] };
      }
      return {
        content: [
          {
            type: "text",
            text: `### Crontab Diff Preview (\`${host.id}\`, schedule: ${prev.humanSchedule})\n\n\`\`\`diff\n${scrub(prev.diff ?? "")}\n\`\`\``
          }
        ]
      };
    }

    const writeCheck = checkWriteAllowed([host], locale);
    if (!writeCheck.ok) {
      return { isError: true, content: [{ type: "text", text: writeCheck.errorText! }] };
    }

    if (args.action === "upsert") {
      if (!args.schedule || !args.command) {
        return {
          isError: true,
          content: [{ type: "text", text: "`schedule` and `command` are required for `upsert`." }]
        };
      }
      const prev = await mutateUserCronEntry(host, {
        mode: args.confirmMutating ? "apply" : "preview",
        op: "upsert",
        idTag: args.idTag,
        schedule: args.schedule,
        command: args.command
      });
      if (!prev.ok) {
        return { isError: true, content: [{ type: "text", text: `🔴 ${prev.error}` }] };
      }
      if (!args.confirmMutating) {
        return {
          content: [
            {
              type: "text",
              text: `⚠️ [User Confirmation Required for Crontab Update]\n- Host: \`${host.id}\`\n- Tag: \`${args.idTag}\`\n- Schedule: \`${args.schedule}\` (${prev.humanSchedule})\n\n\`\`\`diff\n${scrub(prev.diff ?? "")}\n\`\`\`\n\nPresent this diff to the user and re-call with \`confirmMutating: true\` once approved.`
            }
          ]
        };
      }
      audit.record({
        action: "cron_manage",
        targets: [host.id],
        detail: `Upserted cron [${args.idTag}]: ${args.schedule} ${scrub(args.command)}`,
        safetyTier: "MUTATING_CONFIRM",
        status: "executed"
      });
      return {
        content: [
          {
            type: "text",
            text: `🟢 Updated managed cron job \`${args.idTag}\` on \`${host.id}\` (${prev.humanSchedule}; previous crontab backed up to \`~/.fleetops-crontab.bak\`).`
          }
        ]
      };
    }

    // remove
    const rem = await mutateUserCronEntry(host, {
      mode: args.confirmMutating ? "apply" : "preview",
      op: "remove",
      idTag: args.idTag
    });
    if (!rem.ok) {
      return { isError: true, content: [{ type: "text", text: `🔴 ${rem.error}` }] };
    }
    if (!args.confirmMutating) {
      return {
        content: [
          {
            type: "text",
            text: `⚠️ [User Confirmation Required to Remove Cron Job \`${args.idTag}\`]\n\n\`\`\`diff\n${scrub(rem.diff ?? "")}\n\`\`\`\n\nRe-call with \`confirmMutating: true\` after user approval.`
          }
        ]
      };
    }
    audit.record({
      action: "cron_manage",
      targets: [host.id],
      detail: `Removed managed cron [${args.idTag}]`,
      safetyTier: "MUTATING_CONFIRM",
      status: "executed"
    });
    return {
      content: [
        {
          type: "text",
          text: `🟢 Removed managed cron job \`${args.idTag}\` from \`${host.id}\` (backup saved at \`~/.fleetops-crontab.bak\`).`
        }
      ]
    };
  }
);

// 25. G8: Visual Firewall Rules Viewer & Exportable Fleet Health/Security Report
server.registerTool(
  "fleet_firewall_and_report",
  {
    title: "Inspect Host Firewall Rules & Export Fleet Health/Security Report",
    description:
      "Parse active host firewall rules (ufw, firewalld, iptables, nftables) with automatic risk alerts on publicly exposed database/VNC/Docker ports, or generate a shareable Markdown/HTML Fleet Health & Security Report across all servers.",
    inputSchema: {
      action: z
        .enum(["inspect_firewall", "export_report"])
        .describe("'inspect_firewall' for a single host or 'export_report' across the fleet."),
      hostId: z
        .string()
        .optional()
        .describe("Target host ID (required for 'inspect_firewall')."),
      targets: z
        .array(z.string())
        .optional()
        .describe("Optional host IDs or tag:<role> selectors for 'export_report'."),
      format: z
        .enum(["markdown", "html"])
        .optional()
        .describe("Export report format (default 'markdown')."),
      probeFresh: z
        .boolean()
        .optional()
        .describe("Actively probe live telemetry and security baseline before generating report (default true).")
    }
  },
  async (args) => {
    if (args.action === "inspect_firewall") {
      if (!args.hostId) {
        return {
          isError: true,
          content: [{ type: "text", text: "`hostId` is required for `inspect_firewall`." }]
        };
      }
      const host = inventory.listHosts().find((h) => h.id === args.hostId);
      if (!host) {
        return { isError: true, content: [{ type: "text", text: `Host "${args.hostId}" not found.` }] };
      }
      const fw = await inspectHostFirewall(host);
      audit.record({
        action: "firewall_inspect",
        targets: [host.id],
        detail: `Firewall inspection (${fw.engine}, active=${fw.active}, risky=${fw.riskyRuleCount})`,
        safetyTier: "SAFE_READ",
        status: fw.ok ? "executed" : "failed"
      });
      if (!fw.ok) {
        return { isError: true, content: [{ type: "text", text: `🔴 ${scrub(fw.error ?? "Failed")}` }] };
      }
      const rows = fw.rules.map(
        (r) =>
          `| ${r.num ?? "-"} | \`${r.target}\` | **${r.action}** (${r.direction}) | \`${r.source}\` | ${r.risky ? `🔴 **RISK**: ${r.riskReason}` : "🟢 OK"} |`
      );
      return {
        content: [
          {
            type: "text",
            text: [
              `### Host Firewall Inspection: \`${host.id}\``,
              `- **Engine**: \`${fw.engine}\` · **Active**: **${fw.active ? "YES" : "NO"}** · **Default Incoming Policy**: \`${fw.defaultIncomingPolicy}\``,
              `- **Wildcard Exposure Risks**: **${fw.riskyRuleCount}**`,
              "",
              "| # | Target / Port | Action | Source | Risk Assessment |",
              "| :--- | :--- | :--- | :--- | :--- |",
              ...(rows.length > 0 ? rows : ["| - | *(no parsed rules)* | - | - | - |"])
            ].join("\n")
          }
        ]
      };
    }

    // export_report
    const hosts = inventory.resolveTargets({ targets: args.targets });
    if (hosts.length === 0) {
      return { isError: true, content: [{ type: "text", text: "No hosts matched for report export." }] };
    }

    let securityReports: HostSecurityAuditReport[] = [];
    if (args.probeFresh !== false) {
      const probed = await runAcrossHosts(hosts, 6, (h) =>
        probeHostTelemetry(h, { timeoutMs: 10_000, connectTimeoutSec: 5 })
      );
      for (const p of probed) telemetryCache.set(p.hostId, p);
      history.recordBatch(probed);
      securityReports = await runAcrossHosts(hosts, 6, (h) => runSecurityAuditOnHost(h));
    }

    const format = args.format ?? "markdown";
    const report = generateExportableFleetReport({
      hosts,
      telemetry: hosts
        .map((h) => telemetryCache.get(h.id))
        .filter((v): v is HostTelemetry => Boolean(v)),
      securityReports,
      sslResults: Array.from(sslResultsCache.values()),
      format,
      locale: inventory.getLocale()
    });

    audit.record({
      action: "report_export",
      targets: hosts.map((h) => h.id),
      detail: `Generated ${format} Fleet Health & Security Report (${hosts.length} hosts)`,
      safetyTier: "SAFE_READ",
      status: "executed"
    });

    return {
      content: [
        {
          type: "text",
          text:
            format === "markdown"
              ? report.content
              : `Generated HTML report (\`${report.filename}\`):\n\n\`\`\`html\n${report.content}\n\`\`\``
        }
      ]
    };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  process.stderr.write(
    `Fleet Ops MCP server error: ${err instanceof Error ? err.stack : String(err)}\n`
  );
  process.exit(1);
});
