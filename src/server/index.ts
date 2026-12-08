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
import { normalizeLocale, type SupportedLocale } from "../shared/i18n.js";
import { classifyCommand, classifyRemoteWritePath } from "../shared/safety.js";
import { AuditLogger } from "./audit.js";
import { InventoryManager, type FleetHost } from "./inventory.js";
import {
  execOnHost,
  probeHostTelemetry,
  readRemoteFile,
  runAcrossHosts,
  transferFileScp,
  writeRemoteFile,
  type HostTelemetry
} from "./ssh.js";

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
const telemetryCache = new Map<string, HostTelemetry>();

const DASHBOARD_URI = "ui://fleet-ops/dashboard.html";

function tr(locale: SupportedLocale, en: string, zh: string, ja?: string): string {
  if (locale === "zh-CN") return zh;
  if (locale === "ja") return ja ?? en;
  return en;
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

function buildDashboardPayload(hosts: FleetHost[]) {
  const telemetry: Record<string, HostTelemetry> = {};
  for (const h of hosts) {
    const cached = telemetryCache.get(h.id);
    if (cached) telemetry[h.id] = cached;
  }

  const probedList = Object.values(telemetry);
  const onlineCount = probedList.filter((t) => t.reachable).length;
  const offlineCount = probedList.filter((t) => !t.reachable).length;
  const readOnlyCount = hosts.filter((h) => h.readOnly).length;

  return {
    generatedAt: new Date().toISOString(),
    locale: inventory.getLocale(),
    globalReadOnly: inventory.getGlobalReadOnly(),
    hosts,
    telemetry,
    recentAudit: audit.queryRecent(30),
    summary: {
      totalHosts: hosts.length,
      probedHosts: probedList.length,
      onlineCount,
      offlineCount,
      readOnlyCount
    }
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
  const lines: string[] = [
    tr(
      locale,
      `### Fleet Ops Status Overview (${hosts.length} host${hosts.length === 1 ? "" : "s"}, Global Read-Only: ${globalRo ? "ON" : "OFF"})`,
      `### Fleet Ops 集群状态概览（共 ${hosts.length} 台主机，全局只读：${globalRo ? "开启" : "关闭"}）`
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

const server = new McpServer({
  name: "fleet-ops",
  version: "1.0.0"
});

// 1. Register MCP App UI HTML Resource
registerAppResource(
  server,
  "Fleet Ops Dashboard",
  DASHBOARD_URI,
  {
    mimeType: RESOURCE_MIME_TYPE,
    description:
      "Interactive multi-host Linux server telemetry, inventory, and safety audit dashboard.",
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
      "Open the interactive Fleet Ops multi-host Linux server status dashboard (CPU, memory, disk, uptime, OS/init, read-only locks, and safety audit logs). Every argument is optional.",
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
      audit.record({
        action: "fleet_probe",
        targets: matched.map((h) => h.id),
        detail: `Dashboard telemetry probe (${matched.length} hosts)`,
        safetyTier: "SAFE_READ",
        status: "executed",
        durationMs: Date.now() - started
      });
    }

    const payload = buildDashboardPayload(allHosts);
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
      structuredContent: {
        ...payload,
        activeFilterTag: args?.tag ?? null,
        activeTargets: args?.targets ?? null
      }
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
        "set_locale"
      ]),
      targets: z.array(z.string()).optional(),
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
      locale: z.enum(["en", "zh-CN", "ja"]).optional()
    },
    _meta: {
      ui: {
        resourceUri: DASHBOARD_URI,
        visibility: ["app"]
      }
    }
  },
  async (args) => {
    if (args.action === "set_locale" && args.locale) {
      inventory.setLocale(normalizeLocale(args.locale));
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
      audit.record({
        action: "fleet_probe",
        targets: targets.map((h) => h.id),
        detail: `UI triggered live probe (${targets.length} hosts)`,
        safetyTier: "SAFE_READ",
        status: "executed",
        durationMs: Date.now() - started
      });
    }

    const allHosts = inventory.listHosts();
    const payload = buildDashboardPayload(allHosts);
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
      "List all remote Linux hosts discovered from ~/.ssh/config and Fleet Ops inventory, including role tags (web, db, gateway), jump hosts, and read-only lock states.",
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

// 5. Model Tool: Manage Host Inventory & Read-Only Locks
server.registerTool(
  "fleet_manage_host",
  {
    title: "Manage Fleet Host & Safety Policy",
    description:
      "Add or update a remote Linux server in the Fleet Ops inventory (tags, group, user, port, jumpHost, identityFile, readOnly lock), remove a custom host, or toggle per-host / global read-only protection.",
    inputSchema: {
      action: z
        .enum(["upsert", "remove", "set_readonly", "set_global_readonly"])
        .describe("Management operation to perform."),
      id: z
        .string()
        .optional()
        .describe(
          "Host alias / identifier (can match an existing ~/.ssh/config Host to attach tags or readOnly locks, or define a new host)."
        ),
      hostname: z.string().optional().describe("IP address or DNS hostname for custom hosts."),
      user: z.string().optional().describe("SSH login username."),
      port: z.number().int().min(1).max(65535).optional().describe("SSH port (default 22)."),
      identityFile: z
        .string()
        .optional()
        .describe("Optional path to SSH private key (e.g., ~/.ssh/id_ed25519)."),
      jumpHost: z.string().optional().describe("Optional ProxyJump bastion host."),
      tags: z.array(z.string()).optional().describe("Role/environment tags such as ['web', 'prod']."),
      group: z.string().optional().describe("Logical group name such as 'production' or 'edge'."),
      readOnly: z
        .boolean()
        .optional()
        .describe("Lock host (or global fleet) into strict read-only inspection mode."),
      notes: z.string().optional().describe("Short description or operational notes for this host.")
    }
  },
  async (args) => {
    const locale = inventory.getLocale();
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
      "Run an agentless POSIX /bin/sh health probe over SSH concurrently across one or multiple Linux hosts (compatible with Ubuntu/Debian, RHEL, Alpine musl, BusyBox, OpenWrt, and NAS). Returns CPU, load, RAM, disk, uptime, init system, failed systemd units, and running containers.",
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
      content: [
        {
          type: "text",
          text: JSON.stringify(verdict, null, 2)
        }
      ]
    };
  }
);

// 8. Model Tool: Multi-Host SSH Command Execution with Safety Guardrails
server.registerTool(
  "fleet_exec",
  {
    title: "Execute Command Across Remote Linux Hosts",
    description:
      "Execute a shell command concurrently across one or multiple remote Linux servers over standard OpenSSH with tiered safety guardrails. Read-only commands run immediately; mutating commands require explicit user approval (`confirmMutating: true`) and unlocked hosts; destructive commands (rm -rf /, mkfs, dd to block devices, iptables -F, stopping sshd) are hard-blocked.",
    inputSchema: {
      targets: z
        .array(z.string())
        .min(1)
        .describe("Target host IDs, 'all', or 'tag:<role>' selectors (e.g. ['web-1', 'web-2'] or ['tag:web'])."),
      command: z.string().min(1).describe("POSIX/Bash command to execute on each target host."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Set true ONLY AFTER asking the user and receiving explicit confirmation to run a state-changing command."),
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

    // Tier 1: Hard block critical destructive commands unconditionally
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

    // Tier 2: Check Read-Only locks and confirmation gate for mutating commands
    if (verdict.tier === "MUTATING_CONFIRM") {
      if (inventory.getGlobalReadOnly()) {
        audit.record({
          action: "ssh_exec",
          targets: hostIds,
          detail: args.command,
          safetyTier: verdict.tier,
          status: "blocked",
          reason: "Global Read-Only mode is active"
        });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: tr(
                locale,
                `🔒 [Global Read-Only Lock Active]\nCommand \`${args.command}\` is classified as state-changing (${verdict.reason}). Global Read-Only protection is currently enabled; unlock it in the Fleet Ops dashboard or via \`fleet_manage_host\` before running mutating operations.`,
                `🔒 [全局只读保护已开启]\n命令 \`${args.command}\` 被判定为变更操作（${verdict.reason}）。当前插件处于全局只读锁定状态，如需执行写操作，请先在 Fleet Ops 仪表盘或通过 \`fleet_manage_host\` 解除全局只读。`
              )
            }
          ]
        };
      }

      const lockedHosts = hosts.filter((h) => h.readOnly);
      if (lockedHosts.length > 0) {
        audit.record({
          action: "ssh_exec",
          targets: hostIds,
          detail: args.command,
          safetyTier: verdict.tier,
          status: "blocked",
          reason: `Read-only locked hosts: ${lockedHosts.map((h) => h.id).join(", ")}`
        });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: tr(
                locale,
                `🔒 [Host Read-Only Lock Blocked]\nThe following target host(s) are locked in Read-Only mode: ${lockedHosts.map((h) => `\`${h.id}\``).join(", ")}.\nReason: ${verdict.reason}\nExclude the read-only host(s) or ask the user for permission to unlock first.`,
                `🔒 [单机只读保护拦截]\n以下目标主机已开启只读锁定：${lockedHosts.map((h) => `\`${h.id}\``).join(", ")}。\n变更原因：${verdict.reason}\n请在排除只读主机或经用户同意解锁后再执行。`
              )
            }
          ]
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

    // Tier 3: Execute concurrently over OpenSSH
    const started = Date.now();
    const timeoutMs = (args.timeoutSec ?? 25) * 1000;
    const results = await runAcrossHosts(hosts, args.concurrency ?? 6, (h) =>
      execOnHost(h, args.command, { timeoutMs })
    );

    const exitCodes: Record<string, number | null> = {};
    for (const r of results) {
      exitCodes[r.hostId] = r.exitCode;
    }

    const allOk = results.every((r) => r.ok);
    audit.record({
      action: "ssh_exec",
      targets: hostIds,
      detail: args.command,
      safetyTier: verdict.tier,
      status: allOk ? "executed" : "failed",
      durationMs: Date.now() - started,
      exitCodes
    });

    const blocks = results.map((r) => {
      const badge = r.ok ? "🟢 EXIT 0" : `🔴 EXIT ${r.exitCode ?? "ERR"}`;
      const out = r.stdout.trim();
      const err = r.stderr.trim();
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
            `### Multi-Host Execution Result (\`${verdict.tier}\`, ${Date.now() - started}ms)\nCommand: \`${args.command}\``,
            `### 多机命令执行结果（\`${verdict.tier}\`，耗时 ${Date.now() - started}ms）\n命令：\`${args.command}\``
          )}\n\n${blocks.join("\n\n")}`
        }
      ]
    };
  }
);

// 9. Model Tool: Read Remote File Across Hosts
server.registerTool(
  "fleet_sftp_read",
  {
    title: "Read Remote File Across Linux Hosts",
    description:
      "Read a text configuration or log file from one or multiple remote Linux servers without installing any remote agent (useful for cross-node config diffing).",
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
          ? `#### \`${r.hostId}\` — \`${args.remotePath}\`\n\`\`\`text\n${r.stdout}\n\`\`\``
          : `#### \`${r.hostId}\` — 🔴 ${tr(locale, "Read failed", "读取失败")}\n\`\`\`text\n${r.stderr || `exit ${r.exitCode}`}\n\`\`\``
      )
      .join("\n\n");

    return {
      content: [{ type: "text", text: formatted }]
    };
  }
);

// 10. Model Tool: SFTP / SCP File Write, Upload & Multi-Host Download
server.registerTool(
  "fleet_sftp_transfer",
  {
    title: "Transfer or Write Files Over SFTP/SCP",
    description:
      "Download files from remote Linux hosts, or upload/write configuration files across multiple Linux servers with automatic .fleetops.bak backups, read-only host lock checks, and critical system path protection.",
    inputSchema: {
      operation: z
        .enum(["download", "upload", "write_text"])
        .describe(
          "File transfer mode: 'download' (remote -> local), 'upload' (local file -> remote), or 'write_text' (inline string -> remote file)."
        ),
      targets: z.array(z.string()).min(1).describe("Target host IDs or 'tag:<role>' selectors."),
      remotePath: z.string().min(1).describe("Remote file path."),
      localPath: z
        .string()
        .optional()
        .describe(
          "Local file path (required for 'upload' and 'download'; when downloading from multiple hosts, each host saves into <localPath>/<hostId>_<basename>)."
        ),
      textContent: z.string().optional().describe("UTF-8 text content when operation is 'write_text'."),
      createBackup: z
        .boolean()
        .optional()
        .describe("Create <remotePath>.fleetops.bak before overwriting when using 'write_text' (default true)."),
      confirmMutating: z
        .boolean()
        .optional()
        .describe("Required true after user approval for 'upload' and 'write_text' operations.")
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
          content: [
            {
              type: "text",
              text: tr(
                locale,
                "`localPath` is required when `operation` is `download`.",
                "执行 download 操作时必须提供 localPath。"
              )
            }
          ]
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
                  ? `- 🟢 \`${r.hostId}\`: ${tr(locale, "Downloaded", "已下载")} \`${args.remotePath}\` (${r.durationMs}ms)`
                  : `- 🔴 \`${r.hostId}\`: ${tr(locale, "Download failed", "下载失败")} — ${r.stderr.trim()}`
              )
              .join("\n")
          }
        ]
      };
    }

    const pathVerdict = classifyRemoteWritePath(args.remotePath, locale);
    if (pathVerdict.tier === "CRITICAL_BLOCKED") {
      audit.record({
        action: args.operation === "upload" ? "sftp_upload" : "sftp_write",
        targets: hostIds,
        detail: `${args.operation} -> ${args.remotePath}`,
        safetyTier: "CRITICAL_BLOCKED",
        status: "blocked",
        reason: pathVerdict.reason
      });
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `🛑 [${tr(locale, "SFTP Critical Path Blocked", "SFTP 高危路径拦截")}] ${pathVerdict.reason}`
          }
        ]
      };
    }

    if (inventory.getGlobalReadOnly() || hosts.some((h) => h.readOnly)) {
      const locked = inventory.getGlobalReadOnly()
        ? [tr(locale, "Global Read-Only", "全局只读")]
        : hosts.filter((h) => h.readOnly).map((h) => h.id);
      audit.record({
        action: args.operation === "upload" ? "sftp_upload" : "sftp_write",
        targets: hostIds,
        detail: `${args.operation} -> ${args.remotePath}`,
        safetyTier: "MUTATING_CONFIRM",
        status: "blocked",
        reason: `Read-only locked: ${locked.join(", ")}`
      });
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: tr(
              locale,
              `🔒 [Read-Only Lock Blocked] Target is locked (${locked.join(", ")}); blocked writing to \`${args.remotePath}\`.`,
              `🔒 [只读保护拦截] 目标处于只读锁定状态（${locked.join(", ")}），已阻止写入远端路径 \`${args.remotePath}\`。`
            )
          }
        ]
      };
    }

    if (!args.confirmMutating) {
      audit.record({
        action: args.operation === "upload" ? "sftp_upload" : "sftp_write",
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
              `⚠️ [User Confirmation Required for Remote File Write]\n- Operation: \`${args.operation}\`\n- Remote path: \`${args.remotePath}\`\n- Target hosts: ${hostIds.map((id) => `\`${id}\``).join(", ")}\n\nAsk the user for confirmation first, then re-call with \`confirmMutating: true\`.`,
              `⚠️ [需要用户确认远程文件写入]\n- 操作：\`${args.operation}\`\n- 远端路径：\`${args.remotePath}\`\n- 目标主机：${hostIds.map((id) => `\`${id}\``).join(", ")}\n\n请先征得用户同意，随后携带 \`confirmMutating: true\` 重新调用。`
            )
          }
        ]
      };
    }

    const started = Date.now();
    if (args.operation === "upload") {
      if (!args.localPath || !fs.existsSync(args.localPath)) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: tr(
                locale,
                `Local file does not exist: ${args.localPath ?? "(not provided)"}`,
                `本地文件不存在：${args.localPath ?? "(未提供)"}`
              )
            }
          ]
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
                  ? `- 🟢 \`${r.hostId}\`: ${tr(locale, "Uploaded to", "已上传至")} \`${args.remotePath}\` (${r.durationMs}ms)`
                  : `- 🔴 \`${r.hostId}\`: ${tr(locale, "Upload failed", "上传失败")} — ${r.stderr.trim()}`
              )
              .join("\n")
          }
        ]
      };
    }

    if (typeof args.textContent !== "string") {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: tr(
              locale,
              "`textContent` string is required when `operation` is `write_text`.",
              "执行 write_text 时必须提供 textContent 字符串。"
            )
          }
        ]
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
                ? `- 🟢 \`${r.hostId}\`: ${tr(locale, "Wrote", "已写入")} \`${args.remotePath}\`${
                    args.createBackup !== false
                      ? tr(locale, " (backed up .fleetops.bak)", "（已备份 .fleetops.bak）")
                      : ""
                  }`
                : `- 🔴 \`${r.hostId}\`: ${tr(locale, "Write failed", "写入失败")} — ${r.stderr.trim()}`
            )
            .join("\n")
        }
      ]
    };
  }
);

// 11. Model Tool: Query Safety Audit Logs
server.registerTool(
  "fleet_audit_logs",
  {
    title: "Query Fleet Ops Safety & Execution Audit Logs",
    description:
      "Read recent SSH command executions, SFTP transfers, policy changes, and blocked destructive command attempts from the persistent Fleet Ops audit log.",
    inputSchema: {
      limit: z
        .number()
        .int()
        .min(1)
        .max(200)
        .optional()
        .describe("Number of most recent entries (default 30)."),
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
