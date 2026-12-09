import type { Locale } from "../shared/i18n.js";
import type { HostDeepInspection } from "./inspector.js";
import type { FleetHost } from "./inventory.js";
import type { HostSecurityAuditReport } from "./security-audit.js";
import type { SslProbeResult } from "./ssl-radar.js";
import { execOnHost, type HostTelemetry } from "./ssh.js";

export interface FirewallRuleItem {
  num?: number;
  target: string;
  action: "ALLOW" | "DENY" | "REJECT" | "LIMIT" | "OTHER";
  direction: "IN" | "OUT" | "FWD";
  source: string;
  risky: boolean;
  riskReason?: string;
}

export interface HostFirewallReport {
  hostId: string;
  checkedAt: string;
  ok: boolean;
  error?: string;
  engine: "ufw" | "firewalld" | "nftables" | "iptables" | "none";
  active: boolean;
  defaultIncomingPolicy: string;
  rules: FirewallRuleItem[];
  riskyRuleCount: number;
  rawSummary: string;
}

const SENSITIVE_PORTS: Record<string, string> = {
  "2375": "Unencrypted Docker daemon socket exposed publicly",
  "3306": "MySQL / MariaDB database exposed to all IPs",
  "5432": "PostgreSQL database exposed to all IPs",
  "6379": "Redis datastore exposed to all IPs",
  "27017": "MongoDB exposed to all IPs",
  "9200": "Elasticsearch HTTP API exposed to all IPs",
  "11211": "Memcached exposed to all IPs",
  "5900": "VNC desktop port exposed to all IPs (use SSH tunnel instead)",
  "5901": "VNC desktop port exposed to all IPs (use SSH tunnel instead)",
  "6080": "noVNC web desktop port exposed to all IPs (use SSH tunnel instead)",
  "3389": "RDP port exposed to all IPs"
};

function evaluateRuleRisk(
  target: string,
  action: FirewallRuleItem["action"],
  source: string
): { risky: boolean; riskReason?: string } {
  if (action !== "ALLOW") return { risky: false };
  const lowerSrc = source.toLowerCase();
  const isWildcard =
    lowerSrc.includes("anywhere") ||
    lowerSrc === "0.0.0.0/0" ||
    lowerSrc === "::/0" ||
    lowerSrc === "*" ||
    lowerSrc === "any";
  if (!isWildcard) return { risky: false };

  for (const [port, reason] of Object.entries(SENSITIVE_PORTS)) {
    const re = new RegExp(`(^|[^0-9])${port}([^0-9]|$)`);
    if (re.test(target)) {
      return { risky: true, riskReason: reason };
    }
  }
  return { risky: false };
}

export const POSIX_FIREWALL_INSPECT_SCRIPT = `LC_ALL=C
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "^Status:"; then
  echo "ENGINE=ufw"
  ufw status verbose 2>/dev/null | head -n 6
  echo "===RULES==="
  ufw status numbered 2>/dev/null | head -n 80
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -qi "running"; then
  echo "ENGINE=firewalld"
  echo "Status: active"
  echo "===RULES==="
  firewall-cmd --list-all 2>/dev/null | head -n 60
elif command -v iptables >/dev/null 2>&1 && iptables -S INPUT >/dev/null 2>&1; then
  echo "ENGINE=iptables"
  iptables -S INPUT 2>/dev/null | head -n 60
elif command -v nft >/dev/null 2>&1 && nft list ruleset >/dev/null 2>&1; then
  echo "ENGINE=nftables"
  nft list ruleset 2>/dev/null | head -n 80
else
  echo "ENGINE=none"
fi
`;

/**
 * G8: Read-only visual parser for `ufw`, `firewalld`, `iptables`, and `nftables` rules with wildcard risk detection.
 */
export async function inspectHostFirewall(host: FleetHost): Promise<HostFirewallReport> {
  const checkedAt = new Date().toISOString();
  const res = await execOnHost(host, POSIX_FIREWALL_INSPECT_SCRIPT, {
    timeoutMs: 15_000,
    connectTimeoutSec: 6
  });

  if (!res.ok) {
    return {
      hostId: host.id,
      checkedAt,
      ok: false,
      error: (res.stderr || `SSH exited with code ${res.exitCode ?? "unknown"}`).trim(),
      engine: "none",
      active: false,
      defaultIncomingPolicy: "unknown",
      rules: [],
      riskyRuleCount: 0,
      rawSummary: ""
    };
  }

  const lines = res.stdout.split(/\r?\n/);
  const firstLine = (lines[0] ?? "").trim();
  const rawEngine = firstLine.startsWith("ENGINE=") ? firstLine.slice(7).trim() : "none";
  const engine: HostFirewallReport["engine"] =
    rawEngine === "ufw" ||
    rawEngine === "firewalld" ||
    rawEngine === "nftables" ||
    rawEngine === "iptables"
      ? rawEngine
      : "none";

  const bodyText = lines.slice(1).join("\n").trim();
  const rules: FirewallRuleItem[] = [];
  let active = false;
  let defaultIncomingPolicy = "unknown";

  if (engine === "ufw") {
    const [headPart = "", rulesPart = ""] = bodyText.split("===RULES===");
    active = /Status:\s*active/i.test(headPart);
    const defMatch = headPart.match(/Default:\s*([a-zA-Z]+)\s*\(incoming\)/i);
    if (defMatch) defaultIncomingPolicy = defMatch[1].toLowerCase();

    for (const rawLine of rulesPart.split(/\r?\n/)) {
      // Example: [ 1] 22/tcp                     ALLOW IN    Anywhere
      const m = rawLine.match(
        /^\[\s*(\d+)\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)?\s*(.+)$/i
      );
      if (!m) continue;
      const num = Number.parseInt(m[1], 10);
      const target = m[2].trim();
      const actUpper = m[3].toUpperCase() as FirewallRuleItem["action"];
      const dirUpper = ((m[4] || "IN").toUpperCase() as FirewallRuleItem["direction"]);
      const source = m[5].trim();
      const risk = evaluateRuleRisk(target, actUpper, source);
      rules.push({
        num,
        target,
        action: actUpper,
        direction: dirUpper,
        source,
        risky: risk.risky,
        riskReason: risk.riskReason
      });
    }
  } else if (engine === "firewalld") {
    active = true;
    defaultIncomingPolicy = "reject/drop (zone)";
    const [, rulesPart = ""] = bodyText.split("===RULES===");
    for (const rawLine of rulesPart.split(/\r?\n/)) {
      const trimmed = rawLine.trim();
      if (trimmed.startsWith("services:")) {
        for (const svc of trimmed.slice(9).trim().split(/\s+/).filter(Boolean)) {
          rules.push({
            target: `service:${svc}`,
            action: "ALLOW",
            direction: "IN",
            source: "Anywhere (zone)",
            risky: false
          });
        }
      } else if (trimmed.startsWith("ports:")) {
        for (const p of trimmed.slice(6).trim().split(/\s+/).filter(Boolean)) {
          const risk = evaluateRuleRisk(p, "ALLOW", "Anywhere");
          rules.push({
            target: p,
            action: "ALLOW",
            direction: "IN",
            source: "Anywhere (zone)",
            risky: risk.risky,
            riskReason: risk.riskReason
          });
        }
      }
    }
  } else if (engine === "iptables") {
    for (const rawLine of bodyText.split(/\r?\n/)) {
      const trimmed = rawLine.trim();
      if (trimmed.startsWith("-P INPUT ")) {
        defaultIncomingPolicy = trimmed.slice(9).trim().toLowerCase();
        if (defaultIncomingPolicy !== "accept") active = true;
        continue;
      }
      if (!trimmed.startsWith("-A INPUT ")) continue;
      active = true;
      const jMatch = trimmed.match(/-j\s+(\S+)/);
      const pMatch = trimmed.match(/-p\s+(\S+)/);
      const dportMatch = trimmed.match(/--dport\s+(\S+)/);
      const srcMatch = trimmed.match(/-s\s+(\S+)/);
      const jump = (jMatch?.[1] ?? "OTHER").toUpperCase();
      const action: FirewallRuleItem["action"] =
        jump === "ACCEPT"
          ? "ALLOW"
          : jump === "DROP"
            ? "DENY"
            : jump === "REJECT"
              ? "REJECT"
              : "OTHER";
      const target = dportMatch
        ? `${dportMatch[1]}/${pMatch?.[1] ?? "tcp"}`
        : pMatch?.[1] ?? "all";
      const source = srcMatch?.[1] ?? "0.0.0.0/0";
      const risk = evaluateRuleRisk(target, action, source);
      rules.push({
        target,
        action,
        direction: "IN",
        source,
        risky: risk.risky,
        riskReason: risk.riskReason
      });
    }
  } else if (engine === "nftables") {
    active = bodyText.split(/\r?\n/).length > 4;
    defaultIncomingPolicy = active ? "nftables ruleset" : "none";
    let idx = 0;
    for (const rawLine of bodyText.split(/\r?\n/)) {
      const trimmed = rawLine.trim();
      const m = trimmed.match(/\b(tcp|udp)\s+dport\s+(\{[^}]+\}|\S+).*\b(accept|drop|reject)\b/i);
      if (!m) continue;
      idx += 1;
      const target = `${m[2]}/${m[1].toLowerCase()}`;
      const actRaw = m[3].toLowerCase();
      const action: FirewallRuleItem["action"] =
        actRaw === "accept" ? "ALLOW" : actRaw === "drop" ? "DENY" : "REJECT";
      const risk = evaluateRuleRisk(target, action, "0.0.0.0/0");
      rules.push({
        num: idx,
        target,
        action,
        direction: "IN",
        source: "0.0.0.0/0",
        risky: risk.risky,
        riskReason: risk.riskReason
      });
    }
  }

  return {
    hostId: host.id,
    checkedAt,
    ok: true,
    engine,
    active,
    defaultIncomingPolicy,
    rules,
    riskyRuleCount: rules.filter((r) => r.risky).length,
    rawSummary: bodyText.slice(0, 3500)
  };
}

function escHtml(val: string): string {
  return val
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * G8: Generates an exportable Markdown or standalone HTML Fleet Health & Security Report.
 */
export function generateExportableFleetReport(input: {
  hosts: FleetHost[];
  telemetry: HostTelemetry[];
  inspections?: HostDeepInspection[];
  securityReports?: HostSecurityAuditReport[];
  sslResults?: SslProbeResult[];
  format: "markdown" | "html";
  locale?: Locale;
}): {
  generatedAt: string;
  format: "markdown" | "html";
  filename: string;
  summary: {
    totalHosts: number;
    onlineHosts: number;
    unreachableHosts: number;
    averageSecurityScore: number | null;
    alertCount: number;
  };
  content: string;
} {
  const generatedAt = new Date().toISOString();
  const dateSlug = generatedAt.slice(0, 10);
  const telMap = new Map(input.telemetry.map((t) => [t.hostId, t]));
  const secMap = new Map((input.securityReports ?? []).map((s) => [s.hostId, s]));
  const sslList = input.sslResults ?? [];

  const totalHosts = input.hosts.length;
  const onlineHosts = input.telemetry.filter((t) => t.reachable).length;
  const unreachableHosts = Math.max(0, totalHosts - onlineHosts);

  const validScores = (input.securityReports ?? []).filter((s) => s.ok).map((s) => s.score);
  const averageSecurityScore =
    validScores.length > 0
      ? Math.round(validScores.reduce((a, b) => a + b, 0) / validScores.length)
      : null;

  const alerts: string[] = [];
  for (const t of input.telemetry) {
    if (!t.reachable) {
      alerts.push(`[CRITICAL] Host ${t.hostId} (${t.hostname}) is unreachable: ${t.error ?? "SSH failed"}`);
      continue;
    }
    if ((t.cpuPercent ?? 0) >= 85) {
      alerts.push(`[WARN] Host ${t.hostId}: High CPU utilization (${t.cpuPercent}%)`);
    }
    if ((t.memPercent ?? 0) >= 88) {
      alerts.push(`[WARN] Host ${t.hostId}: High Memory utilization (${t.memPercent}%)`);
    }
    if ((t.diskPercent ?? 0) >= 85) {
      alerts.push(`[WARN] Host ${t.hostId}: Root Disk usage at ${t.diskPercent}%`);
    }
    if ((t.failedUnits ?? 0) > 0) {
      alerts.push(`[WARN] Host ${t.hostId}: ${t.failedUnits} failed systemd service unit(s)`);
    }
  }
  for (const sec of input.securityReports ?? []) {
    if (!sec.ok) continue;
    for (const f of sec.findings) {
      if (f.severity === "high") {
        alerts.push(`[SECURITY] Host ${sec.hostId}: ${f.title} (${f.observed})`);
      }
    }
  }
  for (const ssl of sslList) {
    if (ssl.level === "critical" || ssl.level === "error") {
      alerts.push(
        `[SSL] ${ssl.domain}:${ssl.port} — ${ssl.daysRemaining !== null ? `${ssl.daysRemaining} days remaining` : ssl.error ?? "TLS error"}`
      );
    } else if (ssl.level === "warning") {
      alerts.push(`[SSL WARN] ${ssl.domain}:${ssl.port} — ${ssl.daysRemaining} days remaining`);
    }
  }

  const mdLines: string[] = [
    `# Fleet Ops — Multi-Host Health & Security Report`,
    ``,
    `- **Generated At**: \`${generatedAt}\``,
    `- **Fleet Summary**: **${onlineHosts} / ${totalHosts}** hosts online (${unreachableHosts} unreachable)`,
    ...(averageSecurityScore !== null
      ? [`- **Average CIS-Inspired Security Score**: **${averageSecurityScore} / 100**`]
      : []),
    `- **Active Alerts**: **${alerts.length}**`,
    ``
  ];

  if (alerts.length > 0) {
    mdLines.push(`## Active Alerts & Risks`, ``);
    for (const a of alerts) {
      mdLines.push(`- ${a}`);
    }
    mdLines.push(``);
  }

  mdLines.push(
    `## Fleet Resource & System Baseline`,
    ``,
    `| Host | Status | OS / Init | Uptime | CPU / Load1 | Memory | Root Disk | Containers | Security |`,
    `| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |`
  );

  for (const h of input.hosts) {
    const t = telMap.get(h.id);
    const sec = secMap.get(h.id);
    if (!t || !t.reachable) {
      mdLines.push(
        `| **${h.id}** (\`${h.hostname}\`) | OFFLINE | - | - | - | - | - | - | - |`
      );
      continue;
    }
    mdLines.push(
      `| **${h.id}** (\`${h.hostname}\`) | ONLINE (${t.latencyMs}ms) | ${t.osPrettyName ?? "Linux"} (${t.initSystem ?? "-"}) | ${t.uptimeHuman ?? "-"} | ${t.cpuPercent ?? 0}% / ${t.load1 ?? "-"} | ${t.memPercent ?? 0}% (${t.memUsedMb ?? 0}/${t.memTotalMb ?? 0} MB) | ${t.diskPercent ?? 0}% (${t.diskUsedGb ?? 0}/${t.diskTotalGb ?? 0} GB) | ${t.runningContainers ?? "-"} | ${sec?.ok ? `${sec.score}/100` : "-"} |`
    );
  }
  mdLines.push(``);

  if (sslList.length > 0) {
    mdLines.push(
      `## HTTPS / SSL Certificate Expiry Radar`,
      ``,
      `| Domain | HTTP | Latency | Days Left | Expires (UTC) | Status |`,
      `| :--- | :--- | :--- | :--- | :--- | :--- |`
    );
    for (const s of sslList) {
      mdLines.push(
        `| \`${s.domain}:${s.port}\` | ${s.httpStatus ?? "-"} | ${s.latencyMs}ms | ${s.daysRemaining ?? "-"} | ${s.validTo ? s.validTo.slice(0, 10) : "-"} | **${s.level.toUpperCase()}** |`
      );
    }
    mdLines.push(``);
  }

  if ((input.securityReports ?? []).some((s) => s.ok)) {
    mdLines.push(`## Security Baseline Findings`, ``);
    for (const sec of input.securityReports ?? []) {
      if (!sec.ok) continue;
      mdLines.push(`### ${sec.hostId} — Score: ${sec.score}/100`, ``);
      for (const f of sec.findings) {
        if (f.severity === "pass") continue;
        mdLines.push(
          `- **[${f.severity.toUpperCase()}] ${f.title}** — Observed: \`${f.observed}\`  `,
          `  *Recommendation*: ${f.recommendation}`
        );
      }
      if (sec.findings.every((f) => f.severity === "pass")) {
        mdLines.push(`- All baseline checks passed.`);
      }
      mdLines.push(``);
    }
  }

  mdLines.push(
    `---`,
    `*Generated by Fleet Ops v1.2.0 for Google Antigravity — Agentless Multi-Host Linux Operations*`
  );

  const markdownContent = mdLines.join("\n");

  if (input.format === "markdown") {
    return {
      generatedAt,
      format: "markdown",
      filename: `fleet-ops-report-${dateSlug}.md`,
      summary: {
        totalHosts,
        onlineHosts,
        unreachableHosts,
        averageSecurityScore,
        alertCount: alerts.length
      },
      content: markdownContent
    };
  }

  // Standalone printable HTML report
  const hostRowsHtml = input.hosts
    .map((h) => {
      const t = telMap.get(h.id);
      const sec = secMap.get(h.id);
      if (!t || !t.reachable) {
        return `<tr><td><strong>${escHtml(h.id)}</strong><br><small>${escHtml(h.hostname)}</small></td><td class="bad">OFFLINE</td><td colspan="7">${escHtml(t?.error ?? "Unreachable")}</td></tr>`;
      }
      return `<tr>
        <td><strong>${escHtml(h.id)}</strong><br><small>${escHtml(h.hostname)}</small></td>
        <td class="ok">ONLINE (${t.latencyMs}ms)</td>
        <td>${escHtml(t.osPrettyName ?? "Linux")} (${escHtml(t.initSystem ?? "-")})</td>
        <td>${escHtml(t.uptimeHuman ?? "-")}</td>
        <td>${t.cpuPercent ?? 0}% (load ${t.load1 ?? "-"})</td>
        <td>${t.memPercent ?? 0}% (${t.memUsedMb ?? 0}/${t.memTotalMb ?? 0} MB)</td>
        <td>${t.diskPercent ?? 0}% (${t.diskUsedGb ?? 0}/${t.diskTotalGb ?? 0} GB)</td>
        <td>${t.runningContainers ?? "-"}</td>
        <td><strong>${sec?.ok ? `${sec.score}/100` : "-"}</strong></td>
      </tr>`;
    })
    .join("\n");

  const alertsHtml =
    alerts.length > 0
      ? `<h2>Active Alerts &amp; Risks (${alerts.length})</h2><ul>${alerts
          .map((a) => `<li>${escHtml(a)}</li>`)
          .join("")}</ul>`
      : "";

  const sslHtml =
    sslList.length > 0
      ? `<h2>HTTPS / SSL Certificate Radar</h2>
      <table><thead><tr><th>Domain</th><th>HTTP</th><th>Latency</th><th>Days Remaining</th><th>Expires</th><th>Level</th></tr></thead>
      <tbody>${sslList
        .map(
          (s) =>
            `<tr><td><code>${escHtml(s.domain)}:${s.port}</code></td><td>${s.httpStatus ?? "-"}</td><td>${s.latencyMs}ms</td><td>${s.daysRemaining ?? "-"}</td><td>${escHtml(s.validTo ? s.validTo.slice(0, 10) : "-")}</td><td>${escHtml(s.level.toUpperCase())}</td></tr>`
        )
        .join("")}</tbody></table>`
      : "";

  const htmlContent = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Fleet Ops Health &amp; Security Report (${dateSlug})</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 1100px; margin: 32px auto; padding: 0 20px; color: #0f172a; line-height: 1.5; }
  h1 { margin-bottom: 4px; }
  .meta { color: #475569; font-size: 14px; margin-bottom: 24px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 10px; padding: 14px; background: #f8fafc; }
  .kpi .lbl { font-size: 12px; color: #64748b; text-transform: uppercase; }
  .kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; margin: 16px 0 28px; font-size: 13px; }
  th, td { border: 1px solid #e2e8f0; padding: 9px 10px; text-align: left; }
  th { background: #f1f5f9; }
  .ok { color: #15803d; font-weight: 600; }
  .bad { color: #b91c1c; font-weight: 600; }
  footer { margin-top: 36px; padding-top: 14px; border-top: 1px solid #e2e8f0; font-size: 12px; color: #64748b; }
</style>
</head>
<body>
  <h1>Fleet Ops — Multi-Host Health &amp; Security Report</h1>
  <div class="meta">Generated at <code>${escHtml(generatedAt)}</code></div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Hosts Online</div><div class="val">${onlineHosts} / ${totalHosts}</div></div>
    <div class="kpi"><div class="lbl">Unreachable</div><div class="val">${unreachableHosts}</div></div>
    <div class="kpi"><div class="lbl">Avg Security Score</div><div class="val">${averageSecurityScore !== null ? `${averageSecurityScore}/100` : "N/A"}</div></div>
    <div class="kpi"><div class="lbl">Active Alerts</div><div class="val">${alerts.length}</div></div>
  </div>
  ${alertsHtml}
  <h2>Fleet Resource &amp; System Baseline</h2>
  <table>
    <thead><tr><th>Host</th><th>Status</th><th>OS / Init</th><th>Uptime</th><th>CPU / Load</th><th>Memory</th><th>Root Disk</th><th>Containers</th><th>Security</th></tr></thead>
    <tbody>${hostRowsHtml}</tbody>
  </table>
  ${sslHtml}
  <footer>Generated by <strong>Fleet Ops v1.2.0</strong> for Google Antigravity — Agentless Multi-Host Linux Operations</footer>
</body>
</html>`;

  return {
    generatedAt,
    format: "html",
    filename: `fleet-ops-report-${dateSlug}.html`,
    summary: {
      totalHosts,
      onlineHosts,
      unreachableHosts,
      averageSecurityScore,
      alertCount: alerts.length
    },
    content: htmlContent
  };
}
