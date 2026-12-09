import fs from "node:fs";
import path from "node:path";
import type { SafetyTier } from "../shared/safety.js";

export interface AuditLogEntry {
  timestamp: string;
  action:
    | "ssh_exec"
    | "fleet_probe"
    | "sftp_read"
    | "sftp_write"
    | "sftp_upload"
    | "sftp_download"
    | "sftp_rollback"
    | "atomic_deploy"
    | "config_diff"
    | "tunnel"
    | "bg_job"
    | "host_inspect"
    | "security_audit"
    | "policy_change"
    | "file_explorer"
    | "snippet_run"
    | "disk_cleanup"
    | "ssl_radar"
    | "lifecycle_control"
    | "ssh_doctor"
    | "cron_manage"
    | "firewall_inspect"
    | "report_export";
  targets: string[];
  detail: string;
  safetyTier: SafetyTier;
  status: "executed" | "blocked" | "confirm_required" | "failed";
  reason?: string;
  durationMs?: number;
  exitCodes?: Record<string, number | null>;
}

export class AuditLogger {
  private readonly logPath: string;

  constructor(dataDir: string) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.logPath = path.join(dataDir, "audit.jsonl");
  }

  public record(entry: Omit<AuditLogEntry, "timestamp"> & { timestamp?: string }): AuditLogEntry {
    const full: AuditLogEntry = {
      timestamp: entry.timestamp ?? new Date().toISOString(),
      ...entry
    };
    try {
      fs.appendFileSync(this.logPath, JSON.stringify(full) + "\n", { mode: 0o600 });
    } catch {
      // Do not crash tool execution if disk logging fails
    }
    return full;
  }

  public queryRecent(limit = 50, hostFilter?: string): AuditLogEntry[] {
    if (!fs.existsSync(this.logPath)) return [];
    try {
      const content = fs.readFileSync(this.logPath, "utf8");
      const lines = content.trim().split(/\r?\n/).filter(Boolean);
      const entries: AuditLogEntry[] = [];
      for (let i = lines.length - 1; i >= 0 && entries.length < limit; i--) {
        try {
          const parsed = JSON.parse(lines[i]) as AuditLogEntry;
          if (hostFilter && !parsed.targets.includes(hostFilter)) {
            continue;
          }
          entries.push(parsed);
        } catch {
          continue;
        }
      }
      return entries;
    } catch {
      return [];
    }
  }

  public getLogPath(): string {
    return this.logPath;
  }
}
