import { createUnifiedDiff } from "../shared/diff.js";
import type { Locale } from "../shared/i18n.js";
import { classifyCommand, type SafetyTier } from "../shared/safety.js";
import type { FleetHost } from "./inventory.js";
import { execOnHost } from "./ssh.js";

export interface CronJobEntry {
  id: string;
  managedTag?: string;
  source: "user_crontab" | "system_cron";
  sourceFile: string;
  runAsUser?: string;
  schedule: string;
  humanSchedule: string;
  command: string;
  safetyTier: SafetyTier;
}

export interface SystemdTimerEntry {
  unit: string;
  activates: string;
  nextRun: string;
  left: string;
  lastRun: string;
}

export interface HostCronAndTimersReport {
  hostId: string;
  checkedAt: string;
  ok: boolean;
  error?: string;
  userCronJobs: CronJobEntry[];
  systemCronJobs: CronJobEntry[];
  systemdTimers: SystemdTimerEntry[];
}

const SPECIAL_SCHEDULES: Record<string, Record<Locale, string>> = {
  "@reboot": {
    en: "At system boot",
    "zh-CN": "每次系统启动时运行",
    ja: "システム起動時に実行"
  },
  "@hourly": {
    en: "Every hour (at :00)",
    "zh-CN": "每小时整点运行",
    ja: "毎時 00 分に実行"
  },
  "@daily": {
    en: "Every day at 00:00",
    "zh-CN": "每天 00:00 运行",
    ja: "毎日 00:00 に実行"
  },
  "@midnight": {
    en: "Every day at 00:00",
    "zh-CN": "每天 00:00 运行",
    ja: "毎日 00:00 に実行"
  },
  "@weekly": {
    en: "Every Sunday at 00:00",
    "zh-CN": "每周日 00:00 运行",
    ja: "毎週日曜 00:00 に実行"
  },
  "@monthly": {
    en: "On day 1 of every month at 00:00",
    "zh-CN": "每月 1 日 00:00 运行",
    ja: "毎月 1 日 00:00 に実行"
  },
  "@yearly": {
    en: "Every Jan 1 at 00:00",
    "zh-CN": "每年 1 月 1 日 00:00 运行",
    ja: "毎年 1 月 1 日 00:00 に実行"
  },
  "@annually": {
    en: "Every Jan 1 at 00:00",
    "zh-CN": "每年 1 月 1 日 00:00 运行",
    ja: "毎年 1 月 1 日 00:00 に実行"
  }
};

const DOW_NAMES: Record<Locale, string[]> = {
  en: ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
  "zh-CN": ["周日", "周一", "周二", "周三", "周四", "周五", "周六", "周日"],
  ja: ["日曜", "月曜", "火曜", "水曜", "木曜", "金曜", "土曜", "日曜"]
};

function pad2(val: string): string {
  return val.length === 1 ? `0${val}` : val;
}

/**
 * G7: Translates a 5-field cron expression or `@special` macro into a plain human-readable schedule.
 */
export function humanizeCronExpression(rawExpr: string, locale: Locale = "en"): string {
  const expr = rawExpr.trim().replace(/\s+/g, " ");
  const lower = expr.toLowerCase();
  if (SPECIAL_SCHEDULES[lower]) {
    return SPECIAL_SCHEDULES[lower][locale];
  }

  const parts = expr.split(" ");
  if (parts.length !== 5) return expr;
  const [min, hour, dom, month, dow] = parts;

  if (min === "*" && hour === "*" && dom === "*" && month === "*" && dow === "*") {
    return locale === "zh-CN"
      ? "每分钟运行"
      : locale === "ja"
        ? "毎分実行"
        : "Every minute";
  }

  const stepMin = min.match(/^\*\/(\d+)$/);
  if (stepMin && hour === "*" && dom === "*" && month === "*" && dow === "*") {
    const n = stepMin[1];
    return locale === "zh-CN"
      ? `每 ${n} 分钟运行`
      : locale === "ja"
        ? `${n} 分ごとに実行`
        : `Every ${n} minutes`;
  }

  if (/^\d+$/.test(min) && hour === "*" && dom === "*" && month === "*" && dow === "*") {
    return locale === "zh-CN"
      ? `每小时第 ${min} 分钟运行`
      : locale === "ja"
        ? `毎時 ${min} 分に実行`
        : `Every hour at minute ${min}`;
  }

  const stepHour = hour.match(/^\*\/(\d+)$/);
  if (/^\d+$/.test(min) && stepHour && dom === "*" && month === "*" && dow === "*") {
    const n = stepHour[1];
    return locale === "zh-CN"
      ? `每 ${n} 小时（第 ${min} 分）运行`
      : locale === "ja"
        ? `${n} 時間ごと（${min} 分）に実行`
        : `Every ${n} hours at :${pad2(min)}`;
  }

  if (/^\d+$/.test(min) && /^\d+$/.test(hour) && dom === "*" && month === "*" && dow === "*") {
    const t = `${pad2(hour)}:${pad2(min)}`;
    return locale === "zh-CN"
      ? `每天 ${t} 运行`
      : locale === "ja"
        ? `毎日 ${t} に実行`
        : `Every day at ${t}`;
  }

  if (/^\d+$/.test(min) && /^\d+$/.test(hour) && dom === "*" && month === "*" && /^[0-7]$/.test(dow)) {
    const t = `${pad2(hour)}:${pad2(min)}`;
    const dayName = DOW_NAMES[locale][Number.parseInt(dow, 10)] ?? dow;
    return locale === "zh-CN"
      ? `每${dayName} ${t} 运行`
      : locale === "ja"
        ? `毎週${dayName} ${t} に実行`
        : `Every ${dayName} at ${t}`;
  }

  if (/^\d+$/.test(min) && /^\d+$/.test(hour) && /^\d+$/.test(dom) && month === "*" && dow === "*") {
    const t = `${pad2(hour)}:${pad2(min)}`;
    return locale === "zh-CN"
      ? `每月 ${dom} 日 ${t} 运行`
      : locale === "ja"
        ? `毎月 ${dom} 日 ${t} に実行`
        : `Day ${dom} of every month at ${t}`;
  }

  return locale === "zh-CN"
    ? `Cron 计划 (${expr})`
    : locale === "ja"
      ? `Cron スケジュール (${expr})`
      : `Cron schedule (${expr})`;
}

export function validateCronSchedule(rawSchedule: string): { valid: boolean; normalized: string; error?: string } {
  const normalized = rawSchedule.trim().replace(/\s+/g, " ");
  if (!normalized || /[\r\n]/.test(normalized)) {
    return { valid: false, normalized, error: "Cron schedule cannot be empty or multi-line." };
  }
  if (SPECIAL_SCHEDULES[normalized.toLowerCase()]) {
    return { valid: true, normalized: normalized.toLowerCase() };
  }
  const fields = normalized.split(" ");
  if (fields.length !== 5) {
    return {
      valid: false,
      normalized,
      error: "Cron schedule must have 5 fields (min hour dom month dow) or an @macro."
    };
  }
  const fieldRe = /^[0-9*,/-]+$/;
  for (const f of fields) {
    if (!fieldRe.test(f)) {
      return { valid: false, normalized, error: `Invalid cron token: "${f}"` };
    }
  }
  return { valid: true, normalized };
}

export const POSIX_CRON_AND_TIMERS_SCRIPT = `LC_ALL=C
echo "===SECTION:USER_CRON==="
crontab -l 2>/dev/null || true

echo "===SECTION:SYSTEM_CRON==="
for f in /etc/crontab /etc/cron.d/*; do
  [ -f "$f" ] || continue
  case "$f" in *.dpkg-*|*.rpm*|*~|*.bak) continue ;; esac
  awk -v src="$f" '
    /^[ \\t]*$/ || /^[ \\t]*#/ { next }
    /^[ \\t]*[A-Za-z_][A-Za-z0-9_]*=/ { next }
    /^@[a-zA-Z]+[ \\t]+/ {
      sched=$1; usr=$2; cmd="";
      for (i=3; i<=NF; i++) cmd=cmd (i==3?"":" ") $i;
      if (cmd != "") print src "|" usr "|" sched "|" cmd;
      next
    }
    NF >= 7 {
      sched=$1" "$2" "$3" "$4" "$5;
      usr=$6;
      cmd="";
      for (i=7; i<=NF; i++) cmd=cmd (i==7?"":" ") $i;
      print src "|" usr "|" sched "|" cmd;
    }
  ' "$f" 2>/dev/null | head -n 40
done

echo "===SECTION:TIMERS==="
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl list-timers --all --plain --no-legend --no-pager 2>/dev/null | head -n 30
fi
`;

function parseUserCrontabLines(rawText: string, locale: Locale): CronJobEntry[] {
  const entries: CronJobEntry[] = [];
  let pendingTag: string | undefined;
  let index = 0;

  for (const rawLine of rawText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) {
      pendingTag = undefined;
      continue;
    }
    const tagMatch = line.match(/^#\s*\[fleetops:([a-zA-Z0-9_-]{2,48})\]\s*$/);
    if (tagMatch) {
      pendingTag = tagMatch[1];
      continue;
    }
    if (line.startsWith("#") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(line)) {
      pendingTag = undefined;
      continue;
    }

    let schedule = "";
    let command = "";
    if (line.startsWith("@")) {
      const m = line.match(/^(@[a-zA-Z]+)\s+(.+)$/);
      if (m) {
        schedule = m[1];
        command = m[2].trim();
      }
    } else {
      const m = line.match(/^(\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$/);
      if (m) {
        schedule = m[1].replace(/\s+/g, " ");
        command = m[2].trim();
      }
    }

    if (schedule && command) {
      index += 1;
      entries.push({
        id: pendingTag ? `tag:${pendingTag}` : `user:${index}`,
        managedTag: pendingTag,
        source: "user_crontab",
        sourceFile: "crontab -l",
        schedule,
        humanSchedule: humanizeCronExpression(schedule, locale),
        command,
        safetyTier: classifyCommand(command).tier
      });
    }
    pendingTag = undefined;
  }

  return entries;
}

/**
 * G7: Lists user crontab entries, `/etc/crontab` + `/etc/cron.d/*` jobs, and active `systemd` timers.
 */
export async function listHostCronAndTimers(
  host: FleetHost,
  locale: Locale = "en"
): Promise<HostCronAndTimersReport> {
  const checkedAt = new Date().toISOString();
  const res = await execOnHost(host, POSIX_CRON_AND_TIMERS_SCRIPT, {
    timeoutMs: 15_000,
    connectTimeoutSec: 6
  });

  if (!res.ok) {
    return {
      hostId: host.id,
      checkedAt,
      ok: false,
      error: (res.stderr || `SSH exited with code ${res.exitCode ?? "unknown"}`).trim(),
      userCronJobs: [],
      systemCronJobs: [],
      systemdTimers: []
    };
  }

  const [, afterUser = ""] = res.stdout.split("===SECTION:USER_CRON===\n");
  const [userPart = "", afterSys = ""] = afterUser.split("===SECTION:SYSTEM_CRON===\n");
  const [sysPart = "", timerPart = ""] = afterSys.split("===SECTION:TIMERS===\n");

  const userCronJobs = parseUserCrontabLines(userPart, locale);

  const systemCronJobs: CronJobEntry[] = [];
  let sysIdx = 0;
  for (const rawLine of sysPart.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const [srcFile, usr, sched, ...cmdRest] = line.split("|");
    const cmd = cmdRest.join("|").trim();
    if (!srcFile || !sched || !cmd) continue;
    sysIdx += 1;
    systemCronJobs.push({
      id: `sys:${sysIdx}`,
      source: "system_cron",
      sourceFile: srcFile.trim(),
      runAsUser: usr?.trim(),
      schedule: sched.trim(),
      humanSchedule: humanizeCronExpression(sched.trim(), locale),
      command: cmd,
      safetyTier: classifyCommand(cmd).tier
    });
  }

  const systemdTimers: SystemdTimerEntry[] = [];
  for (const rawLine of timerPart.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    // Standard systemctl list-timers columns end with: ... UNIT ACTIVATES
    const tokens = line.split(/\s+/);
    if (tokens.length < 3) continue;
    const activates = tokens[tokens.length - 1];
    const unit = tokens[tokens.length - 2];
    if (!unit.endsWith(".timer")) continue;
    const timingText = tokens.slice(0, -2).join(" ");
    const [nextPart = "n/a", lastPart = ""] = timingText.split(/\s+-\s+|\s{2,}/);
    systemdTimers.push({
      unit,
      activates,
      nextRun: nextPart || timingText.slice(0, 32),
      left: "",
      lastRun: lastPart
    });
  }

  return {
    hostId: host.id,
    checkedAt,
    ok: true,
    userCronJobs,
    systemCronJobs,
    systemdTimers
  };
}

function buildUpdatedUserCrontab(
  existingRaw: string,
  action:
    | { type: "upsert"; idTag: string; schedule: string; command: string }
    | { type: "remove"; idTag: string }
): { updatedText: string; foundExisting: boolean } {
  const lines = existingRaw.replace(/\r\n/g, "\n").split("\n");
  while (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }

  const marker = `# [fleetops:${action.idTag}]`;
  const out: string[] = [];
  let foundExisting = false;

  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() === marker) {
      foundExisting = true;
      // Skip the marker line and the immediately following job line
      if (i + 1 < lines.length && !lines[i + 1].trim().startsWith("#")) {
        i += 1;
      }
      if (action.type === "upsert") {
        out.push(marker, `${action.schedule} ${action.command}`);
      }
      continue;
    }
    out.push(lines[i]);
  }

  if (!foundExisting && action.type === "upsert") {
    out.push(marker, `${action.schedule} ${action.command}`);
  }

  const updatedText = out.length > 0 ? `${out.join("\n")}\n` : "";
  return { updatedText, foundExisting };
}

/**
 * G7: Previews or applies a managed user-crontab entry (`# [fleetops:<idTag>]`) with automatic `~/.fleetops-crontab.bak` backup.
 */
export async function mutateUserCronEntry(
  host: FleetHost,
  options:
    | { mode: "preview" | "apply"; op: "upsert"; idTag: string; schedule: string; command: string }
    | { mode: "preview" | "apply"; op: "remove"; idTag: string }
): Promise<{
  ok: boolean;
  error?: string;
  diff?: string;
  added?: number;
  removed?: number;
  humanSchedule?: string;
}> {
  const idTag = options.idTag.trim();
  if (!/^[a-zA-Z0-9_-]{2,48}$/.test(idTag)) {
    return {
      ok: false,
      error: "Cron job tag ID must be 2-48 alphanumeric, underscore, or hyphen characters."
    };
  }

  let normalizedSchedule = "";
  let cleanCommand = "";

  if (options.op === "upsert") {
    const schedCheck = validateCronSchedule(options.schedule);
    if (!schedCheck.valid) {
      return { ok: false, error: schedCheck.error };
    }
    normalizedSchedule = schedCheck.normalized;
    cleanCommand = options.command.trim();
    if (!cleanCommand || /[\r\n]/.test(cleanCommand)) {
      return { ok: false, error: "Cron command must be a non-empty single line." };
    }
    const safety = classifyCommand(cleanCommand);
    if (safety.tier === "CRITICAL_BLOCKED") {
      return { ok: false, error: `Blocked destructive cron command: ${safety.reason}` };
    }
  }

  const currentRes = await execOnHost(host, "LC_ALL=C crontab -l 2>/dev/null || true", {
    timeoutMs: 10_000
  });
  if (!currentRes.ok) {
    return {
      ok: false,
      error: (currentRes.stderr || `Failed to read user crontab (exit ${currentRes.exitCode})`).trim()
    };
  }

  const oldText = currentRes.stdout;
  const built =
    options.op === "upsert"
      ? buildUpdatedUserCrontab(oldText, {
          type: "upsert",
          idTag,
          schedule: normalizedSchedule,
          command: cleanCommand
        })
      : buildUpdatedUserCrontab(oldText, { type: "remove", idTag });

  if (options.op === "remove" && !built.foundExisting) {
    return { ok: false, error: `Managed cron entry "${idTag}" was not found in user crontab.` };
  }

  const diffObj = createUnifiedDiff(
    oldText,
    built.updatedText,
    `${host.id}:crontab (current)`,
    `${host.id}:crontab (proposed)`
  );

  if (options.mode === "preview") {
    return {
      ok: true,
      diff: diffObj.diff,
      added: diffObj.added,
      removed: diffObj.removed,
      humanSchedule: normalizedSchedule ? humanizeCronExpression(normalizedSchedule) : undefined
    };
  }

  const applyScript = [
    `LC_ALL=C`,
    `crontab -l > "$HOME/.fleetops-crontab.bak" 2>/dev/null || true`,
    built.updatedText.trim().length > 0 ? `crontab -` : `crontab -r 2>/dev/null || true`
  ].join("\n");

  const applyRes = await execOnHost(host, applyScript, {
    timeoutMs: 12_000,
    stdinData: built.updatedText.trim().length > 0 ? Buffer.from(built.updatedText, "utf8") : undefined
  });

  if (!applyRes.ok) {
    return {
      ok: false,
      error: (applyRes.stderr || `Failed to update crontab (exit ${applyRes.exitCode})`).trim(),
      diff: diffObj.diff
    };
  }

  return {
    ok: true,
    diff: diffObj.diff,
    added: diffObj.added,
    removed: diffObj.removed,
    humanSchedule: normalizedSchedule ? humanizeCronExpression(normalizedSchedule) : undefined
  };
}
