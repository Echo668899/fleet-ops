import type { FleetHost } from "./inventory.js";
import { execOnHost } from "./ssh.js";

export type CleanupCategoryId =
  | "docker_unused"
  | "journal_logs"
  | "pkg_cache"
  | "rotated_logs";

export interface DiskCleanupCategoryEstimate {
  id: CleanupCategoryId;
  label: string;
  available: boolean;
  reclaimableMb: number;
  detail: string;
  commandPreview: string;
}

export interface TopDirItem {
  path: string;
  sizeMb: number;
}

export interface HostDiskAnalysis {
  hostId: string;
  checkedAt: string;
  ok: boolean;
  error?: string;
  rootTotalGb: number;
  rootUsedGb: number;
  rootAvailGb: number;
  rootPercent: number;
  inodePercent: number;
  totalEstimatedReclaimableMb: number;
  categories: DiskCleanupCategoryEstimate[];
  topVarDirs: TopDirItem[];
}

export interface HostDiskCleanupResult {
  hostId: string;
  ok: boolean;
  error?: string;
  categoriesCleaned: CleanupCategoryId[];
  beforeUsedMb: number;
  afterUsedMb: number;
  freedMb: number;
  logs: Array<{
    category: CleanupCategoryId;
    ok: boolean;
    output: string;
  }>;
}

export const POSIX_DISK_ANALYSIS_SCRIPT = `LC_ALL=C
echo "===SECTION:ROOT_DF==="
df -Pk / 2>/dev/null | awk 'NR==2{print $2,$3,$4,$5}'

echo "===SECTION:ROOT_INODE==="
df -Pi / 2>/dev/null | awk 'NR==2{print $5}'

echo "===SECTION:DOCKER==="
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  echo "AVAILABLE=1"
  if command -v timeout >/dev/null 2>&1; then
    timeout 10 docker system df --format '{{.Type}}|{{.Size}}|{{.Reclaimable}}' 2>/dev/null || true
  else
    docker system df --format '{{.Type}}|{{.Size}}|{{.Reclaimable}}' 2>/dev/null || true
  fi
else
  echo "AVAILABLE=0"
fi

echo "===SECTION:JOURNAL==="
if command -v journalctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  JUSAGE=$(journalctl --disk-usage 2>/dev/null | sed -n 's/.*take up \\([0-9.][0-9.]*[BKMGTPE]\\).*/\\1/p' | head -n 1)
  if [ -n "$JUSAGE" ]; then
    echo "AVAILABLE=1|HUMAN:$JUSAGE"
  else
    JKB=$(du -sk /var/log/journal /run/log/journal 2>/dev/null | awk '{s+=$1} END{print s+0}')
    echo "AVAILABLE=1|$JKB"
  fi
else
  echo "AVAILABLE=0|0"
fi

echo "===SECTION:PKG_CACHE==="
PM="none"
if command -v apt-get >/dev/null 2>&1; then PM="apt";
elif command -v dnf >/dev/null 2>&1; then PM="dnf";
elif command -v yum >/dev/null 2>&1; then PM="yum";
elif command -v apk >/dev/null 2>&1; then PM="apk";
fi
PKB=$(du -sk /var/cache/apt/archives /var/cache/apk /var/cache/dnf /var/cache/yum 2>/dev/null | awk '{s+=$1} END{print s+0}')
echo "PM=$PM|$PKB"

echo "===SECTION:ROTATED_LOGS==="
RKB=$(find /var/log -maxdepth 3 -type f \\( -name '*.gz' -o -name '*.xz' -o -name '*.bz2' -o -name '*.old' -o -name '*.1' \\) 2>/dev/null | xargs du -k 2>/dev/null | awk '{s+=$1} END{print s+0}')
echo "KB=$RKB"

echo "===SECTION:TOP_VAR==="
for d in /var/*; do
  [ -d "$d" ] || continue
  if [ "$d" = "/var/lib" ]; then
    for sub in /var/lib/*; do
      [ -d "$sub" ] || continue
      case "$sub" in */docker|*/containerd|*/containers) continue ;; esac
      du -xsk "$sub" 2>/dev/null
    done
  else
    du -xsk "$d" 2>/dev/null
  fi
done | sort -rn | head -n 10
`;

/**
 * Parses human size strings like "1.45GB (52%)", "340.2MB", "648.0M", "512kB", "0B" into megabytes.
 */
export function parseHumanSizeToMb(raw: string): number {
  const cleaned = raw.trim().split(/\s+/)[0] ?? "";
  const match = cleaned.match(/^([\d.]+)\s*(B|K|KB|KIB|M|MB|MIB|G|GB|GIB|T|TB|TIB)$/i);
  if (!match) return 0;
  const val = Number.parseFloat(match[1]);
  if (!Number.isFinite(val) || val <= 0) return 0;
  const unit = match[2].toUpperCase();
  if (unit === "B") return val / (1024 * 1024);
  if (unit === "K" || unit === "KB" || unit === "KIB") return val / 1024;
  if (unit === "M" || unit === "MB" || unit === "MIB") return val;
  if (unit === "G" || unit === "GB" || unit === "GIB") return val * 1024;
  if (unit === "T" || unit === "TB" || unit === "TIB") return val * 1024 * 1024;
  return 0;
}

/**
 * G3: Read-only analysis of reclaimable disk space and largest /var directories.
 */
export async function analyzeHostDiskUsage(host: FleetHost): Promise<HostDiskAnalysis> {
  const checkedAt = new Date().toISOString();
  const res = await execOnHost(host, POSIX_DISK_ANALYSIS_SCRIPT, {
    timeoutMs: 20_000,
    connectTimeoutSec: 6
  });

  if (!res.ok) {
    return {
      hostId: host.id,
      checkedAt,
      ok: false,
      error: (res.stderr || `SSH exited with code ${res.exitCode ?? "unknown"}`).trim(),
      rootTotalGb: 0,
      rootUsedGb: 0,
      rootAvailGb: 0,
      rootPercent: 0,
      inodePercent: 0,
      totalEstimatedReclaimableMb: 0,
      categories: [],
      topVarDirs: []
    };
  }

  const sections = new Map<string, string[]>();
  let current = "";
  for (const rawLine of res.stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = line.match(/^===SECTION:([A-Z_]+)===$/);
    if (m) {
      current = m[1];
      sections.set(current, []);
      continue;
    }
    if (current) {
      sections.get(current)!.push(line);
    }
  }

  // Root filesystem
  const dfParts = (sections.get("ROOT_DF")?.[0] ?? "").split(/\s+/);
  const totalKb = Number.parseInt(dfParts[0] ?? "0", 10) || 0;
  const usedKb = Number.parseInt(dfParts[1] ?? "0", 10) || 0;
  const availKb = Number.parseInt(dfParts[2] ?? "0", 10) || 0;
  const rootPercent =
    totalKb > 0
      ? Math.round((usedKb / totalKb) * 1000) / 10
      : Number.parseFloat((dfParts[3] ?? "0").replace("%", "")) || 0;

  const inodeRaw = (sections.get("ROOT_INODE")?.[0] ?? "0%").replace("%", "");
  const inodePercent = Number.parseFloat(inodeRaw) || 0;

  // 1. Docker reclaimable (excluding Local Volumes so user data is never counted or pruned)
  const dockerLines = sections.get("DOCKER") ?? [];
  const dockerAvail = dockerLines[0] === "AVAILABLE=1";
  let dockerReclaimMb = 0;
  const dockerBreakdown: string[] = [];
  if (dockerAvail) {
    for (const row of dockerLines.slice(1)) {
      const [dtype = "", , reclaim = ""] = row.split("|");
      if (/volume/i.test(dtype)) continue; // Never prune volumes
      const mb = parseHumanSizeToMb(reclaim);
      if (mb > 0) {
        dockerReclaimMb += mb;
        dockerBreakdown.push(`${dtype.trim()}: ${reclaim.trim()}`);
      }
    }
  }
  dockerReclaimMb = Math.round(dockerReclaimMb * 10) / 10;

  // 2. Systemd journal logs (vacuum target 100 MB)
  const journalRow = sections.get("JOURNAL")?.[0] ?? "AVAILABLE=0|0";
  const [jAvailPart, jValStr = "0"] = journalRow.split("|");
  const journalAvail = jAvailPart === "AVAILABLE=1";
  const journalTotalMb = jValStr.startsWith("HUMAN:")
    ? Math.round(parseHumanSizeToMb(jValStr.slice(6)) * 10) / 10
    : Math.round(((Number.parseInt(jValStr, 10) || 0) / 1024) * 10) / 10;
  const journalReclaimMb = journalAvail ? Math.max(0, Math.round((journalTotalMb - 100) * 10) / 10) : 0;

  // 3. OS package cache
  const pkgRow = sections.get("PKG_CACHE")?.[0] ?? "PM=none|0";
  const [pmPart, pKbStr = "0"] = pkgRow.split("|");
  const pm = pmPart.replace("PM=", "");
  const pkgAvail = pm !== "none";
  const pkgReclaimMb = pkgAvail
    ? Math.round(((Number.parseInt(pKbStr, 10) || 0) / 1024) * 10) / 10
    : 0;

  // 4. Compressed / rotated logs in /var/log
  const rotRow = sections.get("ROTATED_LOGS")?.[0] ?? "KB=0";
  const rotKb = Number.parseInt(rotRow.replace("KB=", ""), 10) || 0;
  const rotReclaimMb = Math.round((rotKb / 1024) * 10) / 10;

  const categories: DiskCleanupCategoryEstimate[] = [
    {
      id: "docker_unused",
      label: "Unused Docker Images, Stopped Containers & Build Cache",
      available: dockerAvail,
      reclaimableMb: dockerReclaimMb,
      detail: dockerAvail
        ? dockerBreakdown.length > 0
          ? `${dockerBreakdown.join(", ")} (volumes preserved)`
          : "No dangling Docker images or build cache detected"
        : "Docker daemon not active on this host",
      commandPreview:
        "docker container prune -f && docker image prune -f && docker builder prune -f"
    },
    {
      id: "journal_logs",
      label: "Archived Systemd Journal Logs (keep latest 100 MB)",
      available: journalAvail,
      reclaimableMb: journalReclaimMb,
      detail: journalAvail
        ? `Current journal usage: ${journalTotalMb} MB`
        : "systemd-journald not active",
      commandPreview: "journalctl --vacuum-size=100M"
    },
    {
      id: "pkg_cache",
      label: "OS Package Manager Cache (apt / dnf / yum / apk)",
      available: pkgAvail,
      reclaimableMb: pkgReclaimMb,
      detail: pkgAvail
        ? `Package manager (${pm}) archive cache: ${pkgReclaimMb} MB`
        : "No supported package cache found",
      commandPreview:
        pm === "apt"
          ? "apt-get clean"
          : pm === "dnf"
            ? "dnf clean packages"
            : pm === "yum"
              ? "yum clean packages"
              : "rm -rf /var/cache/apk/*"
    },
    {
      id: "rotated_logs",
      label: "Rotated & Compressed Logs (/var/log/*.gz, *.xz, *.old)",
      available: true,
      reclaimableMb: rotReclaimMb,
      detail: `Archived rotated log files: ${rotReclaimMb} MB`,
      commandPreview:
        "find /var/log -type f \\( -name '*.gz' -o -name '*.xz' -o -name '*.bz2' -o -name '*.old' \\) -delete"
    }
  ];

  const totalEstimatedReclaimableMb =
    Math.round(categories.reduce((sum, c) => sum + c.reclaimableMb, 0) * 10) / 10;

  const topVarDirs: TopDirItem[] = [];
  for (const row of sections.get("TOP_VAR") ?? []) {
    const m = row.match(/^(\d+)\s+(.+)$/);
    if (!m) continue;
    const kb = Number.parseInt(m[1], 10) || 0;
    topVarDirs.push({
      path: m[2].trim(),
      sizeMb: Math.round((kb / 1024) * 10) / 10
    });
  }

  return {
    hostId: host.id,
    checkedAt,
    ok: true,
    rootTotalGb: Math.round((totalKb / 1048576) * 10) / 10,
    rootUsedGb: Math.round((usedKb / 1048576) * 10) / 10,
    rootAvailGb: Math.round((availKb / 1048576) * 10) / 10,
    rootPercent,
    inodePercent,
    totalEstimatedReclaimableMb,
    categories,
    topVarDirs
  };
}

const SAFE_CLEANUP_COMMANDS: Record<CleanupCategoryId, string> = {
  docker_unused:
    "if command -v docker >/dev/null 2>&1; then docker container prune -f && docker image prune -f && (docker builder prune -f 2>/dev/null || true); fi",
  journal_logs:
    "if command -v journalctl >/dev/null 2>&1; then journalctl --vacuum-size=100M; fi",
  pkg_cache:
    "if command -v apt-get >/dev/null 2>&1; then apt-get clean; elif command -v dnf >/dev/null 2>&1; then dnf clean packages; elif command -v yum >/dev/null 2>&1; then yum clean packages; elif command -v apk >/dev/null 2>&1; then rm -rf /var/cache/apk/*; fi",
  rotated_logs:
    "find /var/log -type f \\( -name '*.gz' -o -name '*.xz' -o -name '*.bz2' -o -name '*.old' \\) -exec rm -f {} + 2>/dev/null || true"
};

async function readRootUsedKb(host: FleetHost): Promise<number> {
  const res = await execOnHost(host, "LC_ALL=C df -Pk / 2>/dev/null | awk 'NR==2{print $3}'", {
    timeoutMs: 8_000
  });
  if (!res.ok) return 0;
  return Number.parseInt(res.stdout.trim(), 10) || 0;
}

/**
 * G3: Executes strictly whitelisted safe disk cleanup actions on a host and measures exact MB freed.
 */
export async function cleanHostDiskCategories(
  host: FleetHost,
  categories: CleanupCategoryId[]
): Promise<HostDiskCleanupResult> {
  const unique = Array.from(new Set(categories)).filter((c) => c in SAFE_CLEANUP_COMMANDS);
  if (unique.length === 0) {
    return {
      hostId: host.id,
      ok: false,
      error: "No valid cleanup categories selected.",
      categoriesCleaned: [],
      beforeUsedMb: 0,
      afterUsedMb: 0,
      freedMb: 0,
      logs: []
    };
  }

  const beforeKb = await readRootUsedKb(host);
  const logs: HostDiskCleanupResult["logs"] = [];

  for (const cat of unique) {
    const cmd = SAFE_CLEANUP_COMMANDS[cat];
    const res = await execOnHost(host, cmd, { timeoutMs: 45_000 });
    logs.push({
      category: cat,
      ok: res.ok,
      output: ((res.stdout || "") + (res.stderr ? `\n${res.stderr}` : "")).trim().slice(0, 2000)
    });
  }

  const afterKb = await readRootUsedKb(host);
  const beforeUsedMb = Math.round((beforeKb / 1024) * 10) / 10;
  const afterUsedMb = Math.round((afterKb / 1024) * 10) / 10;
  const freedMb =
    beforeKb > 0 && afterKb > 0
      ? Math.max(0, Math.round(((beforeKb - afterKb) / 1024) * 10) / 10)
      : 0;

  return {
    hostId: host.id,
    ok: logs.every((l) => l.ok),
    categoriesCleaned: unique,
    beforeUsedMb,
    afterUsedMb,
    freedMb,
    logs
  };
}
