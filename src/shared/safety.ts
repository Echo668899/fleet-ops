export type SafetyTier = "SAFE_READ" | "MUTATING_CONFIRM" | "CRITICAL_BLOCKED";

export interface SafetyVerdict {
  tier: SafetyTier;
  reason: string;
  matchedRule: string;
  segments: string[];
}

interface CriticalPattern {
  id: string;
  regex: RegExp;
  reason: string;
}

const CRITICAL_PATTERNS: CriticalPattern[] = [
  {
    id: "rm-root-or-system",
    regex: /\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+|--recursive\s+|--force\s+|--no-preserve-root\s+)*(\/|\/\*|\/etc\/?|\/boot\/?|\/usr\/?|\/var\/?|\/lib64?\/?|\/s?bin\/?|\/root\/?|\/home\/?|\/proc\/?|\/sys\/?|\/dev\/?)(\s|$|[;|&])/i,
    reason: "禁止递归或强制删除根目录及核心系统目录（/、/etc、/boot、/usr、/var 等）。"
  },
  {
    id: "rm-no-preserve-root",
    regex: /\brm\b[^\n;|&]*--no-preserve-root\b/i,
    reason: "禁止使用 --no-preserve-root 参数。"
  },
  {
    id: "filesystem-format",
    regex: /\b(mkfs(\.[a-z0-9]+)?|mke2fs|mkswap|wipefs)\b/i,
    reason: "禁止在远程主机直接执行磁盘格式化或文件系统擦除命令（mkfs/wipefs）。"
  },
  {
    id: "raw-disk-overwrite",
    regex: /(\bdd\b[^\n;|&]*\bof=\/dev\/(sd|vd|xvd|nvme|mmcblk|hd|loop|dm-|md)[a-z0-9]*)|(>\s*\/dev\/(sd|vd|xvd|nvme|mmcblk|hd|md)[a-z0-9]*)|\b(shred|fdisk|sfdisk|parted|gdisk)\s+[^\n;|&]*\/dev\//i,
    reason: "禁止直接覆写或重新分区块设备（/dev/sd*、/dev/nvme* 等）。"
  },
  {
    id: "fork-bomb",
    regex: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
    reason: "检测到疑似 Shell Fork 炸弹。"
  },
  {
    id: "sysrq-crash",
    regex: /\/proc\/sysrq-trigger\b/i,
    reason: "禁止向 /proc/sysrq-trigger 写入内核崩溃或强制断电指令。"
  },
  {
    id: "blind-pipe-to-shell",
    regex: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|a|k)?sh\b/i,
    reason: "禁止将远程下载脚本直接通过管道交由 Shell 盲执行（curl/wget | sh），请先下载审查。"
  },
  {
    id: "firewall-flush-or-lockout",
    regex: /(\biptables\s+(-[a-zA-Z]*\s+)*(-F|--flush)\b)|(\biptables\s+-P\s+INPUT\s+DROP\b)|(\bnft\s+flush\s+ruleset\b)|(\bufw\s+(reset|--force\s+reset)\b)/i,
    reason: "禁止一键清空防火墙规则或直接将 INPUT 默认策略设为 DROP，以免导致 SSH 永久失联。"
  },
  {
    id: "ssh-daemon-stop",
    regex: /\b(systemctl\s+(stop|disable|mask)\s+(ssh|sshd)(\.service)?|service\s+(ssh|sshd)\s+stop|rc-service\s+sshd\s+stop|pkill\s+(-9\s+)?sshd|killall\s+(-9\s+)?sshd)\b/i,
    reason: "禁止通过远程会话停止或禁用 sshd 服务，以免切断远程管理通道。"
  },
  {
    id: "root-recursive-perm-corruption",
    regex: /\b(chmod|chown)\s+(-[a-zA-Z]*R[a-zA-Z]*|--recursive)\s+\S+\s+\/(\s|$|[;|&])/i,
    reason: "禁止对根目录 / 递归修改权限或属主（chmod/chown -R /）。"
  },
  {
    id: "critical-auth-file-clobber",
    regex: /(^|[;|&]\s*)(>|truncate\s+[^\n;|&]*)\s*\/etc\/(passwd|shadow|sudoers|ssh\/sshd_config)\b/i,
    reason: "禁止直接清空系统关键认证配置文件（/etc/passwd、/etc/shadow、/etc/sudoers、sshd_config）。"
  },
  {
    id: "host-poweroff-halt",
    regex: /(^|[;|&]\s*)(sudo\s+)?(poweroff|halt|init\s+0|shutdown\s+(-h|-P|--poweroff|--halt))\b/i,
    reason: "禁止远程直接关机断电（poweroff/halt/shutdown -h），以防无带外管理（IPMI/KVM）时无法开机。"
  }
];

const SAFE_READ_BINARIES = new Set([
  "uname",
  "uptime",
  "hostname",
  "hostnamectl",
  "whoami",
  "id",
  "groups",
  "w",
  "who",
  "last",
  "lastlog",
  "date",
  "timedatectl",
  "cal",
  "pwd",
  "ls",
  "dir",
  "stat",
  "file",
  "readlink",
  "realpath",
  "basename",
  "dirname",
  "df",
  "du",
  "free",
  "vmstat",
  "iostat",
  "mpstat",
  "sar",
  "pidstat",
  "lscpu",
  "lsmem",
  "lsblk",
  "blkid",
  "lspci",
  "lsusb",
  "lsmod",
  "dmidecode",
  "nproc",
  "getconf",
  "arch",
  "ps",
  "pstree",
  "pgrep",
  "lsof",
  "cat",
  "tac",
  "nl",
  "head",
  "tail",
  "grep",
  "egrep",
  "fgrep",
  "zgrep",
  "zcat",
  "cut",
  "sort",
  "uniq",
  "wc",
  "tr",
  "column",
  "fold",
  "fmt",
  "diff",
  "cmp",
  "comm",
  "md5sum",
  "sha1sum",
  "sha256sum",
  "sha512sum",
  "cksum",
  "which",
  "whereis",
  "type",
  "locale",
  "printenv",
  "dmesg",
  "ss",
  "netstat",
  "arp",
  "route",
  "traceroute",
  "tracepath",
  "mtr",
  "dig",
  "nslookup",
  "host",
  "getent",
  "ethtool",
  "lsattr",
  "sestatus",
  "aa-status",
  "rc-status",
  "true",
  "false",
  "test",
  "["
]);

/**
 * Splits a shell command line into pipeline/list segments while respecting single and double quotes.
 */
export function splitShellSegments(command: string): string[] {
  const segments: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      current += ch;
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === ";" || ch === "\n") {
        if (current.trim()) segments.push(current.trim());
        current = "";
        continue;
      }
      if (ch === "|" || ch === "&") {
        if (command[i + 1] === ch) {
          i++;
        }
        if (current.trim()) segments.push(current.trim());
        current = "";
        continue;
      }
    }
    current += ch;
  }
  if (current.trim()) segments.push(current.trim());
  return segments;
}

/**
 * Detects output redirection (`>`, `>>`) or subshell substitution (`$(...)`, backticks) outside single quotes.
 */
function hasUnquotedRedirectionOrSubshell(segment: string): {
  hasRedirection: boolean;
  hasSubshell: boolean;
} {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let hasRedirection = false;
  let hasSubshell = false;

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle) {
      if (ch === "`") {
        hasSubshell = true;
      } else if (ch === "$" && segment[i + 1] === "(") {
        hasSubshell = true;
      }
    }
    if (!inSingle && !inDouble && ch === ">") {
      // Allow harmless fd redirection to /dev/null or >&2 / 2>&1
      const rest = segment.slice(i);
      if (/^>&[12]\b/.test(rest)) {
        continue;
      }
      if (/^>+\s*\/dev\/null(\s|$)/.test(rest)) {
        continue;
      }
      hasRedirection = true;
    }
  }
  return { hasRedirection, hasSubshell };
}

function tokenizeSimple(segment: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && /\s/.test(ch)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (current) tokens.push(current);
  return tokens;
}

function isSegmentSafeRead(segment: string): { safe: boolean; reason?: string } {
  const cleaned = segment.replace(/^\(+\s*|\s*\)+\s*$/g, "").trim();
  if (!cleaned) return { safe: true };

  const { hasRedirection, hasSubshell } = hasUnquotedRedirectionOrSubshell(cleaned);
  if (hasRedirection) {
    return { safe: false, reason: "包含文件输出重定向（> / >>）。" };
  }
  if (hasSubshell) {
    return { safe: false, reason: "包含子命令替换（$() 或反引号），需确认内部操作安全性。" };
  }

  // Strip leading VAR=val assignments and fd redirections like 2>/dev/null or 2>&1
  const rawTokens = tokenizeSimple(cleaned).filter(
    (t) => !/^[12]?>(&[12]|\/dev\/null)$/.test(t)
  );
  let idx = 0;
  while (idx < rawTokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(rawTokens[idx])) {
    idx++;
  }
  // Allow read-only wrappers like timeout -k ... / nice / env
  if (rawTokens[idx] === "env") {
    idx++;
    while (idx < rawTokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(rawTokens[idx])) {
      idx++;
    }
  }
  const tokens = rawTokens.slice(idx);
  if (tokens.length === 0) return { safe: true };

  const bin = tokens[0].split("/").pop() ?? tokens[0];
  const args = tokens.slice(1);

  if (SAFE_READ_BINARIES.has(bin)) {
    // hostnamectl / timedatectl only safe with no args or status/show
    if (bin === "hostnamectl" || bin === "timedatectl") {
      if (args.length === 0 || args[0] === "status" || args[0] === "show") {
        return { safe: true };
      }
      return { safe: false, reason: `${bin} ${args[0]} 会修改系统主机名或时间配置。` };
    }
    return { safe: true };
  }

  if (bin === "echo" || bin === "printf") {
    return { safe: true };
  }

  if (bin === "mount") {
    return args.length === 0 || (args.length === 1 && (args[0] === "-l" || args[0] === "-v"))
      ? { safe: true }
      : { safe: false, reason: "mount 带参数可能触发挂载变更。" };
  }

  if (bin === "top" || bin === "htop") {
    return args.some((a) => a.startsWith("-b") || a === "-n" || a.startsWith("-n"))
      ? { safe: true }
      : { safe: false, reason: "top 未带批处理参数（如 -bn1）会进入阻塞交互模式。" };
  }

  if (bin === "ping") {
    return args.some((a) => a === "-c" || a.startsWith("-c"))
      ? { safe: true }
      : { safe: false, reason: "ping 建议附带 -c <次数> 以免无限运行。" };
  }

  if (bin === "find") {
    const unsafeFind = args.some((a) =>
      ["-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprintf"].includes(a)
    );
    return unsafeFind
      ? { safe: false, reason: "find 包含 -delete 或 -exec 等变更动作。" }
      : { safe: true };
  }

  if (bin === "sed") {
    const inPlace = args.some((a) => a === "-i" || a.startsWith("-i") || a === "--in-place");
    return inPlace
      ? { safe: false, reason: "sed -i 会原地修改目标文件。" }
      : { safe: true };
  }

  if (bin === "awk" || bin === "gawk" || bin === "mawk") {
    const joined = args.join(" ");
    return /\bsystem\s*\(/.test(joined)
      ? { safe: false, reason: "awk 脚本内包含 system() 外部命令调用。" }
      : { safe: true };
  }

  if (bin === "jq" || bin === "yq") {
    const inPlace = args.some((a) => a === "-i" || a === "--inplace");
    return inPlace
      ? { safe: false, reason: `${bin} -i 会原地修改文件。` }
      : { safe: true };
  }

  if (bin === "ip") {
    const sub = args.find((a) => !a.startsWith("-"));
    const action = args.filter((a) => !a.startsWith("-"))[1];
    if (
      !sub ||
      (["addr", "address", "a", "route", "r", "link", "l", "neigh", "n", "rule", " netns"].includes(
        sub
      ) &&
        (!action || ["show", "list", "ls", "get"].includes(action)))
    ) {
      return { safe: true };
    }
    return { safe: false, reason: "ip 命令包含网络配置变更子命令。" };
  }

  if (bin === "systemctl") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0] ?? "list-units";
    const readSubs = new Set([
      "status",
      "is-active",
      "is-enabled",
      "is-failed",
      "is-system-running",
      "list-units",
      "list-unit-files",
      "list-timers",
      "list-sockets",
      "list-dependencies",
      "show",
      "cat",
      "help"
    ]);
    return readSubs.has(sub)
      ? { safe: true }
      : { safe: false, reason: `systemctl ${sub} 会更改服务或系统运行状态。` };
  }

  if (bin === "journalctl") {
    const mutating = args.some(
      (a) =>
        a.startsWith("--vacuum") ||
        a === "--rotate" ||
        a === "--flush" ||
        a === "--relinquish-var" ||
        a === "--sync"
    );
    return mutating
      ? { safe: false, reason: "journalctl 包含日志清理或轮转参数。" }
      : { safe: true };
  }

  if (bin === "service" || bin === "rc-service") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    return nonFlags[1] === "status"
      ? { safe: true }
      : { safe: false, reason: `${bin} 非 status 子命令会变更服务状态。` };
  }

  if (bin === "docker" || bin === "podman") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0];
    const sub2 = nonFlags[1];
    const readSubs = new Set([
      "ps",
      "images",
      "info",
      "version",
      "inspect",
      "logs",
      "top",
      "port",
      "diff",
      "events",
      "history",
      "search"
    ]);
    if (readSubs.has(sub)) return { safe: true };
    if (sub === "stats" && args.includes("--no-stream")) return { safe: true };
    if (
      ["container", "image", "network", "volume", "system", "compose"].includes(sub) &&
      ["ls", "list", "ps", "inspect", "logs", "df", "info", "version", "top", "config"].includes(
        sub2
      )
    ) {
      return { safe: true };
    }
    return { safe: false, reason: `${bin} ${sub ?? ""} 可能修改容器或镜像状态。` };
  }

  if (bin === "kubectl") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0];
    if (["get", "describe", "logs", "top", "version", "cluster-info", "api-resources", "explain", "diff"].includes(sub)) {
      return { safe: true };
    }
    return { safe: false, reason: `kubectl ${sub ?? ""} 会变更集群资源。` };
  }

  if (bin === "nginx") {
    if (args.length === 1 && (args[0] === "-t" || args[0] === "-T" || args[0] === "-v" || args[0] === "-V")) {
      return { safe: true };
    }
    return { safe: false, reason: "nginx 命令可能重载或停止服务。" };
  }

  if (bin === "git") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0];
    if (["status", "log", "diff", "show", "branch", "tag", "remote", "rev-parse", "describe"].includes(sub)) {
      return { safe: true };
    }
  }

  return {
    safe: false,
    reason: `命令 "${bin}" 不在免确认只读白名单中，属于潜在状态变更操作。`
  };
}

/**
 * Classifies a shell command into SAFE_READ, MUTATING_CONFIRM, or CRITICAL_BLOCKED.
 */
export function classifyCommand(command: string): SafetyVerdict {
  const trimmed = command.trim();
  if (!trimmed) {
    return {
      tier: "SAFE_READ",
      reason: "空命令。",
      matchedRule: "empty",
      segments: []
    };
  }

  for (const rule of CRITICAL_PATTERNS) {
    if (rule.regex.test(trimmed)) {
      return {
        tier: "CRITICAL_BLOCKED",
        reason: rule.reason,
        matchedRule: rule.id,
        segments: splitShellSegments(trimmed)
      };
    }
  }

  const segments = splitShellSegments(trimmed);
  for (const seg of segments) {
    for (const rule of CRITICAL_PATTERNS) {
      if (rule.regex.test(seg)) {
        return {
          tier: "CRITICAL_BLOCKED",
          reason: rule.reason,
          matchedRule: rule.id,
          segments
        };
      }
    }
  }

  const mutatingReasons: string[] = [];
  for (const seg of segments) {
    const check = isSegmentSafeRead(seg);
    if (!check.safe) {
      mutatingReasons.push(check.reason ?? `子命令 "${seg}" 可能产生状态变更。`);
    }
  }

  if (mutatingReasons.length > 0) {
    return {
      tier: "MUTATING_CONFIRM",
      reason: mutatingReasons[0],
      matchedRule: "mutating-command",
      segments
    };
  }

  return {
    tier: "SAFE_READ",
    reason: "纯只读巡检/查询命令，可安全执行。",
    matchedRule: "safe-read-allowlist",
    segments
  };
}

/**
 * Classifies a remote SFTP write/upload target path.
 */
export function classifyRemoteWritePath(remotePath: string): SafetyVerdict {
  const normalized = remotePath.trim().replace(/\/+/g, "/");
  const blockedExact = new Set([
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/etc/ssh/sshd_config"
  ]);
  if (
    blockedExact.has(normalized) ||
    normalized.startsWith("/boot/") ||
    normalized.startsWith("/dev/") ||
    normalized.startsWith("/proc/") ||
    normalized.startsWith("/sys/")
  ) {
    return {
      tier: "CRITICAL_BLOCKED",
      reason: `禁止通过 SFTP 直接覆写核心系统或认证路径 "${normalized}"。`,
      matchedRule: "sftp-critical-path",
      segments: [normalized]
    };
  }

  return {
    tier: "MUTATING_CONFIRM",
    reason: `写入远程路径 "${normalized}" 会变更远端文件系统，需要确认。`,
    matchedRule: "sftp-write-confirm",
    segments: [normalized]
  };
}
