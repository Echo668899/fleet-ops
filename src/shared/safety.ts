import { DEFAULT_LOCALE, type SupportedLocale } from "./i18n.js";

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
  reason: Record<SupportedLocale, string>;
}

const CRITICAL_PATTERNS: CriticalPattern[] = [
  {
    id: "rm-root-or-system",
    regex: /\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+|--recursive\s+|--force\s+|--no-preserve-root\s+)*(\/|\/\*|\/etc\/?|\/boot\/?|\/usr\/?|\/var\/?|\/lib64?\/?|\/s?bin\/?|\/root\/?|\/home\/?|\/proc\/?|\/sys\/?|\/dev\/?)(\s|$|[;|&])/i,
    reason: {
      en: "Recursive or forced deletion of root (/) or core system directories (/etc, /boot, /usr, /var, etc.) is forbidden.",
      "zh-CN": "禁止递归或强制删除根目录及核心系统目录（/、/etc、/boot、/usr、/var 等）。",
      ja: "ルート (/) または主要システムディレクトリ (/etc, /boot, /usr, /var 等) の削除は禁止されています。"
    }
  },
  {
    id: "rm-no-preserve-root",
    regex: /\brm\b[^\n;|&]*--no-preserve-root\b/i,
    reason: {
      en: "Using --no-preserve-root with rm is forbidden.",
      "zh-CN": "禁止使用 --no-preserve-root 参数。",
      ja: "--no-preserve-root オプションの使用は禁止されています。"
    }
  },
  {
    id: "filesystem-format",
    regex: /\b(mkfs(\.[a-z0-9]+)?|mke2fs|mkswap|wipefs)\b/i,
    reason: {
      en: "Formatting disks or wiping filesystems remotely (mkfs/wipefs) is forbidden.",
      "zh-CN": "禁止在远程主机直接执行磁盘格式化或文件系统擦除命令（mkfs/wipefs）。",
      ja: "リモートホストでのディスクフォーマットやファイルシステム消去 (mkfs/wipefs) は禁止されています。"
    }
  },
  {
    id: "raw-disk-overwrite",
    regex: /(\bdd\b[^\n;|&]*\bof=\/dev\/(sd|vd|xvd|nvme|mmcblk|hd|loop|dm-|md)[a-z0-9]*)|(>\s*\/dev\/(sd|vd|xvd|nvme|mmcblk|hd|md)[a-z0-9]*)|\b(shred|fdisk|sfdisk|parted|gdisk)\s+[^\n;|&]*\/dev\//i,
    reason: {
      en: "Overwriting or repartitioning raw block devices (/dev/sd*, /dev/nvme*, etc.) is forbidden.",
      "zh-CN": "禁止直接覆写或重新分区块设备（/dev/sd*、/dev/nvme* 等）。",
      ja: "ブロックデバイス (/dev/sd*, /dev/nvme* 等) への直接書き込みや再パーティションは禁止されています。"
    }
  },
  {
    id: "fork-bomb",
    regex: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
    reason: {
      en: "Detected shell fork bomb pattern.",
      "zh-CN": "检测到疑似 Shell Fork 炸弹。",
      ja: "シェルフォークボムパターンが検出されました。"
    }
  },
  {
    id: "sysrq-crash",
    regex: /\/proc\/sysrq-trigger\b/i,
    reason: {
      en: "Writing kernel panic or hard-reset triggers to /proc/sysrq-trigger is forbidden.",
      "zh-CN": "禁止向 /proc/sysrq-trigger 写入内核崩溃或强制断电指令。",
      ja: "/proc/sysrq-trigger への書き込みは禁止されています。"
    }
  },
  {
    id: "blind-pipe-to-shell",
    regex: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|a|k)?sh\b/i,
    reason: {
      en: "Piping remote scripts directly into a shell (curl/wget | sh) is forbidden; download and inspect first.",
      "zh-CN": "禁止将远程下载脚本直接通过管道交由 Shell 盲执行（curl/wget | sh），请先下载审查。",
      ja: "リモートスクリプトをパイプで直接シェル実行 (curl/wget | sh) することは禁止されています。"
    }
  },
  {
    id: "firewall-flush-or-lockout",
    regex: /(\biptables\s+(-[a-zA-Z]*\s+)*(-F|--flush)\b)|(\biptables\s+-P\s+INPUT\s+DROP\b)|(\bnft\s+flush\s+ruleset\b)|(\bufw\s+(reset|--force\s+reset)\b)/i,
    reason: {
      en: "Flushing firewall rules or setting default INPUT policy to DROP is blocked to prevent permanent SSH lockout.",
      "zh-CN": "禁止一键清空防火墙规则或直接将 INPUT 默认策略设为 DROP，以免导致 SSH 永久失联。",
      ja: "SSH ロックアウト防止のため、ファイアウォールの一括消去や INPUT DROP 設定はブロックされています。"
    }
  },
  {
    id: "ssh-daemon-stop",
    regex: /\b(systemctl\s+(stop|disable|mask)\s+(ssh|sshd)(\.service)?|service\s+(ssh|sshd)\s+stop|rc-service\s+sshd\s+stop|pkill\s+(-9\s+)?sshd|killall\s+(-9\s+)?sshd)\b/i,
    reason: {
      en: "Stopping or disabling sshd over a remote SSH session is blocked to prevent cutting off management access.",
      "zh-CN": "禁止通过远程会话停止或禁用 sshd 服务，以免切断远程管理通道。",
      ja: "管理接続の切断を防ぐため、リモート経由での sshd 停止・無効化はブロックされています。"
    }
  },
  {
    id: "root-recursive-perm-corruption",
    regex: /\b(chmod|chown)\s+(-[a-zA-Z]*R[a-zA-Z]*|--recursive)\s+\S+\s+\/(\s|$|[;|&])/i,
    reason: {
      en: "Recursively changing permissions or ownership on / (chmod/chown -R /) is forbidden.",
      "zh-CN": "禁止对根目录 / 递归修改权限或属主（chmod/chown -R /）。",
      ja: "ルート / に対する再帰的な権限・所有者変更 (chmod/chown -R /) は禁止されています。"
    }
  },
  {
    id: "critical-auth-file-clobber",
    regex: /(^|[;|&]\s*)(>|truncate\s+[^\n;|&]*)\s*\/etc\/(passwd|shadow|sudoers|ssh\/sshd_config)\b/i,
    reason: {
      en: "Truncating critical authentication files (/etc/passwd, /etc/shadow, /etc/sudoers, sshd_config) is forbidden.",
      "zh-CN": "禁止直接清空系统关键认证配置文件（/etc/passwd、/etc/shadow、/etc/sudoers、sshd_config）。",
      ja: "重要認証ファイル (/etc/passwd, /etc/shadow, /etc/sudoers, sshd_config) の初期化は禁止されています。"
    }
  },
  {
    id: "host-poweroff-halt",
    regex: /(^|[;|&]\s*)(sudo\s+)?(poweroff|halt|init\s+0|shutdown\s+(-h|-P|--poweroff|--halt))\b/i,
    reason: {
      en: "Remote poweroff/halt is blocked because hosts without IPMI/out-of-band console cannot power back on.",
      "zh-CN": "禁止远程直接关机断电（poweroff/halt/shutdown -h），以防无带外管理时无法开机。",
      ja: "リモートからの電源断 (poweroff/halt/shutdown -h) は復旧不能防止のためブロックされています。"
    }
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
  "ifconfig",
  "pg_isready",
  "true",
  "false",
  "test",
  "["
]);

function msg(
  locale: SupportedLocale,
  en: string,
  zh: string,
  ja?: string
): string {
  if (locale === "zh-CN") return zh;
  if (locale === "ja") return ja ?? en;
  return en;
}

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
        // Do not split on file-descriptor duplication like `2>&1`, `>&2`, `<&0`, or `&>/dev/null`
        if (
          ch === "&" &&
          command[i + 1] !== "&" &&
          (command[i - 1] === ">" || command[i - 1] === "<" || command[i + 1] === ">")
        ) {
          current += ch;
          continue;
        }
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
      const rest = segment.slice(i);
      if (/^>&[12]\b/.test(rest)) continue;
      if (/^>+\s*\/dev\/null(\s|$)/.test(rest)) continue;
      if (segment[i - 1] === "&" && /^>\s*\/dev\/null(\s|$)/.test(rest)) continue;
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

function isSegmentSafeRead(
  segment: string,
  locale: SupportedLocale
): { safe: boolean; reason?: string } {
  const cleaned = segment.replace(/^\(+\s*|\s*\)+\s*$/g, "").trim();
  if (!cleaned) return { safe: true };

  const { hasRedirection, hasSubshell } = hasUnquotedRedirectionOrSubshell(cleaned);
  if (hasRedirection) {
    return {
      safe: false,
      reason: msg(
        locale,
        "Contains file output redirection (> or >>).",
        "包含文件输出重定向（> / >>）。"
      )
    };
  }
  if (hasSubshell) {
    return {
      safe: false,
      reason: msg(
        locale,
        "Contains subshell command substitution ($() or backticks), requiring safety confirmation.",
        "包含子命令替换（$() 或反引号），需确认内部操作安全性。"
      )
    };
  }

  const rawTokens = tokenizeSimple(cleaned).filter(
    (t) => !/^[12]?>(&[12]|\/dev\/null)$/.test(t)
  );
  let idx = 0;
  while (idx < rawTokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(rawTokens[idx])) {
    idx++;
  }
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
    if (bin === "hostnamectl" || bin === "timedatectl") {
      if (args.length === 0 || args[0] === "status" || args[0] === "show") {
        return { safe: true };
      }
      return {
        safe: false,
        reason: msg(
          locale,
          `${bin} ${args[0]} modifies system hostname or time settings.`,
          `${bin} ${args[0]} 会修改系统主机名或时间配置。`
        )
      };
    }
    return { safe: true };
  }

  if (bin === "echo" || bin === "printf") return { safe: true };

  if (bin === "mount") {
    return args.length === 0 || (args.length === 1 && (args[0] === "-l" || args[0] === "-v"))
      ? { safe: true }
      : {
          safe: false,
          reason: msg(
            locale,
            "mount with arguments may alter filesystem mounts.",
            "mount 带参数可能触发挂载变更。"
          )
        };
  }

  if (bin === "top" || bin === "htop") {
    return args.some((a) => a.startsWith("-b") || a === "-n" || a.startsWith("-n"))
      ? { safe: true }
      : {
          safe: false,
          reason: msg(
            locale,
            "top without batch flags (e.g. -bn1) blocks interactively.",
            "top 未带批处理参数（如 -bn1）会进入阻塞交互模式。"
          )
        };
  }

  if (bin === "ping") {
    return args.some((a) => a === "-c" || a.startsWith("-c"))
      ? { safe: true }
      : {
          safe: false,
          reason: msg(
            locale,
            "ping requires -c <count> to avoid running indefinitely.",
            "ping 建议附带 -c <次数> 以免无限运行。"
          )
        };
  }

  if (bin === "find") {
    const unsafeFind = args.some((a) =>
      ["-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprintf"].includes(a)
    );
    return unsafeFind
      ? {
          safe: false,
          reason: msg(
            locale,
            "find includes mutating flags such as -delete or -exec.",
            "find 包含 -delete 或 -exec 等变更动作。"
          )
        }
      : { safe: true };
  }

  if (bin === "sed") {
    const inPlace = args.some((a) => a === "-i" || a.startsWith("-i") || a === "--in-place");
    return inPlace
      ? {
          safe: false,
          reason: msg(locale, "sed -i modifies files in place.", "sed -i 会原地修改目标文件。")
        }
      : { safe: true };
  }

  if (bin === "awk" || bin === "gawk" || bin === "mawk") {
    const joined = args.join(" ");
    return /\bsystem\s*\(/.test(joined)
      ? {
          safe: false,
          reason: msg(
            locale,
            "awk script invokes external commands via system().",
            "awk 脚本内包含 system() 外部命令调用。"
          )
        }
      : { safe: true };
  }

  if (bin === "jq" || bin === "yq") {
    const inPlace = args.some((a) => a === "-i" || a === "--inplace");
    return inPlace
      ? {
          safe: false,
          reason: msg(locale, `${bin} -i modifies files in place.`, `${bin} -i 会原地修改文件。`)
        }
      : { safe: true };
  }

  if (bin === "ip") {
    const sub = args.find((a) => !a.startsWith("-"));
    const action = args.filter((a) => !a.startsWith("-"))[1];
    if (
      !sub ||
      (["addr", "address", "a", "route", "r", "link", "l", "neigh", "n", "rule", "netns"].includes(
        sub
      ) &&
        (!action || ["show", "list", "ls", "get"].includes(action)))
    ) {
      return { safe: true };
    }
    return {
      safe: false,
      reason: msg(
        locale,
        "ip command includes network configuration changes.",
        "ip 命令包含网络配置变更子命令。"
      )
    };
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
      : {
          safe: false,
          reason: msg(
            locale,
            `systemctl ${sub} changes service or system state.`,
            `systemctl ${sub} 会更改服务或系统运行状态。`
          )
        };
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
      ? {
          safe: false,
          reason: msg(
            locale,
            "journalctl includes log vacuum or rotation flags.",
            "journalctl 包含日志清理或轮转参数。"
          )
        }
      : { safe: true };
  }

  if (bin === "service" || bin === "rc-service") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    return nonFlags[1] === "status"
      ? { safe: true }
      : {
          safe: false,
          reason: msg(
            locale,
            `${bin} subcommands other than status change service state.`,
            `${bin} 非 status 子命令会变更服务状态。`
          )
        };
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
    return {
      safe: false,
      reason: msg(
        locale,
        `${bin} ${sub ?? ""} may modify container or image state.`,
        `${bin} ${sub ?? ""} 可能修改容器或镜像状态。`
      )
    };
  }

  if (bin === "kubectl") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0];
    if (
      ["get", "describe", "logs", "top", "version", "cluster-info", "api-resources", "explain", "diff"].includes(
        sub
      )
    ) {
      return { safe: true };
    }
    return {
      safe: false,
      reason: msg(
        locale,
        `kubectl ${sub ?? ""} modifies cluster resources.`,
        `kubectl ${sub ?? ""} 会变更集群资源。`
      )
    };
  }

  if (bin === "nginx") {
    if (
      args.length === 1 &&
      (args[0] === "-t" || args[0] === "-T" || args[0] === "-v" || args[0] === "-V")
    ) {
      return { safe: true };
    }
    return {
      safe: false,
      reason: msg(locale, "nginx command may reload or stop the server.", "nginx 命令可能重载或停止服务。")
    };
  }

  if (bin === "ufw") {
    const sub = args.find((a) => !a.startsWith("-"));
    if (sub === "status" || sub === "version") return { safe: true };
    return {
      safe: false,
      reason: msg(locale, "ufw command modifies firewall rules.", "ufw 命令会修改防火墙规则。")
    };
  }

  if (bin === "fail2ban-client") {
    const sub = args.find((a) => !a.startsWith("-"));
    if (sub === "status" || sub === "version" || sub === "ping") return { safe: true };
  }

  if (bin === "git") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0];
    if (
      ["status", "log", "diff", "show", "branch", "tag", "remote", "rev-parse", "describe"].includes(
        sub
      )
    ) {
      return { safe: true };
    }
  }

  if (bin === "crontab") {
    if (args.length === 1 && args[0] === "-l") return { safe: true };
    return {
      safe: false,
      reason: msg(locale, "crontab modifies scheduled jobs.", "crontab 会修改定时任务。")
    };
  }

  if (bin === "openssl") {
    const sub = args[0];
    const hasOut = args.includes("-out") || args.includes("-keyout");
    if (!hasOut && (sub === "s_client" || sub === "x509" || sub === "version")) {
      return { safe: true };
    }
  }

  if (bin === "redis-cli") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = (nonFlags[0] ?? "").toLowerCase();
    if (sub === "ping" || sub === "info") return { safe: true };
  }

  if (bin === "firewall-cmd") {
    if (args.every((a) => a === "--state" || a === "--list-all" || a === "--list-ports" || a === "--list-services")) {
      return { safe: true };
    }
  }

  if (bin === "iptables" || bin === "ip6tables") {
    if (args.length >= 1 && (args[0] === "-S" || args[0] === "-L")) return { safe: true };
  }

  if (bin === "nft") {
    if (args[0] === "list") return { safe: true };
  }

  if (bin === "xargs") {
    // Recursively verify the target command executed by xargs
    let xi = 0;
    while (xi < args.length) {
      const a = args[xi];
      if (a === "-n" || a === "-P" || a === "-L" || a === "-s" || a === "-I") {
        xi += 2;
        continue;
      }
      if (a.startsWith("-")) {
        xi += 1;
        continue;
      }
      break;
    }
    const innerTokens = args.slice(xi);
    if (innerTokens.length === 0) return { safe: true }; // defaults to echo
    return isSegmentSafeRead(innerTokens.join(" "), locale);
  }

  return {
    safe: false,
    reason: msg(
      locale,
      `Command "${bin}" is not on the read-only allowlist and may mutate remote state.`,
      `命令 "${bin}" 不在免确认只读白名单中，属于潜在状态变更操作。`
    )
  };
}

/**
 * Classifies a shell command into SAFE_READ, MUTATING_CONFIRM, or CRITICAL_BLOCKED.
 */
export function classifyCommand(
  command: string,
  locale: SupportedLocale = DEFAULT_LOCALE
): SafetyVerdict {
  const trimmed = command.trim();
  if (!trimmed) {
    return {
      tier: "SAFE_READ",
      reason: msg(locale, "Empty command.", "空命令。"),
      matchedRule: "empty",
      segments: []
    };
  }

  for (const rule of CRITICAL_PATTERNS) {
    if (rule.regex.test(trimmed)) {
      return {
        tier: "CRITICAL_BLOCKED",
        reason: rule.reason[locale] ?? rule.reason.en,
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
          reason: rule.reason[locale] ?? rule.reason.en,
          matchedRule: rule.id,
          segments
        };
      }
    }
  }

  const mutatingReasons: string[] = [];
  for (const seg of segments) {
    const check = isSegmentSafeRead(seg, locale);
    if (!check.safe) {
      mutatingReasons.push(
        check.reason ??
          msg(locale, `Subcommand "${seg}" may mutate remote state.`, `子命令 "${seg}" 可能产生状态变更。`)
      );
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
    reason: msg(
      locale,
      "Read-only inspection command; safe to execute immediately.",
      "纯只读巡检/查询命令，可安全执行。"
    ),
    matchedRule: "safe-read-allowlist",
    segments
  };
}

/**
 * Classifies a remote SFTP write/upload target path.
 */
export function classifyRemoteWritePath(
  remotePath: string,
  locale: SupportedLocale = DEFAULT_LOCALE
): SafetyVerdict {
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
      reason: msg(
        locale,
        `Overwriting critical system or authentication path "${normalized}" over SFTP is forbidden.`,
        `禁止通过 SFTP 直接覆写核心系统或认证路径 "${normalized}"。`
      ),
      matchedRule: "sftp-critical-path",
      segments: [normalized]
    };
  }

  return {
    tier: "MUTATING_CONFIRM",
    reason: msg(
      locale,
      `Writing to remote path "${normalized}" modifies the remote filesystem and requires confirmation.`,
      `写入远程路径 "${normalized}" 会变更远端文件系统，需要确认。`
    ),
    matchedRule: "sftp-write-confirm",
    segments: [normalized]
  };
}
