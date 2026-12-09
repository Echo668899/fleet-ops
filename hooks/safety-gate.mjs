// Users/king/.gemini/antigravity/scratch/fleet-ops/src/shared/i18n.ts
var DEFAULT_LOCALE = "en";

// Users/king/.gemini/antigravity/scratch/fleet-ops/src/shared/safety.ts
var CRITICAL_PATTERNS = [
  {
    id: "rm-root-or-system",
    regex: /\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+|--recursive\s+|--force\s+|--no-preserve-root\s+)*(\/|\/\*|\/etc\/?|\/boot\/?|\/usr\/?|\/var\/?|\/lib64?\/?|\/s?bin\/?|\/root\/?|\/home\/?|\/proc\/?|\/sys\/?|\/dev\/?)(\s|$|[;|&])/i,
    reason: {
      en: "Recursive or forced deletion of root (/) or core system directories (/etc, /boot, /usr, /var, etc.) is forbidden.",
      "zh-CN": "\u7981\u6B62\u9012\u5F52\u6216\u5F3A\u5236\u5220\u9664\u6839\u76EE\u5F55\u53CA\u6838\u5FC3\u7CFB\u7EDF\u76EE\u5F55\uFF08/\u3001/etc\u3001/boot\u3001/usr\u3001/var \u7B49\uFF09\u3002",
      ja: "\u30EB\u30FC\u30C8 (/) \u307E\u305F\u306F\u4E3B\u8981\u30B7\u30B9\u30C6\u30E0\u30C7\u30A3\u30EC\u30AF\u30C8\u30EA (/etc, /boot, /usr, /var \u7B49) \u306E\u524A\u9664\u306F\u7981\u6B62\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  },
  {
    id: "rm-no-preserve-root",
    regex: /\brm\b[^\n;|&]*--no-preserve-root\b/i,
    reason: {
      en: "Using --no-preserve-root with rm is forbidden.",
      "zh-CN": "\u7981\u6B62\u4F7F\u7528 --no-preserve-root \u53C2\u6570\u3002",
      ja: "--no-preserve-root \u30AA\u30D7\u30B7\u30E7\u30F3\u306E\u4F7F\u7528\u306F\u7981\u6B62\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  },
  {
    id: "filesystem-format",
    regex: /\b(mkfs(\.[a-z0-9]+)?|mke2fs|mkswap|wipefs)\b/i,
    reason: {
      en: "Formatting disks or wiping filesystems remotely (mkfs/wipefs) is forbidden.",
      "zh-CN": "\u7981\u6B62\u5728\u8FDC\u7A0B\u4E3B\u673A\u76F4\u63A5\u6267\u884C\u78C1\u76D8\u683C\u5F0F\u5316\u6216\u6587\u4EF6\u7CFB\u7EDF\u64E6\u9664\u547D\u4EE4\uFF08mkfs/wipefs\uFF09\u3002",
      ja: "\u30EA\u30E2\u30FC\u30C8\u30DB\u30B9\u30C8\u3067\u306E\u30C7\u30A3\u30B9\u30AF\u30D5\u30A9\u30FC\u30DE\u30C3\u30C8\u3084\u30D5\u30A1\u30A4\u30EB\u30B7\u30B9\u30C6\u30E0\u6D88\u53BB (mkfs/wipefs) \u306F\u7981\u6B62\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  },
  {
    id: "raw-disk-overwrite",
    regex: /(\bdd\b[^\n;|&]*\bof=\/dev\/(sd|vd|xvd|nvme|mmcblk|hd|loop|dm-|md)[a-z0-9]*)|(>\s*\/dev\/(sd|vd|xvd|nvme|mmcblk|hd|md)[a-z0-9]*)|\b(shred|fdisk|sfdisk|parted|gdisk)\s+[^\n;|&]*\/dev\//i,
    reason: {
      en: "Overwriting or repartitioning raw block devices (/dev/sd*, /dev/nvme*, etc.) is forbidden.",
      "zh-CN": "\u7981\u6B62\u76F4\u63A5\u8986\u5199\u6216\u91CD\u65B0\u5206\u533A\u5757\u8BBE\u5907\uFF08/dev/sd*\u3001/dev/nvme* \u7B49\uFF09\u3002",
      ja: "\u30D6\u30ED\u30C3\u30AF\u30C7\u30D0\u30A4\u30B9 (/dev/sd*, /dev/nvme* \u7B49) \u3078\u306E\u76F4\u63A5\u66F8\u304D\u8FBC\u307F\u3084\u518D\u30D1\u30FC\u30C6\u30A3\u30B7\u30E7\u30F3\u306F\u7981\u6B62\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  },
  {
    id: "fork-bomb",
    regex: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
    reason: {
      en: "Detected shell fork bomb pattern.",
      "zh-CN": "\u68C0\u6D4B\u5230\u7591\u4F3C Shell Fork \u70B8\u5F39\u3002",
      ja: "\u30B7\u30A7\u30EB\u30D5\u30A9\u30FC\u30AF\u30DC\u30E0\u30D1\u30BF\u30FC\u30F3\u304C\u691C\u51FA\u3055\u308C\u307E\u3057\u305F\u3002"
    }
  },
  {
    id: "sysrq-crash",
    regex: /\/proc\/sysrq-trigger\b/i,
    reason: {
      en: "Writing kernel panic or hard-reset triggers to /proc/sysrq-trigger is forbidden.",
      "zh-CN": "\u7981\u6B62\u5411 /proc/sysrq-trigger \u5199\u5165\u5185\u6838\u5D29\u6E83\u6216\u5F3A\u5236\u65AD\u7535\u6307\u4EE4\u3002",
      ja: "/proc/sysrq-trigger \u3078\u306E\u66F8\u304D\u8FBC\u307F\u306F\u7981\u6B62\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  },
  {
    id: "blind-pipe-to-shell",
    regex: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|a|k)?sh\b/i,
    reason: {
      en: "Piping remote scripts directly into a shell (curl/wget | sh) is forbidden; download and inspect first.",
      "zh-CN": "\u7981\u6B62\u5C06\u8FDC\u7A0B\u4E0B\u8F7D\u811A\u672C\u76F4\u63A5\u901A\u8FC7\u7BA1\u9053\u4EA4\u7531 Shell \u76F2\u6267\u884C\uFF08curl/wget | sh\uFF09\uFF0C\u8BF7\u5148\u4E0B\u8F7D\u5BA1\u67E5\u3002",
      ja: "\u30EA\u30E2\u30FC\u30C8\u30B9\u30AF\u30EA\u30D7\u30C8\u3092\u30D1\u30A4\u30D7\u3067\u76F4\u63A5\u30B7\u30A7\u30EB\u5B9F\u884C (curl/wget | sh) \u3059\u308B\u3053\u3068\u306F\u7981\u6B62\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  },
  {
    id: "firewall-flush-or-lockout",
    regex: /(\biptables\s+(-[a-zA-Z]*\s+)*(-F|--flush)\b)|(\biptables\s+-P\s+INPUT\s+DROP\b)|(\bnft\s+flush\s+ruleset\b)|(\bufw\s+(reset|--force\s+reset)\b)/i,
    reason: {
      en: "Flushing firewall rules or setting default INPUT policy to DROP is blocked to prevent permanent SSH lockout.",
      "zh-CN": "\u7981\u6B62\u4E00\u952E\u6E05\u7A7A\u9632\u706B\u5899\u89C4\u5219\u6216\u76F4\u63A5\u5C06 INPUT \u9ED8\u8BA4\u7B56\u7565\u8BBE\u4E3A DROP\uFF0C\u4EE5\u514D\u5BFC\u81F4 SSH \u6C38\u4E45\u5931\u8054\u3002",
      ja: "SSH \u30ED\u30C3\u30AF\u30A2\u30A6\u30C8\u9632\u6B62\u306E\u305F\u3081\u3001\u30D5\u30A1\u30A4\u30A2\u30A6\u30A9\u30FC\u30EB\u306E\u4E00\u62EC\u6D88\u53BB\u3084 INPUT DROP \u8A2D\u5B9A\u306F\u30D6\u30ED\u30C3\u30AF\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  },
  {
    id: "ssh-daemon-stop",
    regex: /\b(systemctl\s+(stop|disable|mask)\s+(ssh|sshd)(\.service)?|service\s+(ssh|sshd)\s+stop|rc-service\s+sshd\s+stop|pkill\s+(-9\s+)?sshd|killall\s+(-9\s+)?sshd)\b/i,
    reason: {
      en: "Stopping or disabling sshd over a remote SSH session is blocked to prevent cutting off management access.",
      "zh-CN": "\u7981\u6B62\u901A\u8FC7\u8FDC\u7A0B\u4F1A\u8BDD\u505C\u6B62\u6216\u7981\u7528 sshd \u670D\u52A1\uFF0C\u4EE5\u514D\u5207\u65AD\u8FDC\u7A0B\u7BA1\u7406\u901A\u9053\u3002",
      ja: "\u7BA1\u7406\u63A5\u7D9A\u306E\u5207\u65AD\u3092\u9632\u3050\u305F\u3081\u3001\u30EA\u30E2\u30FC\u30C8\u7D4C\u7531\u3067\u306E sshd \u505C\u6B62\u30FB\u7121\u52B9\u5316\u306F\u30D6\u30ED\u30C3\u30AF\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  },
  {
    id: "root-recursive-perm-corruption",
    regex: /\b(chmod|chown)\s+(-[a-zA-Z]*R[a-zA-Z]*|--recursive)\s+\S+\s+\/(\s|$|[;|&])/i,
    reason: {
      en: "Recursively changing permissions or ownership on / (chmod/chown -R /) is forbidden.",
      "zh-CN": "\u7981\u6B62\u5BF9\u6839\u76EE\u5F55 / \u9012\u5F52\u4FEE\u6539\u6743\u9650\u6216\u5C5E\u4E3B\uFF08chmod/chown -R /\uFF09\u3002",
      ja: "\u30EB\u30FC\u30C8 / \u306B\u5BFE\u3059\u308B\u518D\u5E30\u7684\u306A\u6A29\u9650\u30FB\u6240\u6709\u8005\u5909\u66F4 (chmod/chown -R /) \u306F\u7981\u6B62\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  },
  {
    id: "critical-auth-file-clobber",
    regex: /(^|[;|&]\s*)(>|truncate\s+[^\n;|&]*)\s*\/etc\/(passwd|shadow|sudoers|ssh\/sshd_config)\b/i,
    reason: {
      en: "Truncating critical authentication files (/etc/passwd, /etc/shadow, /etc/sudoers, sshd_config) is forbidden.",
      "zh-CN": "\u7981\u6B62\u76F4\u63A5\u6E05\u7A7A\u7CFB\u7EDF\u5173\u952E\u8BA4\u8BC1\u914D\u7F6E\u6587\u4EF6\uFF08/etc/passwd\u3001/etc/shadow\u3001/etc/sudoers\u3001sshd_config\uFF09\u3002",
      ja: "\u91CD\u8981\u8A8D\u8A3C\u30D5\u30A1\u30A4\u30EB (/etc/passwd, /etc/shadow, /etc/sudoers, sshd_config) \u306E\u521D\u671F\u5316\u306F\u7981\u6B62\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  },
  {
    id: "host-poweroff-halt",
    regex: /(^|[;|&]\s*)(sudo\s+)?(poweroff|halt|init\s+0|shutdown\s+(-h|-P|--poweroff|--halt))\b/i,
    reason: {
      en: "Remote poweroff/halt is blocked because hosts without IPMI/out-of-band console cannot power back on.",
      "zh-CN": "\u7981\u6B62\u8FDC\u7A0B\u76F4\u63A5\u5173\u673A\u65AD\u7535\uFF08poweroff/halt/shutdown -h\uFF09\uFF0C\u4EE5\u9632\u65E0\u5E26\u5916\u7BA1\u7406\u65F6\u65E0\u6CD5\u5F00\u673A\u3002",
      ja: "\u30EA\u30E2\u30FC\u30C8\u304B\u3089\u306E\u96FB\u6E90\u65AD (poweroff/halt/shutdown -h) \u306F\u5FA9\u65E7\u4E0D\u80FD\u9632\u6B62\u306E\u305F\u3081\u30D6\u30ED\u30C3\u30AF\u3055\u308C\u3066\u3044\u307E\u3059\u3002"
    }
  }
];
var SAFE_READ_BINARIES = /* @__PURE__ */ new Set([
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
function msg(locale, en, zh, ja) {
  if (locale === "zh-CN") return zh;
  if (locale === "ja") return ja ?? en;
  return en;
}
function splitShellSegments(command) {
  const segments = [];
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
        if (ch === "&" && command[i + 1] !== "&" && (command[i - 1] === ">" || command[i - 1] === "<" || command[i + 1] === ">")) {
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
function hasUnquotedRedirectionOrSubshell(segment) {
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
function tokenizeSimple(segment) {
  const tokens = [];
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
function isSegmentSafeRead(segment, locale) {
  const cleaned = segment.replace(/^\(+\s*|\s*\)+\s*$/g, "").trim();
  if (!cleaned) return { safe: true };
  const { hasRedirection, hasSubshell } = hasUnquotedRedirectionOrSubshell(cleaned);
  if (hasRedirection) {
    return {
      safe: false,
      reason: msg(
        locale,
        "Contains file output redirection (> or >>).",
        "\u5305\u542B\u6587\u4EF6\u8F93\u51FA\u91CD\u5B9A\u5411\uFF08> / >>\uFF09\u3002"
      )
    };
  }
  if (hasSubshell) {
    return {
      safe: false,
      reason: msg(
        locale,
        "Contains subshell command substitution ($() or backticks), requiring safety confirmation.",
        "\u5305\u542B\u5B50\u547D\u4EE4\u66FF\u6362\uFF08$() \u6216\u53CD\u5F15\u53F7\uFF09\uFF0C\u9700\u786E\u8BA4\u5185\u90E8\u64CD\u4F5C\u5B89\u5168\u6027\u3002"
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
          `${bin} ${args[0]} \u4F1A\u4FEE\u6539\u7CFB\u7EDF\u4E3B\u673A\u540D\u6216\u65F6\u95F4\u914D\u7F6E\u3002`
        )
      };
    }
    return { safe: true };
  }
  if (bin === "echo" || bin === "printf") return { safe: true };
  if (bin === "mount") {
    return args.length === 0 || args.length === 1 && (args[0] === "-l" || args[0] === "-v") ? { safe: true } : {
      safe: false,
      reason: msg(
        locale,
        "mount with arguments may alter filesystem mounts.",
        "mount \u5E26\u53C2\u6570\u53EF\u80FD\u89E6\u53D1\u6302\u8F7D\u53D8\u66F4\u3002"
      )
    };
  }
  if (bin === "top" || bin === "htop") {
    return args.some((a) => a.startsWith("-b") || a === "-n" || a.startsWith("-n")) ? { safe: true } : {
      safe: false,
      reason: msg(
        locale,
        "top without batch flags (e.g. -bn1) blocks interactively.",
        "top \u672A\u5E26\u6279\u5904\u7406\u53C2\u6570\uFF08\u5982 -bn1\uFF09\u4F1A\u8FDB\u5165\u963B\u585E\u4EA4\u4E92\u6A21\u5F0F\u3002"
      )
    };
  }
  if (bin === "ping") {
    return args.some((a) => a === "-c" || a.startsWith("-c")) ? { safe: true } : {
      safe: false,
      reason: msg(
        locale,
        "ping requires -c <count> to avoid running indefinitely.",
        "ping \u5EFA\u8BAE\u9644\u5E26 -c <\u6B21\u6570> \u4EE5\u514D\u65E0\u9650\u8FD0\u884C\u3002"
      )
    };
  }
  if (bin === "find") {
    const unsafeFind = args.some(
      (a) => ["-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprintf"].includes(a)
    );
    return unsafeFind ? {
      safe: false,
      reason: msg(
        locale,
        "find includes mutating flags such as -delete or -exec.",
        "find \u5305\u542B -delete \u6216 -exec \u7B49\u53D8\u66F4\u52A8\u4F5C\u3002"
      )
    } : { safe: true };
  }
  if (bin === "sed") {
    const inPlace = args.some((a) => a === "-i" || a.startsWith("-i") || a === "--in-place");
    return inPlace ? {
      safe: false,
      reason: msg(locale, "sed -i modifies files in place.", "sed -i \u4F1A\u539F\u5730\u4FEE\u6539\u76EE\u6807\u6587\u4EF6\u3002")
    } : { safe: true };
  }
  if (bin === "awk" || bin === "gawk" || bin === "mawk") {
    const joined = args.join(" ");
    return /\bsystem\s*\(/.test(joined) ? {
      safe: false,
      reason: msg(
        locale,
        "awk script invokes external commands via system().",
        "awk \u811A\u672C\u5185\u5305\u542B system() \u5916\u90E8\u547D\u4EE4\u8C03\u7528\u3002"
      )
    } : { safe: true };
  }
  if (bin === "jq" || bin === "yq") {
    const inPlace = args.some((a) => a === "-i" || a === "--inplace");
    return inPlace ? {
      safe: false,
      reason: msg(locale, `${bin} -i modifies files in place.`, `${bin} -i \u4F1A\u539F\u5730\u4FEE\u6539\u6587\u4EF6\u3002`)
    } : { safe: true };
  }
  if (bin === "ip") {
    const sub = args.find((a) => !a.startsWith("-"));
    const action = args.filter((a) => !a.startsWith("-"))[1];
    if (!sub || ["addr", "address", "a", "route", "r", "link", "l", "neigh", "n", "rule", "netns"].includes(
      sub
    ) && (!action || ["show", "list", "ls", "get"].includes(action))) {
      return { safe: true };
    }
    return {
      safe: false,
      reason: msg(
        locale,
        "ip command includes network configuration changes.",
        "ip \u547D\u4EE4\u5305\u542B\u7F51\u7EDC\u914D\u7F6E\u53D8\u66F4\u5B50\u547D\u4EE4\u3002"
      )
    };
  }
  if (bin === "systemctl") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0] ?? "list-units";
    const readSubs = /* @__PURE__ */ new Set([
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
    return readSubs.has(sub) ? { safe: true } : {
      safe: false,
      reason: msg(
        locale,
        `systemctl ${sub} changes service or system state.`,
        `systemctl ${sub} \u4F1A\u66F4\u6539\u670D\u52A1\u6216\u7CFB\u7EDF\u8FD0\u884C\u72B6\u6001\u3002`
      )
    };
  }
  if (bin === "journalctl") {
    const mutating = args.some(
      (a) => a.startsWith("--vacuum") || a === "--rotate" || a === "--flush" || a === "--relinquish-var" || a === "--sync"
    );
    return mutating ? {
      safe: false,
      reason: msg(
        locale,
        "journalctl includes log vacuum or rotation flags.",
        "journalctl \u5305\u542B\u65E5\u5FD7\u6E05\u7406\u6216\u8F6E\u8F6C\u53C2\u6570\u3002"
      )
    } : { safe: true };
  }
  if (bin === "service" || bin === "rc-service") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    return nonFlags[1] === "status" ? { safe: true } : {
      safe: false,
      reason: msg(
        locale,
        `${bin} subcommands other than status change service state.`,
        `${bin} \u975E status \u5B50\u547D\u4EE4\u4F1A\u53D8\u66F4\u670D\u52A1\u72B6\u6001\u3002`
      )
    };
  }
  if (bin === "docker" || bin === "podman") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0];
    const sub2 = nonFlags[1];
    const readSubs = /* @__PURE__ */ new Set([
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
    if (["container", "image", "network", "volume", "system", "compose"].includes(sub) && ["ls", "list", "ps", "inspect", "logs", "df", "info", "version", "top", "config"].includes(
      sub2
    )) {
      return { safe: true };
    }
    return {
      safe: false,
      reason: msg(
        locale,
        `${bin} ${sub ?? ""} may modify container or image state.`,
        `${bin} ${sub ?? ""} \u53EF\u80FD\u4FEE\u6539\u5BB9\u5668\u6216\u955C\u50CF\u72B6\u6001\u3002`
      )
    };
  }
  if (bin === "kubectl") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0];
    if (["get", "describe", "logs", "top", "version", "cluster-info", "api-resources", "explain", "diff"].includes(
      sub
    )) {
      return { safe: true };
    }
    return {
      safe: false,
      reason: msg(
        locale,
        `kubectl ${sub ?? ""} modifies cluster resources.`,
        `kubectl ${sub ?? ""} \u4F1A\u53D8\u66F4\u96C6\u7FA4\u8D44\u6E90\u3002`
      )
    };
  }
  if (bin === "nginx") {
    if (args.length === 1 && (args[0] === "-t" || args[0] === "-T" || args[0] === "-v" || args[0] === "-V")) {
      return { safe: true };
    }
    return {
      safe: false,
      reason: msg(locale, "nginx command may reload or stop the server.", "nginx \u547D\u4EE4\u53EF\u80FD\u91CD\u8F7D\u6216\u505C\u6B62\u670D\u52A1\u3002")
    };
  }
  if (bin === "ufw") {
    const sub = args.find((a) => !a.startsWith("-"));
    if (sub === "status" || sub === "version") return { safe: true };
    return {
      safe: false,
      reason: msg(locale, "ufw command modifies firewall rules.", "ufw \u547D\u4EE4\u4F1A\u4FEE\u6539\u9632\u706B\u5899\u89C4\u5219\u3002")
    };
  }
  if (bin === "fail2ban-client") {
    const sub = args.find((a) => !a.startsWith("-"));
    if (sub === "status" || sub === "version" || sub === "ping") return { safe: true };
  }
  if (bin === "git") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0];
    if (["status", "log", "diff", "show", "branch", "tag", "remote", "rev-parse", "describe"].includes(
      sub
    )) {
      return { safe: true };
    }
  }
  if (bin === "crontab") {
    if (args.length === 1 && args[0] === "-l") return { safe: true };
    return {
      safe: false,
      reason: msg(locale, "crontab modifies scheduled jobs.", "crontab \u4F1A\u4FEE\u6539\u5B9A\u65F6\u4EFB\u52A1\u3002")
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
    if (innerTokens.length === 0) return { safe: true };
    return isSegmentSafeRead(innerTokens.join(" "), locale);
  }
  return {
    safe: false,
    reason: msg(
      locale,
      `Command "${bin}" is not on the read-only allowlist and may mutate remote state.`,
      `\u547D\u4EE4 "${bin}" \u4E0D\u5728\u514D\u786E\u8BA4\u53EA\u8BFB\u767D\u540D\u5355\u4E2D\uFF0C\u5C5E\u4E8E\u6F5C\u5728\u72B6\u6001\u53D8\u66F4\u64CD\u4F5C\u3002`
    )
  };
}
function classifyCommand(command, locale = DEFAULT_LOCALE) {
  const trimmed = command.trim();
  if (!trimmed) {
    return {
      tier: "SAFE_READ",
      reason: msg(locale, "Empty command.", "\u7A7A\u547D\u4EE4\u3002"),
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
  const mutatingReasons = [];
  for (const seg of segments) {
    const check = isSegmentSafeRead(seg, locale);
    if (!check.safe) {
      mutatingReasons.push(
        check.reason ?? msg(locale, `Subcommand "${seg}" may mutate remote state.`, `\u5B50\u547D\u4EE4 "${seg}" \u53EF\u80FD\u4EA7\u751F\u72B6\u6001\u53D8\u66F4\u3002`)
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
      "\u7EAF\u53EA\u8BFB\u5DE1\u68C0/\u67E5\u8BE2\u547D\u4EE4\uFF0C\u53EF\u5B89\u5168\u6267\u884C\u3002"
    ),
    matchedRule: "safe-read-allowlist",
    segments
  };
}
function classifyRemoteWritePath(remotePath, locale = DEFAULT_LOCALE) {
  const normalized = remotePath.trim().replace(/\/+/g, "/");
  const blockedExact = /* @__PURE__ */ new Set([
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/etc/ssh/sshd_config"
  ]);
  if (blockedExact.has(normalized) || normalized.startsWith("/boot/") || normalized.startsWith("/dev/") || normalized.startsWith("/proc/") || normalized.startsWith("/sys/")) {
    return {
      tier: "CRITICAL_BLOCKED",
      reason: msg(
        locale,
        `Overwriting critical system or authentication path "${normalized}" over SFTP is forbidden.`,
        `\u7981\u6B62\u901A\u8FC7 SFTP \u76F4\u63A5\u8986\u5199\u6838\u5FC3\u7CFB\u7EDF\u6216\u8BA4\u8BC1\u8DEF\u5F84 "${normalized}"\u3002`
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
      `\u5199\u5165\u8FDC\u7A0B\u8DEF\u5F84 "${normalized}" \u4F1A\u53D8\u66F4\u8FDC\u7AEF\u6587\u4EF6\u7CFB\u7EDF\uFF0C\u9700\u8981\u786E\u8BA4\u3002`
    ),
    matchedRule: "sftp-write-confirm",
    segments: [normalized]
  };
}

// Users/king/.gemini/antigravity/scratch/fleet-ops/src/hooks/safety-gate.ts
function extractRawSshRemoteCommand(commandLine) {
  const trimmed = commandLine.trim();
  const firstMatch = trimmed.match(/^(?:sudo\s+)?(ssh|scp|sftp|rsync)\b(.*)$/s);
  if (!firstMatch) {
    return { isRemoteCli: false };
  }
  const bin = firstMatch[1];
  if (bin !== "ssh") {
    return { isRemoteCli: true, tool: bin };
  }
  const rest = firstMatch[2].trim();
  const tokens = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i2 = 0; i2 < rest.length; i2++) {
    const ch = rest[i2];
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
  const flagsWithArg = /* @__PURE__ */ new Set([
    "-b",
    "-B",
    "-c",
    "-D",
    "-E",
    "-e",
    "-F",
    "-I",
    "-i",
    "-J",
    "-L",
    "-l",
    "-m",
    "-O",
    "-o",
    "-p",
    "-Q",
    "-R",
    "-S",
    "-W",
    "-w"
  ]);
  let i = 0;
  let foundHost = false;
  while (i < tokens.length) {
    const tok = tokens[i];
    if (tok === "--") {
      i++;
      if (i < tokens.length) {
        foundHost = true;
        i++;
      }
      break;
    }
    if (flagsWithArg.has(tok)) {
      i += 2;
      continue;
    }
    if (tok.startsWith("-")) {
      i++;
      continue;
    }
    foundHost = true;
    i++;
    break;
  }
  if (!foundHost || i >= tokens.length) {
    return { isRemoteCli: true, tool: "ssh" };
  }
  return {
    isRemoteCli: true,
    tool: "ssh",
    remoteCommand: tokens.slice(i).join(" ")
  };
}
function matchesTool(effectiveTool, name) {
  return effectiveTool === name || effectiveTool.endsWith(`_${name}`);
}
function evaluatePreToolUse(payload) {
  const toolName = payload.toolCall?.name ?? "";
  const rawArgs = payload.toolCall?.args ?? {};
  const effectiveTool = toolName === "call_mcp_tool" && typeof rawArgs.ToolName === "string" ? rawArgs.ToolName : toolName;
  const effectiveArgs = toolName === "call_mcp_tool" && rawArgs.Arguments && typeof rawArgs.Arguments === "object" ? rawArgs.Arguments : rawArgs;
  if (matchesTool(effectiveTool, "fleet_exec")) {
    const cmd = typeof effectiveArgs.command === "string" ? effectiveArgs.command : "";
    const verdict = classifyCommand(cmd, "en");
    if (verdict.tier === "CRITICAL_BLOCKED") {
      return {
        decision: "deny",
        reason: `\u{1F6D1} Fleet Ops Safety Guardrail blocked [${verdict.matchedRule}]: ${verdict.reason}`
      };
    }
    if (verdict.tier === "MUTATING_CONFIRM" && effectiveArgs.confirmMutating === true) {
      const targets = Array.isArray(effectiveArgs.targets) ? effectiveArgs.targets.join(", ") : "remote hosts";
      return {
        decision: "ask",
        reason: `Fleet Ops is about to execute a mutating command on [${targets}]: ${cmd} (${verdict.reason})`
      };
    }
    return { decision: "allow" };
  }
  if (matchesTool(effectiveTool, "fleet_sftp_transfer")) {
    const op = typeof effectiveArgs.operation === "string" ? effectiveArgs.operation : "";
    const remotePath = typeof effectiveArgs.remotePath === "string" ? effectiveArgs.remotePath : "";
    if (op === "upload" || op === "write_text" || op === "rollback") {
      const verdict = classifyRemoteWritePath(remotePath, "en");
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `\u{1F6D1} Fleet Ops SFTP Safety Guardrail blocked: ${verdict.reason}`
        };
      }
      if (effectiveArgs.confirmMutating === true) {
        return {
          decision: "ask",
          reason: `Fleet Ops is about to modify remote path ${remotePath} (operation: ${op}).`
        };
      }
    }
    return { decision: "allow" };
  }
  if (matchesTool(effectiveTool, "fleet_atomic_deploy")) {
    const remotePath = typeof effectiveArgs.remotePath === "string" ? effectiveArgs.remotePath : "";
    const pathVerdict = classifyRemoteWritePath(remotePath, "en");
    if (pathVerdict.tier === "CRITICAL_BLOCKED") {
      return {
        decision: "deny",
        reason: `\u{1F6D1} Fleet Ops Atomic Deploy blocked critical path: ${pathVerdict.reason}`
      };
    }
    for (const cmdKey of ["validateCommand", "reloadCommand"]) {
      const cmdVal = typeof effectiveArgs[cmdKey] === "string" ? effectiveArgs[cmdKey] : "";
      if (cmdVal) {
        const cmdVerdict = classifyCommand(cmdVal, "en");
        if (cmdVerdict.tier === "CRITICAL_BLOCKED") {
          return {
            decision: "deny",
            reason: `\u{1F6D1} Fleet Ops Atomic Deploy blocked destructive ${cmdKey}: ${cmdVerdict.reason}`
          };
        }
      }
    }
    if (effectiveArgs.confirmMutating === true) {
      return {
        decision: "ask",
        reason: `Fleet Ops is about to deploy configuration to ${remotePath}.`
      };
    }
    return { decision: "allow" };
  }
  if (matchesTool(effectiveTool, "fleet_bg_job")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    if (action === "start") {
      const cmd = typeof effectiveArgs.command === "string" ? effectiveArgs.command : "";
      const verdict = classifyCommand(cmd, "en");
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `\u{1F6D1} Fleet Ops Background Job Guardrail blocked [${verdict.matchedRule}]: ${verdict.reason}`
        };
      }
      if (verdict.tier === "MUTATING_CONFIRM" && effectiveArgs.confirmMutating === true) {
        return {
          decision: "ask",
          reason: `Fleet Ops is about to launch background job on ${String(effectiveArgs.hostId ?? "remote host")}: ${cmd}`
        };
      }
    } else if (action === "kill" && effectiveArgs.confirmMutating === true) {
      return {
        decision: "ask",
        reason: `Fleet Ops is about to terminate background job ${String(effectiveArgs.jobId ?? "")} on ${String(effectiveArgs.hostId ?? "remote host")}.`
      };
    }
    return { decision: "allow" };
  }
  if (matchesTool(effectiveTool, "fleet_files")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    if (action === "write") {
      const remotePath = typeof effectiveArgs.remotePath === "string" ? effectiveArgs.remotePath : "";
      const verdict = classifyRemoteWritePath(remotePath, "en");
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `\u{1F6D1} Fleet Ops File Editor Guardrail blocked: ${verdict.reason}`
        };
      }
      if (effectiveArgs.confirmMutating === true) {
        return {
          decision: "ask",
          reason: `Fleet Ops is about to save edits to ${remotePath} on ${String(effectiveArgs.hostId ?? "remote host")}.`
        };
      }
    }
    return { decision: "allow" };
  }
  if (matchesTool(effectiveTool, "fleet_snippets")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    const cmd = typeof effectiveArgs.command === "string" ? effectiveArgs.command : "";
    if ((action === "save" || action === "run") && cmd) {
      const verdict = classifyCommand(cmd, "en");
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `\u{1F6D1} Fleet Ops Snippet Guardrail blocked [${verdict.matchedRule}]: ${verdict.reason}`
        };
      }
    }
    if (action === "run" && effectiveArgs.confirmMutating === true) {
      return {
        decision: "ask",
        reason: `Fleet Ops is about to execute mutating snippet "${String(effectiveArgs.snippetId ?? "")}".`
      };
    }
    return { decision: "allow" };
  }
  if (matchesTool(effectiveTool, "fleet_disk_cleanup")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    if (action === "clean" && effectiveArgs.confirmMutating === true) {
      const cats = Array.isArray(effectiveArgs.categories) ? effectiveArgs.categories.join(", ") : "selected categories";
      return {
        decision: "ask",
        reason: `Fleet Ops is about to clean disk categories [${cats}] on ${String(effectiveArgs.hostId ?? "remote host")}.`
      };
    }
    return { decision: "allow" };
  }
  if (matchesTool(effectiveTool, "fleet_container_service_action")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    const targetType = typeof effectiveArgs.targetType === "string" ? effectiveArgs.targetType : "service";
    const targetName = typeof effectiveArgs.targetName === "string" ? effectiveArgs.targetName.trim() : "";
    if (action === "stop" && targetType === "service" && /^(ssh|sshd|networking|systemd-networkd|networkmanager)(\.service)?$/i.test(targetName)) {
      return {
        decision: "deny",
        reason: `\u{1F6D1} Fleet Ops Lifecycle Guardrail blocked stopping "${targetName}" to prevent remote SSH lockout.`
      };
    }
    if ((action === "restart" || action === "start" || action === "stop" || action === "reload") && effectiveArgs.confirmMutating === true) {
      return {
        decision: "ask",
        reason: `Fleet Ops is about to ${action} ${targetType} "${targetName}" on ${String(effectiveArgs.hostId ?? "remote host")}.`
      };
    }
    return { decision: "allow" };
  }
  if (matchesTool(effectiveTool, "fleet_cron_manager")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    const cmd = typeof effectiveArgs.command === "string" ? effectiveArgs.command : "";
    if (action === "upsert" && cmd) {
      const verdict = classifyCommand(cmd, "en");
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `\u{1F6D1} Fleet Ops Cron Guardrail blocked destructive cron command [${verdict.matchedRule}]: ${verdict.reason}`
        };
      }
    }
    if ((action === "upsert" || action === "remove") && effectiveArgs.confirmMutating === true) {
      return {
        decision: "ask",
        reason: `Fleet Ops is about to ${action} managed cron job "${String(effectiveArgs.idTag ?? "")}" on ${String(effectiveArgs.hostId ?? "remote host")}.`
      };
    }
    return { decision: "allow" };
  }
  if (toolName === "run_command") {
    const cmdLine = typeof rawArgs.CommandLine === "string" ? rawArgs.CommandLine : "";
    const parsed = extractRawSshRemoteCommand(cmdLine);
    if (parsed.isRemoteCli) {
      if (parsed.tool === "ssh" && parsed.remoteCommand) {
        const verdict = classifyCommand(parsed.remoteCommand, "en");
        if (verdict.tier === "CRITICAL_BLOCKED") {
          return {
            decision: "deny",
            reason: `\u{1F6D1} Fleet Ops PreToolUse hook blocked destructive raw SSH command [${verdict.matchedRule}]: ${verdict.reason}`
          };
        }
        if (verdict.tier === "MUTATING_CONFIRM") {
          return {
            decision: "ask",
            reason: `Detected direct terminal SSH state-changing command (${verdict.reason}). Prefer Fleet Ops MCP tools for read-only lock & audit enforcement.`
          };
        }
      } else if (parsed.tool === "scp" || parsed.tool === "sftp" || parsed.tool === "rsync") {
        return {
          decision: "ask",
          reason: `Detected direct terminal ${parsed.tool} file transfer. Please confirm target path (prefer fleet_sftp_transfer for automatic backups & audit logging).`
        };
      }
    }
  }
  return { decision: "allow" };
}
async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  return Buffer.concat(chunks).toString("utf8");
}
async function main() {
  const raw = await readStdin();
  if (!raw.trim()) {
    process.stdout.write(JSON.stringify({ decision: "allow" }) + "\n");
    return;
  }
  try {
    const payload = JSON.parse(raw);
    const result = evaluatePreToolUse(payload);
    process.stdout.write(JSON.stringify(result) + "\n");
  } catch {
    process.stdout.write(JSON.stringify({ decision: "allow" }) + "\n");
  }
}
if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
export {
  evaluatePreToolUse,
  extractRawSshRemoteCommand
};
