// Users/king/.gemini/antigravity/scratch/fleet-ops/src/shared/safety.ts
var CRITICAL_PATTERNS = [
  {
    id: "rm-root-or-system",
    regex: /\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+|--recursive\s+|--force\s+|--no-preserve-root\s+)*(\/|\/\*|\/etc\/?|\/boot\/?|\/usr\/?|\/var\/?|\/lib64?\/?|\/s?bin\/?|\/root\/?|\/home\/?|\/proc\/?|\/sys\/?|\/dev\/?)(\s|$|[;|&])/i,
    reason: "\u7981\u6B62\u9012\u5F52\u6216\u5F3A\u5236\u5220\u9664\u6839\u76EE\u5F55\u53CA\u6838\u5FC3\u7CFB\u7EDF\u76EE\u5F55\uFF08/\u3001/etc\u3001/boot\u3001/usr\u3001/var \u7B49\uFF09\u3002"
  },
  {
    id: "rm-no-preserve-root",
    regex: /\brm\b[^\n;|&]*--no-preserve-root\b/i,
    reason: "\u7981\u6B62\u4F7F\u7528 --no-preserve-root \u53C2\u6570\u3002"
  },
  {
    id: "filesystem-format",
    regex: /\b(mkfs(\.[a-z0-9]+)?|mke2fs|mkswap|wipefs)\b/i,
    reason: "\u7981\u6B62\u5728\u8FDC\u7A0B\u4E3B\u673A\u76F4\u63A5\u6267\u884C\u78C1\u76D8\u683C\u5F0F\u5316\u6216\u6587\u4EF6\u7CFB\u7EDF\u64E6\u9664\u547D\u4EE4\uFF08mkfs/wipefs\uFF09\u3002"
  },
  {
    id: "raw-disk-overwrite",
    regex: /(\bdd\b[^\n;|&]*\bof=\/dev\/(sd|vd|xvd|nvme|mmcblk|hd|loop|dm-|md)[a-z0-9]*)|(>\s*\/dev\/(sd|vd|xvd|nvme|mmcblk|hd|md)[a-z0-9]*)|\b(shred|fdisk|sfdisk|parted|gdisk)\s+[^\n;|&]*\/dev\//i,
    reason: "\u7981\u6B62\u76F4\u63A5\u8986\u5199\u6216\u91CD\u65B0\u5206\u533A\u5757\u8BBE\u5907\uFF08/dev/sd*\u3001/dev/nvme* \u7B49\uFF09\u3002"
  },
  {
    id: "fork-bomb",
    regex: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
    reason: "\u68C0\u6D4B\u5230\u7591\u4F3C Shell Fork \u70B8\u5F39\u3002"
  },
  {
    id: "sysrq-crash",
    regex: /\/proc\/sysrq-trigger\b/i,
    reason: "\u7981\u6B62\u5411 /proc/sysrq-trigger \u5199\u5165\u5185\u6838\u5D29\u6E83\u6216\u5F3A\u5236\u65AD\u7535\u6307\u4EE4\u3002"
  },
  {
    id: "blind-pipe-to-shell",
    regex: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|a|k)?sh\b/i,
    reason: "\u7981\u6B62\u5C06\u8FDC\u7A0B\u4E0B\u8F7D\u811A\u672C\u76F4\u63A5\u901A\u8FC7\u7BA1\u9053\u4EA4\u7531 Shell \u76F2\u6267\u884C\uFF08curl/wget | sh\uFF09\uFF0C\u8BF7\u5148\u4E0B\u8F7D\u5BA1\u67E5\u3002"
  },
  {
    id: "firewall-flush-or-lockout",
    regex: /(\biptables\s+(-[a-zA-Z]*\s+)*(-F|--flush)\b)|(\biptables\s+-P\s+INPUT\s+DROP\b)|(\bnft\s+flush\s+ruleset\b)|(\bufw\s+(reset|--force\s+reset)\b)/i,
    reason: "\u7981\u6B62\u4E00\u952E\u6E05\u7A7A\u9632\u706B\u5899\u89C4\u5219\u6216\u76F4\u63A5\u5C06 INPUT \u9ED8\u8BA4\u7B56\u7565\u8BBE\u4E3A DROP\uFF0C\u4EE5\u514D\u5BFC\u81F4 SSH \u6C38\u4E45\u5931\u8054\u3002"
  },
  {
    id: "ssh-daemon-stop",
    regex: /\b(systemctl\s+(stop|disable|mask)\s+(ssh|sshd)(\.service)?|service\s+(ssh|sshd)\s+stop|rc-service\s+sshd\s+stop|pkill\s+(-9\s+)?sshd|killall\s+(-9\s+)?sshd)\b/i,
    reason: "\u7981\u6B62\u901A\u8FC7\u8FDC\u7A0B\u4F1A\u8BDD\u505C\u6B62\u6216\u7981\u7528 sshd \u670D\u52A1\uFF0C\u4EE5\u514D\u5207\u65AD\u8FDC\u7A0B\u7BA1\u7406\u901A\u9053\u3002"
  },
  {
    id: "root-recursive-perm-corruption",
    regex: /\b(chmod|chown)\s+(-[a-zA-Z]*R[a-zA-Z]*|--recursive)\s+\S+\s+\/(\s|$|[;|&])/i,
    reason: "\u7981\u6B62\u5BF9\u6839\u76EE\u5F55 / \u9012\u5F52\u4FEE\u6539\u6743\u9650\u6216\u5C5E\u4E3B\uFF08chmod/chown -R /\uFF09\u3002"
  },
  {
    id: "critical-auth-file-clobber",
    regex: /(^|[;|&]\s*)(>|truncate\s+[^\n;|&]*)\s*\/etc\/(passwd|shadow|sudoers|ssh\/sshd_config)\b/i,
    reason: "\u7981\u6B62\u76F4\u63A5\u6E05\u7A7A\u7CFB\u7EDF\u5173\u952E\u8BA4\u8BC1\u914D\u7F6E\u6587\u4EF6\uFF08/etc/passwd\u3001/etc/shadow\u3001/etc/sudoers\u3001sshd_config\uFF09\u3002"
  },
  {
    id: "host-poweroff-halt",
    regex: /(^|[;|&]\s*)(sudo\s+)?(poweroff|halt|init\s+0|shutdown\s+(-h|-P|--poweroff|--halt))\b/i,
    reason: "\u7981\u6B62\u8FDC\u7A0B\u76F4\u63A5\u5173\u673A\u65AD\u7535\uFF08poweroff/halt/shutdown -h\uFF09\uFF0C\u4EE5\u9632\u65E0\u5E26\u5916\u7BA1\u7406\uFF08IPMI/KVM\uFF09\u65F6\u65E0\u6CD5\u5F00\u673A\u3002"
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
  "true",
  "false",
  "test",
  "["
]);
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
function isSegmentSafeRead(segment) {
  const cleaned = segment.replace(/^\(+\s*|\s*\)+\s*$/g, "").trim();
  if (!cleaned) return { safe: true };
  const { hasRedirection, hasSubshell } = hasUnquotedRedirectionOrSubshell(cleaned);
  if (hasRedirection) {
    return { safe: false, reason: "\u5305\u542B\u6587\u4EF6\u8F93\u51FA\u91CD\u5B9A\u5411\uFF08> / >>\uFF09\u3002" };
  }
  if (hasSubshell) {
    return { safe: false, reason: "\u5305\u542B\u5B50\u547D\u4EE4\u66FF\u6362\uFF08$() \u6216\u53CD\u5F15\u53F7\uFF09\uFF0C\u9700\u786E\u8BA4\u5185\u90E8\u64CD\u4F5C\u5B89\u5168\u6027\u3002" };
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
      return { safe: false, reason: `${bin} ${args[0]} \u4F1A\u4FEE\u6539\u7CFB\u7EDF\u4E3B\u673A\u540D\u6216\u65F6\u95F4\u914D\u7F6E\u3002` };
    }
    return { safe: true };
  }
  if (bin === "echo" || bin === "printf") {
    return { safe: true };
  }
  if (bin === "mount") {
    return args.length === 0 || args.length === 1 && (args[0] === "-l" || args[0] === "-v") ? { safe: true } : { safe: false, reason: "mount \u5E26\u53C2\u6570\u53EF\u80FD\u89E6\u53D1\u6302\u8F7D\u53D8\u66F4\u3002" };
  }
  if (bin === "top" || bin === "htop") {
    return args.some((a) => a.startsWith("-b") || a === "-n" || a.startsWith("-n")) ? { safe: true } : { safe: false, reason: "top \u672A\u5E26\u6279\u5904\u7406\u53C2\u6570\uFF08\u5982 -bn1\uFF09\u4F1A\u8FDB\u5165\u963B\u585E\u4EA4\u4E92\u6A21\u5F0F\u3002" };
  }
  if (bin === "ping") {
    return args.some((a) => a === "-c" || a.startsWith("-c")) ? { safe: true } : { safe: false, reason: "ping \u5EFA\u8BAE\u9644\u5E26 -c <\u6B21\u6570> \u4EE5\u514D\u65E0\u9650\u8FD0\u884C\u3002" };
  }
  if (bin === "find") {
    const unsafeFind = args.some(
      (a) => ["-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprintf"].includes(a)
    );
    return unsafeFind ? { safe: false, reason: "find \u5305\u542B -delete \u6216 -exec \u7B49\u53D8\u66F4\u52A8\u4F5C\u3002" } : { safe: true };
  }
  if (bin === "sed") {
    const inPlace = args.some((a) => a === "-i" || a.startsWith("-i") || a === "--in-place");
    return inPlace ? { safe: false, reason: "sed -i \u4F1A\u539F\u5730\u4FEE\u6539\u76EE\u6807\u6587\u4EF6\u3002" } : { safe: true };
  }
  if (bin === "awk" || bin === "gawk" || bin === "mawk") {
    const joined = args.join(" ");
    return /\bsystem\s*\(/.test(joined) ? { safe: false, reason: "awk \u811A\u672C\u5185\u5305\u542B system() \u5916\u90E8\u547D\u4EE4\u8C03\u7528\u3002" } : { safe: true };
  }
  if (bin === "jq" || bin === "yq") {
    const inPlace = args.some((a) => a === "-i" || a === "--inplace");
    return inPlace ? { safe: false, reason: `${bin} -i \u4F1A\u539F\u5730\u4FEE\u6539\u6587\u4EF6\u3002` } : { safe: true };
  }
  if (bin === "ip") {
    const sub = args.find((a) => !a.startsWith("-"));
    const action = args.filter((a) => !a.startsWith("-"))[1];
    if (!sub || ["addr", "address", "a", "route", "r", "link", "l", "neigh", "n", "rule", " netns"].includes(
      sub
    ) && (!action || ["show", "list", "ls", "get"].includes(action))) {
      return { safe: true };
    }
    return { safe: false, reason: "ip \u547D\u4EE4\u5305\u542B\u7F51\u7EDC\u914D\u7F6E\u53D8\u66F4\u5B50\u547D\u4EE4\u3002" };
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
    return readSubs.has(sub) ? { safe: true } : { safe: false, reason: `systemctl ${sub} \u4F1A\u66F4\u6539\u670D\u52A1\u6216\u7CFB\u7EDF\u8FD0\u884C\u72B6\u6001\u3002` };
  }
  if (bin === "journalctl") {
    const mutating = args.some(
      (a) => a.startsWith("--vacuum") || a === "--rotate" || a === "--flush" || a === "--relinquish-var" || a === "--sync"
    );
    return mutating ? { safe: false, reason: "journalctl \u5305\u542B\u65E5\u5FD7\u6E05\u7406\u6216\u8F6E\u8F6C\u53C2\u6570\u3002" } : { safe: true };
  }
  if (bin === "service" || bin === "rc-service") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    return nonFlags[1] === "status" ? { safe: true } : { safe: false, reason: `${bin} \u975E status \u5B50\u547D\u4EE4\u4F1A\u53D8\u66F4\u670D\u52A1\u72B6\u6001\u3002` };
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
    return { safe: false, reason: `${bin} ${sub ?? ""} \u53EF\u80FD\u4FEE\u6539\u5BB9\u5668\u6216\u955C\u50CF\u72B6\u6001\u3002` };
  }
  if (bin === "kubectl") {
    const nonFlags = args.filter((a) => !a.startsWith("-"));
    const sub = nonFlags[0];
    if (["get", "describe", "logs", "top", "version", "cluster-info", "api-resources", "explain", "diff"].includes(sub)) {
      return { safe: true };
    }
    return { safe: false, reason: `kubectl ${sub ?? ""} \u4F1A\u53D8\u66F4\u96C6\u7FA4\u8D44\u6E90\u3002` };
  }
  if (bin === "nginx") {
    if (args.length === 1 && (args[0] === "-t" || args[0] === "-T" || args[0] === "-v" || args[0] === "-V")) {
      return { safe: true };
    }
    return { safe: false, reason: "nginx \u547D\u4EE4\u53EF\u80FD\u91CD\u8F7D\u6216\u505C\u6B62\u670D\u52A1\u3002" };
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
    reason: `\u547D\u4EE4 "${bin}" \u4E0D\u5728\u514D\u786E\u8BA4\u53EA\u8BFB\u767D\u540D\u5355\u4E2D\uFF0C\u5C5E\u4E8E\u6F5C\u5728\u72B6\u6001\u53D8\u66F4\u64CD\u4F5C\u3002`
  };
}
function classifyCommand(command) {
  const trimmed = command.trim();
  if (!trimmed) {
    return {
      tier: "SAFE_READ",
      reason: "\u7A7A\u547D\u4EE4\u3002",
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
  const mutatingReasons = [];
  for (const seg of segments) {
    const check = isSegmentSafeRead(seg);
    if (!check.safe) {
      mutatingReasons.push(check.reason ?? `\u5B50\u547D\u4EE4 "${seg}" \u53EF\u80FD\u4EA7\u751F\u72B6\u6001\u53D8\u66F4\u3002`);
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
    reason: "\u7EAF\u53EA\u8BFB\u5DE1\u68C0/\u67E5\u8BE2\u547D\u4EE4\uFF0C\u53EF\u5B89\u5168\u6267\u884C\u3002",
    matchedRule: "safe-read-allowlist",
    segments
  };
}
function classifyRemoteWritePath(remotePath) {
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
      reason: `\u7981\u6B62\u901A\u8FC7 SFTP \u76F4\u63A5\u8986\u5199\u6838\u5FC3\u7CFB\u7EDF\u6216\u8BA4\u8BC1\u8DEF\u5F84 "${normalized}"\u3002`,
      matchedRule: "sftp-critical-path",
      segments: [normalized]
    };
  }
  return {
    tier: "MUTATING_CONFIRM",
    reason: `\u5199\u5165\u8FDC\u7A0B\u8DEF\u5F84 "${normalized}" \u4F1A\u53D8\u66F4\u8FDC\u7AEF\u6587\u4EF6\u7CFB\u7EDF\uFF0C\u9700\u8981\u786E\u8BA4\u3002`,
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
function evaluatePreToolUse(payload) {
  const toolName = payload.toolCall?.name ?? "";
  const rawArgs = payload.toolCall?.args ?? {};
  const effectiveTool = toolName === "call_mcp_tool" && typeof rawArgs.ToolName === "string" ? rawArgs.ToolName : toolName;
  const effectiveArgs = toolName === "call_mcp_tool" && rawArgs.Arguments && typeof rawArgs.Arguments === "object" ? rawArgs.Arguments : rawArgs;
  if (effectiveTool === "fleet_exec" || effectiveTool.endsWith("_fleet_exec")) {
    const cmd = typeof effectiveArgs.command === "string" ? effectiveArgs.command : "";
    const verdict = classifyCommand(cmd);
    if (verdict.tier === "CRITICAL_BLOCKED") {
      return {
        decision: "deny",
        reason: `\u{1F6D1} Fleet Ops \u5B89\u5168\u62A4\u680F\u786C\u62E6\u622A [${verdict.matchedRule}]\uFF1A${verdict.reason}`
      };
    }
    if (verdict.tier === "MUTATING_CONFIRM" && effectiveArgs.confirmMutating === true) {
      const targets = Array.isArray(effectiveArgs.targets) ? effectiveArgs.targets.join(", ") : "\u8FDC\u7A0B\u4E3B\u673A";
      return {
        decision: "ask",
        reason: `Fleet Ops \u5373\u5C06\u5BF9 [${targets}] \u6267\u884C\u8FDC\u7A0B\u53D8\u66F4\u547D\u4EE4\uFF1A${cmd}\uFF08${verdict.reason}\uFF09`
      };
    }
    return { decision: "allow" };
  }
  if (effectiveTool === "fleet_sftp_transfer" || effectiveTool.endsWith("_fleet_sftp_transfer")) {
    const op = typeof effectiveArgs.operation === "string" ? effectiveArgs.operation : "";
    const remotePath = typeof effectiveArgs.remotePath === "string" ? effectiveArgs.remotePath : "";
    if (op === "upload" || op === "write_text") {
      const verdict = classifyRemoteWritePath(remotePath);
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `\u{1F6D1} Fleet Ops SFTP \u5B89\u5168\u62A4\u680F\u786C\u62E6\u622A\uFF1A${verdict.reason}`
        };
      }
      if (effectiveArgs.confirmMutating === true) {
        return {
          decision: "ask",
          reason: `Fleet Ops \u5373\u5C06\u5199\u5165\u8FDC\u7A0B\u6587\u4EF6 ${remotePath}\uFF08\u64CD\u4F5C\uFF1A${op}\uFF09`
        };
      }
    }
    return { decision: "allow" };
  }
  if (toolName === "run_command") {
    const cmdLine = typeof rawArgs.CommandLine === "string" ? rawArgs.CommandLine : "";
    const parsed = extractRawSshRemoteCommand(cmdLine);
    if (parsed.isRemoteCli) {
      if (parsed.tool === "ssh" && parsed.remoteCommand) {
        const verdict = classifyCommand(parsed.remoteCommand);
        if (verdict.tier === "CRITICAL_BLOCKED") {
          return {
            decision: "deny",
            reason: `\u{1F6D1} Fleet Ops \u5B89\u5168\u94A9\u5B50\u62E6\u622A\u4E86\u7EC8\u7AEF\u76F4\u63A5\u6267\u884C\u7684\u9AD8\u5371 SSH \u547D\u4EE4 [${verdict.matchedRule}]\uFF1A${verdict.reason}`
          };
        }
        if (verdict.tier === "MUTATING_CONFIRM") {
          return {
            decision: "ask",
            reason: `\u68C0\u6D4B\u5230\u901A\u8FC7\u7EC8\u7AEF\u76F4\u63A5\u6267\u884C\u8FDC\u7A0B SSH \u53D8\u66F4\u547D\u4EE4\uFF08${verdict.reason}\uFF09\u3002\u5EFA\u8BAE\u6539\u7528 Fleet Ops \u5DE5\u5177\u4EE5\u7EB3\u5165\u53EA\u8BFB\u4FDD\u62A4\u4E0E\u5BA1\u8BA1\u65E5\u5FD7\u3002`
          };
        }
      } else if (parsed.tool === "scp" || parsed.tool === "sftp" || parsed.tool === "rsync") {
        return {
          decision: "ask",
          reason: `\u68C0\u6D4B\u5230\u901A\u8FC7\u7EC8\u7AEF\u76F4\u63A5\u8C03\u7528 ${parsed.tool} \u4F20\u8F93\u6587\u4EF6\uFF0C\u8BF7\u786E\u8BA4\u76EE\u6807\u8DEF\u5F84\u65E0\u8BEF\uFF08\u63A8\u8350\u4F7F\u7528 fleet_sftp_transfer \u81EA\u52A8\u521B\u5EFA\u5907\u4EFD\u4E0E\u8BB0\u5F55\u5BA1\u8BA1\uFF09\u3002`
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
