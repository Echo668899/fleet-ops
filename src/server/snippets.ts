import fs from "node:fs";
import path from "node:path";
import type { SupportedLocale } from "../shared/i18n.js";
import { classifyCommand, type SafetyTier } from "../shared/safety.js";

export type SnippetCategory = "system" | "network" | "docker" | "logs" | "custom";

export interface CommandSnippet {
  id: string;
  title: string;
  description: string;
  command: string;
  category: SnippetCategory;
  defaultTag?: string;
  builtIn: boolean;
  safetyTier: SafetyTier;
}

export interface GeneratedSnippetDraft {
  ok: boolean;
  prompt: string;
  title: string;
  description: string;
  command: string;
  category: SnippetCategory;
  defaultTag?: string;
  safetyTier: SafetyTier;
  explanation: string;
  matchedRules: string[];
  error?: string;
}

interface StoredCustomSnippet {
  id: string;
  title: string;
  description?: string;
  command: string;
  category?: SnippetCategory;
  defaultTag?: string;
}

const BUILTIN_SNIPPETS: Array<Omit<CommandSnippet, "safetyTier">> = [
  {
    id: "top-cpu-mem",
    title: "Top CPU & Memory Processes",
    description: "List the top 10 CPU and top 10 memory-consuming processes.",
    command:
      "ps -eo pid,user,%cpu,%mem,rss,stat,comm --sort=-%cpu 2>/dev/null | head -n 11 && echo '---' && ps -eo pid,user,%cpu,%mem,rss,stat,comm --sort=-%mem 2>/dev/null | head -n 11 || ps -o pid,user,vsz,stat,comm | head -n 20",
    category: "system",
    builtIn: true
  },
  {
    id: "docker-overview",
    title: "Docker Containers & Storage Footprint",
    description: "Show all containers (status, restarts, ports) and Docker disk usage breakdown.",
    command: "docker ps -a && echo '---' && docker system df",
    category: "docker",
    builtIn: true
  },
  {
    id: "listening-sockets",
    title: "Listening TCP/UDP Ports & Socket Summary",
    description: "Inspect active listening network services and TCP connection state totals.",
    command:
      "ss -tulpn 2>/dev/null | head -n 35 && echo '---' && ss -s 2>/dev/null || netstat -tulpn 2>/dev/null | head -n 35",
    category: "network",
    builtIn: true
  },
  {
    id: "nginx-top-ips",
    title: "Nginx Top 15 Client IPs & 5xx Errors",
    description: "Aggregate top client IPs and recent 5xx status codes from Nginx access.log.",
    command:
      "tail -n 5000 /var/log/nginx/access.log 2>/dev/null | awk '{print $1}' | sort | uniq -c | sort -rn | head -n 15 && echo '--- 5xx ---' && tail -n 5000 /var/log/nginx/access.log 2>/dev/null | awk '$9 ~ /^5[0-9][0-9]$/ {print $9, $7}' | sort | uniq -c | sort -rn | head -n 10",
    category: "logs",
    defaultTag: "web",
    builtIn: true
  },
  {
    id: "disk-large-dirs",
    title: "Disk Mounts, Inodes & Largest /var Folders",
    description: "Check block and inode utilization across filesystems plus largest /var directories.",
    command:
      "df -Pk && echo '--- INODES ---' && df -Pi && echo '--- TOP /var (KB, excluding docker overlay) ---' && (du --exclude=/var/lib/docker --exclude=/var/lib/containerd -xsk /var/* 2>/dev/null || du -xsk /var/log /var/cache /var/tmp 2>/dev/null) | sort -rn | head -n 12",
    category: "system",
    builtIn: true
  },
  {
    id: "recent-ssh-auth",
    title: "Recent SSH Auth & Brute-Force Check",
    description: "Summarize accepted and failed SSH logins over the past 24 hours.",
    command:
      "journalctl -u ssh -u sshd --since '24 hours ago' --no-pager 2>/dev/null | grep -E 'Failed password|Invalid user|Accepted ' | tail -n 25 || grep -E 'Failed password|Invalid user|Accepted ' /var/log/auth.log /var/log/secure 2>/dev/null | tail -n 25",
    category: "logs",
    builtIn: true
  },
  {
    id: "kernel-oom-check",
    title: "Kernel OOM-Killer & Hardware Errors",
    description: "Check kernel ring buffer for recent Out-Of-Memory kills or I/O errors.",
    command:
      "dmesg -T 2>/dev/null | grep -i -E 'out of memory|oom-killer|killed process|i/o error|ext4-fs error' | tail -n 20 || dmesg | grep -i -E 'out of memory|killed process' | tail -n 20",
    category: "logs",
    builtIn: true
  },
  {
    id: "failed-systemd-units",
    title: "Failed Systemd Services & Recent Errors",
    description: "List failed systemd units and recent priority-err journal entries.",
    command:
      "systemctl --failed --no-pager 2>/dev/null && echo '---' && journalctl -p err..emerg --since '6 hours ago' -n 25 --no-pager 2>/dev/null || rc-status --crashed 2>/dev/null",
    category: "system",
    builtIn: true
  }
];

function sq(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function l10n(locale: SupportedLocale, en: string, zh: string, ja?: string): string {
  if (locale === "zh-CN") return zh;
  if (locale === "ja") return ja ?? en;
  return en;
}

const KNOWN_DAEMONS = [
  "nginx",
  "openresty",
  "caddy",
  "apache2",
  "httpd",
  "mysql",
  "mariadb",
  "mysqld",
  "postgres",
  "postgresql",
  "redis",
  "redis-server",
  "mongodb",
  "mongod",
  "elasticsearch",
  "kibana",
  "docker",
  "containerd",
  "sshd",
  "ssh",
  "ufw",
  "fail2ban",
  "cron",
  "crond",
  "pm2",
  "node",
  "python",
  "python3",
  "java",
  "php-fpm",
  "temporal",
  "postiz",
  "1panel"
];

function extractPort(text: string): number | null {
  const patterns = [
    /(?:port|端口|ポート)\s*[:#]?\s*(\d{2,5})\b/i,
    /\b(\d{2,5})\s*(?:port|端口|番ポート|番)/i,
    /:(\d{2,5})\b/
  ];
  for (const re of patterns) {
    const m = text.match(re);
    if (m) {
      const p = Number.parseInt(m[1], 10);
      if (p >= 1 && p <= 65535) return p;
    }
  }
  return null;
}

function extractCount(text: string, fallback: number): number {
  const patterns = [
    /(?:top|前|head|tail|last|最近|最新|直近)\s*(\d{1,3})\b/i,
    /\b(\d{1,3})\s*(?:个|条|行|项|件|lines|rows|entries|processes|items)/i
  ];
  for (const re of patterns) {
    const m = text.match(re);
    if (m) {
      const n = Number.parseInt(m[1], 10);
      if (n >= 1 && n <= 500) return n;
    }
  }
  return fallback;
}

function extractSizeThreshold(text: string): { findArg: string; display: string } | null {
  const m = text.match(
    /(?:>|>=|大于|超过|larger\s+than|bigger\s+than|over|超|以上)\s*(\d+)\s*(k|kb|m|mb|g|gb)\b/i
  ) ?? text.match(/\b(\d+)\s*(mb|gb)\b/i);
  if (!m) return null;
  const num = Number.parseInt(m[1], 10);
  if (!Number.isFinite(num) || num <= 0) return null;
  const u = m[2].toLowerCase();
  if (u.startsWith("g")) return { findArg: `+${num}G`, display: `${num}GB` };
  if (u.startsWith("k")) return { findArg: `+${num}k`, display: `${num}KB` };
  return { findArg: `+${num}M`, display: `${num}MB` };
}

function extractUnixPath(text: string, fallback: string): string {
  const m = text.match(/(?:^|\s|在|in|under|目录|路径)(['"]?)(\/[A-Za-z0-9._/-]*)\1/i);
  const candidate = m?.[2]?.trim();
  if (candidate && /^\/[A-Za-z0-9._/-]*$/.test(candidate)) {
    return candidate.length > 1 ? candidate.replace(/\/+$/, "") : "/";
  }
  return fallback;
}

function extractTargetUnit(text: string): string | null {
  const explicit =
    text.match(/(?:container|容器|コンテナ|service|服务|サービス|process|进程|プロセス)\s+['"`]?([A-Za-z0-9_.@-]{2,48})['"`]?/i) ??
    text.match(/['"`]([A-Za-z0-9_.@-]{2,48})['"`]\s*(?:的)?(?:容器|服务|进程|日志|状态|container|service|logs)/i);
  if (explicit && /^[A-Za-z0-9_.@-]+$/.test(explicit[1])) {
    const tok = explicit[1];
    if (!/^(status|logs|log|list|all|top|cpu|mem|memory|port|ports)$/i.test(tok)) {
      return tok;
    }
  }
  const lower = text.toLowerCase();
  for (const d of KNOWN_DAEMONS) {
    const re = new RegExp(`(^|[^a-z0-9_-])${d.replace("-", "\\-")}([^a-z0-9_-]|$)`, "i");
    if (re.test(lower)) return d;
  }
  return null;
}

function extractDomain(text: string): string | null {
  const m = text.match(/\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24})\b/);
  if (!m) return null;
  const cand = m[1].toLowerCase();
  if (cand.endsWith(".log") || cand.endsWith(".conf") || cand.endsWith(".service") || cand.endsWith(".sh")) {
    return null;
  }
  return cand;
}

interface MatchedSegment {
  id: string;
  title: string;
  category: SnippetCategory;
  defaultTag?: string;
  command: string;
  explanation: string;
}

/**
 * Synthesizes a safe, POSIX/Linux compatible operational shell snippet from a natural-language
 * description (supports English, Simplified Chinese, and Japanese, parameter extraction, and multi-intent chaining).
 */
export function generateSnippetFromDescription(
  rawPrompt: string,
  locale: SupportedLocale = "en"
): GeneratedSnippetDraft {
  const prompt = rawPrompt.trim();
  if (!prompt) {
    return {
      ok: false,
      prompt: "",
      title: "",
      description: "",
      command: "",
      category: "custom",
      safetyTier: "SAFE_READ",
      explanation: "",
      matchedRules: [],
      error: l10n(
        locale,
        "Please enter a text description of what you want the command to do.",
        "请输入想要执行的运维任务文字描述。",
        "実行したい操作の説明を入力してください。"
      )
    };
  }

  // Reject blatantly destructive natural-language requests immediately
  if (
    /(格式化|清空磁盘|删除根目录|抹除数据|破坏|rm\s+-rf\s+\/|mkfs\.|dd\s+if=.*of=\/dev\/|wipe\s+disk|format\s+disk|drop\s+database)/i.test(
      prompt
    )
  ) {
    return {
      ok: false,
      prompt,
      title: "",
      description: prompt,
      command: "",
      category: "custom",
      safetyTier: "CRITICAL_BLOCKED",
      explanation: "",
      matchedRules: ["blocked-destructive-intent"],
      error: l10n(
        locale,
        "Safety Guardrail: Fleet Ops refuses to synthesize destructive or disk-wiping commands.",
        "安全护栏拦截：Fleet Ops 拒绝生成删库、清空磁盘或破坏系统的危险指令。",
        "安全ガードレール: 破壊的なコマンドの生成はブロックされました。"
      )
    };
  }

  // If user directly pasted a valid shell command (e.g. "df -h && free -m"), validate and wrap it
  const directCheck = classifyCommand(prompt, locale);
  if (
    /^(ps|df|du|free|uptime|ss|netstat|docker|podman|systemctl|journalctl|tail|head|grep|awk|find|ls|cat|ip|ufw|crontab|redis-cli|openssl|uname|lsof|vmstat|iostat|dmesg|w|who|last)\b/.test(
      prompt
    )
  ) {
    if (directCheck.tier === "CRITICAL_BLOCKED") {
      return {
        ok: false,
        prompt,
        title: "",
        description: prompt,
        command: "",
        category: "custom",
        safetyTier: "CRITICAL_BLOCKED",
        explanation: "",
        matchedRules: ["direct-blocked"],
        error: directCheck.reason
      };
    }
    return {
      ok: true,
      prompt,
      title: prompt.slice(0, 42),
      description: prompt,
      command: prompt,
      category: "custom",
      safetyTier: directCheck.tier,
      explanation: l10n(
        locale,
        "Recognized direct Linux shell command and verified safety tier.",
        "已识别为直接输入的 Linux Shell 命令并完成安全分级校验。",
        "直接入力された Linux コマンドを認識し、安全性を検証しました。"
      ),
      matchedRules: ["direct-shell"]
    };
  }

  const lower = prompt.toLowerCase();
  const segments: MatchedSegment[] = [];

  const port = extractPort(prompt);
  const count = extractCount(prompt, 15);
  const sizeThresh = extractSizeThreshold(prompt);
  const targetUnit = extractTargetUnit(prompt);
  const domain = extractDomain(prompt);

  // 1. Specific Port or Listening Ports
  if (port !== null || /(端口|port|listen|监听|待受|ポート|socket)/i.test(prompt)) {
    if (port !== null) {
      segments.push({
        id: "port-process",
        title: l10n(
          locale,
          `Check Process Listening on Port ${port}`,
          `查看占用 ${port} 端口的进程与连接`,
          `ポート ${port} を使用中のプロセス確認`
        ),
        category: "network",
        command: `ss -tulpn 2>/dev/null | grep -E ':${port}\\b' || lsof -nP -i :${port} 2>/dev/null || netstat -tulpn 2>/dev/null | grep -E ':${port}\\b' || echo 'No listener on port ${port}'`,
        explanation: l10n(
          locale,
          `Checks listening TCP/UDP sockets and owning PID/process on port ${port} (with ss/lsof/netstat fallback).`,
          `通过 ss / lsof / netstat 多级兼容方式查询绑定在 ${port} 端口的服务与 PID。`,
          `ss / lsof / netstat を使用してポート ${port} の待受プロセスを特定します。`
        )
      });
    } else {
      segments.push({
        id: "listening-ports",
        title: l10n(
          locale,
          "Active Listening Ports & Processes",
          "查看所有监听端口及对应进程",
          "待受ポートとプロセス一覧"
        ),
        category: "network",
        command: `ss -tulpn 2>/dev/null | head -n ${Math.max(20, count)} || netstat -tulpn 2>/dev/null | head -n ${Math.max(20, count)}`,
        explanation: l10n(
          locale,
          "Lists active TCP/UDP listening sockets and process owners.",
          "列出当前主机所有活跃的 TCP/UDP 监听端口与所属进程。",
          "アクティブな TCP/UDP 待受ポートとプロセスを表示します。"
        )
      });
    }
  }

  // 2. Large Files or Directory Size Ranking
  if (
    sizeThresh !== null ||
    /(大文件|最大.*文件|最大.*目录|占空间|large\s+files|big\s+files|largest\s+files|largest\s+dir|サイズが大きい)/i.test(
      prompt
    )
  ) {
    const dir = extractUnixPath(prompt, "/var");
    const qDir = sq(dir);
    if (sizeThresh) {
      segments.push({
        id: "large-files-threshold",
        title: l10n(
          locale,
          `Find Files > ${sizeThresh.display} in ${dir}`,
          `查找 ${dir} 下大于 ${sizeThresh.display} 的大文件`,
          `${dir} 内の ${sizeThresh.display} 以上のファイルを検索`
        ),
        category: "system",
        command: `find ${qDir} -xdev -type f -size ${sizeThresh.findArg} -print0 2>/dev/null | xargs -0 -r ls -lh 2>/dev/null | awk '{print $5, $6, $7, $9}' | sort -hr | head -n ${count}`,
        explanation: l10n(
          locale,
          `Scans ${dir} (single filesystem) for files exceeding ${sizeThresh.display}, sorted largest first.`,
          `在 ${dir} 分区下检索超过 ${sizeThresh.display} 的文件并按大小降序排列。`,
          `${dir} 内で ${sizeThresh.display} を超えるファイルをサイズ順に表示します。`
        )
      });
    } else {
      segments.push({
        id: "largest-dirs-files",
        title: l10n(
          locale,
          `Largest Directories & Files under ${dir}`,
          `查看 ${dir} 下占用空间最大的目录与文件`,
          `${dir} 配下の大容量ディレクトリ一覧`
        ),
        category: "system",
        command: `(du --exclude=/var/lib/docker --exclude=/var/lib/containerd -xsk ${qDir}/* 2>/dev/null || du -xsk ${qDir}/* 2>/dev/null) | sort -rn | head -n ${count} | awk '{printf "%.1f MB\\t%s\\n", $1/1024, $2}'`,
        explanation: l10n(
          locale,
          `Ranks top ${count} subdirectories under ${dir} in MB (skipping Docker overlay2 inode storms).`,
          `统计 ${dir} 下占用空间最高的前 ${count} 个子目录（以 MB 显示，自动避开 Docker overlay2 卡顿）。`,
          `${dir} 内の容量上位 ${count} ディレクトリを MB 単位で表示します。`
        )
      });
    }
  }

  // 3. Recently Modified Files
  if (/(最近修改|最新修改|刚改动|recently\s+modified|recent\s+files|changed\s+files|最近更新されたファイル)/i.test(prompt)) {
    const dir = extractUnixPath(prompt, "/etc");
    segments.push({
      id: "recent-modified-files",
      title: l10n(
        locale,
        `Recently Modified Files in ${dir}`,
        `查看 ${dir} 下最近修改的文件`,
        `${dir} 内で最近変更されたファイル`
      ),
      category: "system",
      command: `find ${sq(dir)} -maxdepth 3 -type f -mtime -2 -print0 2>/dev/null | xargs -0 -r ls -lt 2>/dev/null | head -n ${count}`,
      explanation: l10n(
        locale,
        `Finds files modified within the last 48 hours under ${dir}.`,
        `查找 ${dir} 下最近 48 小时内发生修改的配置文件或脚本。`,
        `${dir} 内で直近 48 時間以内に更新されたファイルを表示します。`
      )
    });
  }

  // 4. Nginx / Web Access & Error Logs (502 / 500 / 404 / Top IP / QPS)
  if (/(nginx|openresty|caddy|502|503|504|500|404|5xx|4xx|访问日志|access\.log|web\s*日志)/i.test(prompt)) {
    const codeMatch = prompt.match(/\b(400|401|403|404|429|499|500|502|503|504|4xx|5xx)\b/i);
    if (codeMatch) {
      const codeRaw = codeMatch[1].toLowerCase();
      const awkCond =
        codeRaw === "5xx"
          ? "$9 ~ /^5[0-9][0-9]$/"
          : codeRaw === "4xx"
            ? "$9 ~ /^4[0-9][0-9]$/"
            : `$9 == "${codeRaw}"`;
      segments.push({
        id: "nginx-http-errors",
        title: l10n(
          locale,
          `Nginx ${codeRaw.toUpperCase()} Requests & Error Log`,
          `排查 Nginx ${codeRaw.toUpperCase()} 错误请求与错误日志`,
          `Nginx ${codeRaw.toUpperCase()} エラーログ調査`
        ),
        category: "logs",
        defaultTag: "web",
        command: `tail -n 5000 /var/log/nginx/access.log /opt/1panel/apps/openresty/*/www/sites/*/log/access.log 2>/dev/null | awk '${awkCond} {print $1, $4, $6, $7, $9}' | tail -n ${Math.max(20, count)} && echo '--- Nginx Error Log ---' && tail -n 25 /var/log/nginx/error.log /opt/1panel/apps/openresty/*/www/sites/*/log/error.log 2>/dev/null`,
        explanation: l10n(
          locale,
          `Extracts recent HTTP ${codeRaw.toUpperCase()} requests and matching Nginx/OpenResty error.log entries.`,
          `从 Nginx / OpenResty 访问日志筛选近期 ${codeRaw.toUpperCase()} 请求并附带最新 error.log。`,
          `Nginx / OpenResty ログから HTTP ${codeRaw.toUpperCase()} リクエストとエラーログを抽出します。`
        )
      });
    } else {
      segments.push({
        id: "nginx-traffic-summary",
        title: l10n(
          locale,
          "Nginx Top Client IPs, Paths & Status Codes",
          "统计 Nginx 访问最多 IP、热门路径与状态码",
          "Nginx 上位アクセス IP とステータス集計"
        ),
        category: "logs",
        defaultTag: "web",
        command: `tail -n 5000 /var/log/nginx/access.log 2>/dev/null | awk '{print $1}' | sort | uniq -c | sort -rn | head -n ${count} && echo '--- HTTP Status Totals ---' && tail -n 5000 /var/log/nginx/access.log 2>/dev/null | awk '{print $9}' | sort | uniq -c | sort -rn | head -n 10`,
        explanation: l10n(
          locale,
          "Summarizes top client IPs and HTTP status code distribution from recent Nginx requests.",
          "聚合最近 5000 条 Nginx 请求的来源 IP 排行与 HTTP 状态码分布。",
          "直近 5000 件の Nginx アクセスから上位 IP とステータスコードを集計します。"
        )
      });
    }
  }

  // 5. Docker / Container Intents
  if (/(docker|podman|容器|コンテナ|compose)/i.test(prompt)) {
    if (/(重启|restart|oom|退出|exit|异常|crash|崩溃|unhealthy)/i.test(prompt)) {
      segments.push({
        id: "docker-restarts-oom",
        title: l10n(
          locale,
          "Docker Container Restart Counts, Exit Codes & OOM Status",
          "检查 Docker 容器重启次数、退出码与 OOM 状态",
          "Docker コンテナ再起動回数・終了コード・OOM 確認"
        ),
        category: "docker",
        command:
          "docker ps -a -q 2>/dev/null | xargs -r docker inspect --format '{{.Name}} | status={{.State.Status}} | restarts={{.RestartCount}} | exit={{.State.ExitCode}} | oom={{.State.OOMKilled}} | started={{.State.StartedAt}}'",
        explanation: l10n(
          locale,
          "Inspects all containers for restart loops, non-zero exit codes, and kernel OOM kills.",
          "遍历所有容器，排查异常重启次数、退出状态码以及是否发生过内存溢出（OOMKilled）。",
          "全コンテナの再起動回数、終了コード、OOMKilled 状態を一覧表示します。"
        )
      });
    } else if (/(日志|log|logs|报错|ログ)/i.test(prompt) && targetUnit && targetUnit !== "docker") {
      segments.push({
        id: "docker-target-logs",
        title: l10n(
          locale,
          `Recent Logs for Container ${targetUnit}`,
          `查看容器 ${targetUnit} 最新日志`,
          `コンテナ ${targetUnit} の直近ログ`
        ),
        category: "docker",
        command: `docker logs --tail ${Math.max(50, count)} --timestamps ${sq(targetUnit)} 2>&1`,
        explanation: l10n(
          locale,
          `Fetches last ${Math.max(50, count)} timestamped log lines from container "${targetUnit}".`,
          `拉取容器 "${targetUnit}" 最近 ${Math.max(50, count)} 行带时间戳的运行日志。`,
          `コンテナ "${targetUnit}" の最新ログを取得します。`
        )
      });
    } else if (/(ip|network|网络|网段|bridge)/i.test(prompt)) {
      segments.push({
        id: "docker-networks-ip",
        title: l10n(
          locale,
          "Docker Networks & Container IP Addresses",
          "查看 Docker 网络列表与各容器内网 IP",
          "Docker ネットワークとコンテナ IP 一覧"
        ),
        category: "docker",
        command:
          "docker network ls && echo '--- Container IPs ---' && docker ps -q | xargs -r docker inspect --format '{{.Name}}: {{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}'",
        explanation: l10n(
          locale,
          "Lists Docker bridge/compose networks and each running container's IPv4 address.",
          "列出所有 Docker 网络及当前运行中容器分配的内网 IP 地址。",
          "Docker ネットワークと稼働中コンテナの IP アドレスを表示します。"
        )
      });
    } else {
      segments.push({
        id: "docker-stats-ps",
        title: l10n(
          locale,
          "Docker Container Resource Usage & Status",
          "查看 Docker 容器运行状态与 CPU/内存实时占用",
          "Docker コンテナ稼働状況とリソース使用率"
        ),
        category: "docker",
        command:
          "docker ps -a --format 'table {{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}' && echo '--- Resource Stats ---' && docker stats --no-stream --format 'table {{.Name}}\\t{{.CPUPerc}}\\t{{.MemUsage}}\\t{{.NetIO}}'",
        explanation: l10n(
          locale,
          "Displays all containers and a non-streaming snapshot of container CPU, RAM, and network I/O.",
          "输出所有容器状态表以及单次采样的 CPU、内存与网络 I/O 占用快照。",
          "コンテナ一覧と CPU・メモリ・ネットワーク I/O のスナップショットを表示します。"
        )
      });
    }
  }

  // 6. TCP Connection States & Top Remote IPs
  if (/(tcp|time_wait|close_wait|established|连接数|并发连接|外部\s*ip|remote\s*ip|连接状态|コネクション)/i.test(prompt)) {
    segments.push({
      id: "tcp-states-remote-ips",
      title: l10n(
        locale,
        "TCP Connection States & Top Connected Remote IPs",
        "统计 TCP 连接状态分布与连接最多的外部 IP",
        "TCP 接続状態集計と上位接続元 IP"
      ),
      category: "network",
      command: `ss -tan 2>/dev/null | awk 'NR>1 {print $1}' | sort | uniq -c | sort -rn && echo '--- Top Established Remote IPs ---' && ss -tn state established 2>/dev/null | awk 'NR>1 {split($4,a,":"); print a[1]}' | sort | uniq -c | sort -rn | head -n ${count}`,
      explanation: l10n(
        locale,
        "Counts ESTABLISHED / TIME_WAIT / CLOSE_WAIT sockets and ranks top connected client IPs.",
        "统计 ESTABLISHED / TIME_WAIT / CLOSE_WAIT 数量并列出当前建立连接最多的外部 IP。",
        "TCP 状態別の件数と ESTABLISHED 接続数の多い外部 IP を集計します。"
      )
    });
  }

  // 7. Zombie Processes / Top Memory / Top CPU / Specific Process
  if (/(僵尸|zombie|defunct)/i.test(prompt)) {
    segments.push({
      id: "zombie-processes",
      title: l10n(locale, "Detect Zombie (Defunct) Processes", "查找系统僵尸进程 (Zombie)", "ゾンビプロセスの検出"),
      category: "system",
      command: "ps -eo pid,ppid,user,stat,etime,comm,args 2>/dev/null | awk 'NR==1 || $4 ~ /Z/'",
      explanation: l10n(
        locale,
        "Lists any processes in 'Z' (zombie/defunct) state along with their parent PID.",
        "列出状态为 Z 的僵尸进程及其父进程 PPID。",
        "状態が Z（ゾンビ）のプロセスと親 PID を表示します。"
      )
    });
  } else {
    if (/(内存|memory|ram|swap|交换分区|メモリ)/i.test(prompt) && !/(redis)/i.test(lower)) {
      segments.push({
        id: "memory-top-procs",
        title: l10n(
          locale,
          `Memory & Swap Overview + Top ${count} Processes`,
          `内存与 Swap 概览及内存占用前 ${count} 进程`,
          `メモリ・Swap 概要と上位 ${count} プロセス`
        ),
        category: "system",
        command: `(free -m 2>/dev/null || head -n 10 /proc/meminfo) && echo '--- Top Memory Processes ---' && (ps -eo pid,user,%mem,rss,%cpu,comm --sort=-%mem 2>/dev/null | head -n ${count + 1} || ps -o pid,user,vsz,comm | head -n ${count})`,
        explanation: l10n(
          locale,
          `Shows RAM/Swap availability and top ${count} memory-consuming processes.`,
          `展示物理内存/Swap 余量以及内存占用最高的前 ${count} 个进程。`,
          `メモリ/Swap 使用状況とメモリ消費上位 ${count} プロセスを表示します。`
        )
      });
    }
    if (/(cpu|负载|load\s*average|高负载|負荷)/i.test(prompt)) {
      segments.push({
        id: "cpu-top-procs",
        title: l10n(
          locale,
          `System Load & Top ${count} CPU Processes`,
          `系统负载与 CPU 占用前 ${count} 进程`,
          `システム負荷と CPU 上位 ${count} プロセス`
        ),
        category: "system",
        command: `uptime && echo '--- Top CPU Processes ---' && (ps -eo pid,user,%cpu,%mem,etime,comm --sort=-%cpu 2>/dev/null | head -n ${count + 1} || ps -o pid,user,comm | head -n ${count})`,
        explanation: l10n(
          locale,
          `Checks 1/5/15m load averages and top ${count} CPU-intensive processes.`,
          `查看 1/5/15 分钟系统负载及 CPU 消耗最高的前 ${count} 个进程。`,
          `ロードアベレージと CPU 使用率上位 ${count} プロセスを表示します。`
        )
      });
    }
  }

  // 8. Disk Space / Inodes / Disk IO
  if (/(磁盘|硬盘|空间|挂载|disk|filesystem|inode|容量|ディスク)/i.test(prompt) && sizeThresh === null) {
    if (/(io|读写|iostat|吞吐)/i.test(prompt)) {
      segments.push({
        id: "disk-io-check",
        title: l10n(locale, "Block Devices & Disk I/O Metrics", "查看块设备与磁盘 I/O 读写负载", "ブロックデバイスとディスク I/O"),
        category: "system",
        command:
          "lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT 2>/dev/null; echo '--- Disk I/O ---'; iostat -xz 1 2 2>/dev/null || vmstat 1 3 2>/dev/null || head -n 20 /proc/diskstats",
        explanation: l10n(
          locale,
          "Shows block device mounts and disk I/O utilization / wait metrics.",
          "查看磁盘分区挂载结构以及 iostat / vmstat I/O 读写等待指标。",
          "ブロックデバイス構成とディスク I/O 統計を表示します。"
        )
      });
    } else if (!segments.some((s) => s.id === "largest-dirs-files")) {
      segments.push({
        id: "disk-df-inodes",
        title: l10n(locale, "Filesystem Disk & Inode Usage", "查看各分区磁盘空间与 Inode 使用率", "ディスク容量と Inode 使用率"),
        category: "system",
        command: "(df -hT 2>/dev/null || df -Pk) && echo '--- INODES ---' && df -Pi",
        explanation: l10n(
          locale,
          "Checks disk capacity and inode consumption across all mounted filesystems.",
          "检查所有挂载分区的磁盘空间占用与 Inode 耗尽风险。",
          "全マウント領域のディスク使用率と Inode 使用率を確認します。"
        )
      });
    }
  }

  // 9. Databases (Redis / PostgreSQL / MySQL)
  if (/\bredis\b/i.test(prompt)) {
    segments.push({
      id: "redis-health",
      title: l10n(locale, "Redis Memory, Clients & Ops/sec", "检查 Redis 内存、连接数与吞吐状态", "Redis メモリ・接続数確認"),
      category: "system",
      defaultTag: "db",
      command:
        "redis-cli info server memory clients stats 2>/dev/null | grep -E '^(redis_version|uptime_in_days|connected_clients|blocked_clients|used_memory_human|maxmemory_human|instantaneous_ops_per_sec)' || (ss -tulpn 2>/dev/null | grep 6379 && ps -ef | grep -i redis | grep -v grep)",
      explanation: l10n(
        locale,
        "Reads read-only Redis INFO metrics (memory, clients, ops/sec) or falls back to socket/process check.",
        "只读获取 Redis 版本、内存占用、客户端连接数与每秒操作数。",
        "Redis のメモリ使用量、接続クライアント数、スループットを取得します。"
      )
    });
  }
  if (/(mysql|mariadb)/i.test(prompt)) {
    segments.push({
      id: "mysql-health",
      title: l10n(locale, "MySQL / MariaDB Process, Port & Status", "检查 MySQL / MariaDB 进程、端口与运行状态", "MySQL / MariaDB 稼働状態確認"),
      category: "system",
      defaultTag: "db",
      command:
        "ss -tulpn 2>/dev/null | grep 3306; mysqladmin status 2>/dev/null || systemctl status mysql mariadb --no-pager 2>/dev/null || ps -ef | grep -iE 'mysqld|mariadbd' | grep -v grep",
      explanation: l10n(
        locale,
        "Checks MySQL/MariaDB port 3306 listener, uptime/threads status, and daemon state.",
        "检查 MySQL / MariaDB 3306 监听状态、线程统计及守护进程状态。",
        "MySQL / MariaDB のポート 3306 待受とプロセスの稼働を確認します。"
      )
    });
  }
  if (/(postgres|postgresql|pgsql)/i.test(prompt)) {
    segments.push({
      id: "postgres-health",
      title: l10n(locale, "PostgreSQL Listener & Worker Processes", "检查 PostgreSQL 监听端口与工作进程", "PostgreSQL 待受・ワーカー確認"),
      category: "system",
      defaultTag: "db",
      command:
        "ss -tulpn 2>/dev/null | grep 5432; pg_isready 2>/dev/null || true; ps -ef | grep -E 'postgres:|postmaster' | grep -v grep | head -n 25",
      explanation: l10n(
        locale,
        "Verifies PostgreSQL port 5432 readiness and active backend worker processes.",
        "检查 PostgreSQL 5432 端口就绪状态以及当前活跃连接工作进程。",
        "PostgreSQL のポート 5432 応答とワーカープロセスを確認します。"
      )
    });
  }

  // 10. SSH Login / Security / Brute-force / Logged-in Users
  if (/(ssh|登录|login|爆破|brute|在线用户|当前用户|who\b|last\b)/i.test(prompt)) {
    segments.push({
      id: "ssh-security-logins",
      title: l10n(
        locale,
        "Active Users, Recent Logins & Failed SSH IPs",
        "查看当前在线用户、近期登录与 SSH 失败来源 IP",
        "ログイン中ユーザーと SSH 失敗元 IP 集計"
      ),
      category: "logs",
      command:
        "w 2>/dev/null || who; echo '--- Recent Logins ---'; last -n 10 2>/dev/null; echo '--- Top Failed SSH IPs (48h) ---'; (journalctl -u ssh -u sshd --since '48 hours ago' --no-pager 2>/dev/null || cat /var/log/auth.log /var/log/secure 2>/dev/null) | grep 'Failed password' | grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n 15",
      explanation: l10n(
        locale,
        "Lists currently logged-in sessions, last 10 logins, and top brute-force source IPs.",
        "列出当前在线终端会话、最近 10 次登录记录以及 48 小时内密码失败最多的来源 IP。",
        "現在のログインセッション、直近のログイン履歴、SSH 認証失敗元 IP を表示します。"
      )
    });
  }

  // 11. SSL / TLS Certificate Check
  if (/(证书|ssl|tls|https|certbot|x509)/i.test(prompt)) {
    if (domain) {
      segments.push({
        id: "ssl-domain-check",
        title: l10n(
          locale,
          `Check SSL Certificate Expiry for ${domain}`,
          `检查域名 ${domain} 的 SSL 证书有效期`,
          `${domain} の SSL 証明書有効期限確認`
        ),
        category: "network",
        command: `echo | openssl s_client -servername ${sq(domain)} -connect ${sq(`${domain}:443`)} 2>/dev/null | openssl x509 -noout -subject -issuer -dates`,
        explanation: l10n(
          locale,
          `Inspects live TLS X.509 issuer and notBefore/notAfter dates for ${domain}:443.`,
          `通过 openssl 实时探测 ${domain}:443 的证书颁发机构与到期时间。`,
          `openssl で ${domain}:443 の証明書発行者と有効期限を確認します。`
        )
      });
    } else {
      segments.push({
        id: "ssl-local-certs",
        title: l10n(locale, "Inspect Local SSL Certificates Expiry", "检查本机 Let's Encrypt / Nginx SSL 证书到期时间", "ローカル SSL 証明書の有効期限確認"),
        category: "system",
        command:
          "for crt in /etc/letsencrypt/live/*/cert.pem /etc/nginx/ssl/*.crt /opt/1panel/apps/openresty/*/www/sites/*/ssl/*.pem; do [ -f \"$crt\" ] || continue; echo \"=== $crt ===\"; openssl x509 -in \"$crt\" -noout -subject -enddate 2>/dev/null; done",
        explanation: l10n(
          locale,
          "Scans common Let's Encrypt, Nginx, and 1Panel SSL certificate paths for expiration dates.",
          "扫描服务器上 Let's Encrypt、Nginx 与 1Panel 证书目录并输出各证书到期时间。",
          "サーバー上の Let's Encrypt / Nginx SSL 証明書の有効期限を一覧表示します。"
        )
      });
    }
  }

  // 12. Open File Descriptors / ulimit
  if (/(句柄|文件描述符|open\s*files|file\s*descriptor|fd\b|lsof|too\s*many\s*open)/i.test(prompt)) {
    segments.push({
      id: "open-file-descriptors",
      title: l10n(locale, "System Open File Descriptors & Top Processes", "查看系统文件句柄总数与占用最多进程", "オープンファイル記述子数と上位プロセス"),
      category: "system",
      command:
        "cat /proc/sys/fs/file-nr && echo '--- Top FD Holders (Count /proc/PID) ---' && for p in /proc/[0-9]*; do c=$(ls -1 \"$p/fd\" 2>/dev/null | wc -l); [ \"$c\" -gt 50 ] && echo \"$c $(cat \"$p/comm\" 2>/dev/null) (${p#/proc/})\"; done | sort -rn | head -n 12",
      explanation: l10n(
        locale,
        "Reads allocated vs max kernel file handles and lists processes holding >50 open FDs.",
        "读取内核已分配/最大文件句柄数，并按句柄占用量列出排名前 12 的进程。",
        "カーネル全体のファイル記述子使用数と上位プロセスを表示します。"
      )
    });
  }

  // 13. Firewall / Network Interfaces / Crontab / System Info / Service Logs
  if (/(防火墙|ufw|firewalld|iptables|nftables|安全组)/i.test(prompt)) {
    segments.push({
      id: "firewall-rules",
      title: l10n(locale, "Inspect Active Host Firewall Rules", "查看主机防火墙状态与放行规则", "ホストファイアウォール設定確認"),
      category: "network",
      command:
        "ufw status numbered 2>/dev/null || firewall-cmd --list-all 2>/dev/null || iptables -S INPUT 2>/dev/null | head -n 40 || nft list ruleset 2>/dev/null | head -n 40",
      explanation: l10n(
        locale,
        "Displays active ingress rules across ufw, firewalld, iptables, or nftables.",
        "自动适配 ufw / firewalld / iptables / nftables 输出当前入站防火墙规则。",
        "ufw / firewalld / iptables / nftables の有効なルールを表示します。"
      )
    });
  }

  if (/(网卡|ip\s*地址|路由|带宽|流量|dns|resolv|network\s*interface|routing)/i.test(prompt)) {
    segments.push({
      id: "network-interfaces-routes",
      title: l10n(locale, "Network Interfaces, Routes, DNS & Traffic", "查看网卡 IP、路由表、DNS 与累计流量", "ネットワーク IF・経路・DNS 確認"),
      category: "network",
      command:
        "(ip -br addr 2>/dev/null || ifconfig 2>/dev/null) && echo '--- Routes ---' && (ip route 2>/dev/null || netstat -rn 2>/dev/null) && echo '--- DNS ---' && grep -v '^#' /etc/resolv.conf 2>/dev/null && echo '--- Traffic ---' && cat /proc/net/dev",
      explanation: l10n(
        locale,
        "Displays IP addresses, default routing table, DNS resolvers, and interface RX/TX counters.",
        "输出网卡 IP、默认网关路由、DNS 配置及各网卡收发字节统计。",
        "IP アドレス、ルーティング、DNS 設定、送受信トラフィックを表示します。"
      )
    });
  }

  if (/(定时任务|计划任务|cron|crontab|timer)/i.test(prompt)) {
    segments.push({
      id: "cron-and-timers",
      title: l10n(locale, "List User Crontab, System Cron & Timers", "查看用户与系统 Crontab 定时任务及 Systemd Timers", "Crontab と Systemd タイマー一覧"),
      category: "system",
      command:
        "crontab -l 2>/dev/null || echo '(no user crontab)'; echo '--- /etc/cron.d ---'; grep -vE '^[ \\t]*(#|$)' /etc/crontab /etc/cron.d/* 2>/dev/null | head -n 30; echo '--- Systemd Timers ---'; systemctl list-timers --no-pager 2>/dev/null | head -n 15",
      explanation: l10n(
        locale,
        "Lists active user cron entries, /etc/cron.d jobs, and systemd timers.",
        "汇总当前用户 crontab、系统 /etc/cron.d 任务以及活跃的 systemd 定时器。",
        "ユーザー crontab、/etc/cron.d、systemd タイマーを一覧表示します。"
      )
    });
  }

  if (/(系统信息|系统版本|内核|硬件|配置|架构|system\s*info|os\s*version|kernel|hardware|スペック)/i.test(prompt)) {
    segments.push({
      id: "system-hardware-summary",
      title: l10n(locale, "OS Version, Kernel, CPU & Hardware Summary", "查看操作系统版本、内核与 CPU/内存硬件配置", "OS・カーネル・ハードウェア構成"),
      category: "system",
      command:
        "uname -a && head -n 6 /etc/os-release 2>/dev/null && echo '--- CPU ---' && (lscpu 2>/dev/null | grep -E 'Architecture|CPU\\(s\\)|Model name' || grep -m 2 'model name' /proc/cpuinfo) && echo '--- Memory & Uptime ---' && (free -h 2>/dev/null || head -n 4 /proc/meminfo) && uptime",
      explanation: l10n(
        locale,
        "Collects Linux distribution release, kernel version, CPU model/cores, RAM, and uptime.",
        "采集 Linux 发行版版本、内核架构、CPU 型号核数、总内存与运行时间。",
        "ディストリビューション、カーネル、CPU・メモリ構成、稼働時間を表示します。"
      )
    });
  }

  // 14. Specific Service / Process / Error Log Check (when not already covered by Docker/Nginx)
  if (
    segments.length === 0 &&
    (targetUnit !== null || /(服务|service|systemctl|进程|process|日志|log|报错|错误|error|oom)/i.test(prompt))
  ) {
    if (/(oom|内存溢出|被杀|killed\s+process)/i.test(prompt)) {
      segments.push({
        id: "oom-killer-logs",
        title: l10n(locale, "Check Kernel OOM-Killer Events", "排查内核 OOM 内存溢出杀进程记录", "カーネル OOM-Killer 履歴確認"),
        category: "logs",
        command:
          "dmesg -T 2>/dev/null | grep -iE 'out of memory|oom-killer|killed process' | tail -n 25 || journalctl -k --no-pager 2>/dev/null | grep -iE 'out of memory|killed process' | tail -n 25",
        explanation: l10n(
          locale,
          "Searches kernel ring buffer and journal for recent Out-Of-Memory process terminations.",
          "检索内核 dmesg 与日志中因内存耗尽触发 OOM-Killer 被强制终止的进程记录。",
          "カーネルログから OOM-Killer によるプロセス強制終了履歴を検索します。"
        )
      });
    } else if (targetUnit) {
      const qUnit = sq(targetUnit);
      segments.push({
        id: "service-or-process-inspect",
        title: l10n(
          locale,
          `Check ${targetUnit} Service, Process & Logs`,
          `检查 ${targetUnit} 服务状态、进程与最新日志`,
          `${targetUnit} のサービス状態・プロセス・ログ確認`
        ),
        category: "logs",
        command: `(systemctl status ${qUnit} --no-pager -l 2>/dev/null || rc-service ${qUnit} status 2>/dev/null || ps -ef | grep -i ${qUnit} | grep -v grep) && echo '--- Recent Logs ---' && (journalctl -u ${qUnit} -n ${Math.max(30, count)} --no-pager 2>/dev/null || grep -i ${qUnit} /var/log/syslog /var/log/messages 2>/dev/null | tail -n ${Math.max(30, count)})`,
        explanation: l10n(
          locale,
          `Checks service status / running PIDs and recent log lines for "${targetUnit}".`,
          `查询 "${targetUnit}" 的服务运行状态、关联进程以及最近 ${Math.max(30, count)} 条日志。`,
          `"${targetUnit}" のサービス状態、プロセス、直近ログを確認します。`
        )
      });
    } else {
      segments.push({
        id: "recent-system-errors",
        title: l10n(
          locale,
          `Failed Services & Last ${Math.max(25, count)} System Error Logs`,
          `查看失败系统服务与最近 ${Math.max(25, count)} 条错误日志`,
          `異常サービスと直近 ${Math.max(25, count)} 件のシステムエラーログ`
        ),
        category: "logs",
        command: `systemctl --failed --no-pager 2>/dev/null; echo '--- Recent Error Logs ---'; journalctl -p err..emerg -n ${Math.max(25, count)} --no-pager 2>/dev/null || tail -n ${Math.max(25, count)} /var/log/syslog /var/log/messages 2>/dev/null`,
        explanation: l10n(
          locale,
          "Lists failed systemd units and recent error/critical entries from system logs.",
          "列出当前失败的 systemd 服务以及系统日志中最新的 err..emerg 级别报错。",
          "失敗した systemd ユニットと最新の重大エラーログを表示します。"
        )
      });
    }
  }

  // Fallback: Safe keyword process & log diagnostic search
  if (segments.length === 0) {
    const keywordMatch = prompt.match(/[A-Za-z0-9_.-]{3,32}/);
    if (keywordMatch) {
      const kw = keywordMatch[0];
      const qKw = sq(kw);
      segments.push({
        id: "keyword-diagnostic",
        title: l10n(
          locale,
          `Search Processes & Recent Logs for "${kw}"`,
          `检索包含 "${kw}" 的运行进程与近期系统日志`,
          `"${kw}" に関連するプロセスと直近ログ検索`
        ),
        category: "custom",
        command: `ps -ef 2>/dev/null | grep -i -F ${qKw} | grep -v grep | head -n 20; echo '--- Recent Logs ---'; (journalctl --since '24 hours ago' --no-pager 2>/dev/null || cat /var/log/syslog /var/log/messages 2>/dev/null) | grep -i -F ${qKw} | tail -n 25`,
        explanation: l10n(
          locale,
          `Searches running processes and last 24h system logs for "${kw}". Tip: for complex custom scripts, click "Ask AI to Craft".`,
          `检索包含关键字 "${kw}" 的进程与近 24 小时日志（如需更复杂的多步脚本，可点击“让 AI 定制”）。`,
          `"${kw}" を含むプロセスと直近 24 時間のログを検索します（複雑なスクリプトは「AI に作成依頼」をクリック）。`
        )
      });
    } else {
      segments.push({
        id: "general-health-snapshot",
        title: l10n(
          locale,
          "Quick Host Health Snapshot (Load, Memory, Disk & Failed Units)",
          "主机快速健康快照（负载、内存、磁盘与异常服务）",
          "ホスト健全性クイックスナップショット"
        ),
        category: "system",
        command:
          "uptime && echo '--- Memory ---' && (free -m 2>/dev/null || head -n 5 /proc/meminfo) && echo '--- Disk ---' && df -Pk && echo '--- Failed Units ---' && (systemctl --failed --no-pager 2>/dev/null || true)",
        explanation: l10n(
          locale,
          'Generated a safe all-around health check. Describe specifics (e.g. "port 8080", "files >100MB in /var", "Nginx 502") or click "Ask AI to Craft" for custom scripts.',
          "已生成通用安全体检指令；可在描述中指定端口、目录大小、服务名或错误码（如“8080 端口”、“/var 大于 100M”、“Nginx 502”），或点击“让 AI 定制”。",
          "汎用ヘルスチェックを生成しました。ポート番号やパス、サービス名を含めるとより具体的なコマンドを生成できます。"
        )
      });
    }
  }

  // Cap chaining at 3 segments to keep commands crisp and readable
  const chosen = segments.slice(0, 3);
  const combinedCommand =
    chosen.length === 1
      ? chosen[0].command
      : chosen
          .map((s) => `echo '=== ${s.title.replace(/'/g, "")} ===' && (${s.command})`)
          .join(" && ");

  const combinedTitle =
    chosen.length === 1
      ? chosen[0].title
      : chosen
          .map((s) => s.title)
          .join(" + ")
          .slice(0, 72);

  const verdict = classifyCommand(combinedCommand, locale);

  return {
    ok: verdict.tier !== "CRITICAL_BLOCKED",
    prompt,
    title: combinedTitle,
    description: prompt,
    command: combinedCommand,
    category: chosen[0].category,
    defaultTag: chosen.find((s) => s.defaultTag)?.defaultTag,
    safetyTier: verdict.tier,
    explanation: chosen.map((s) => s.explanation).join(" "),
    matchedRules: chosen.map((s) => s.id),
    error: verdict.tier === "CRITICAL_BLOCKED" ? verdict.reason : undefined
  };
}

export class SnippetManager {
  private readonly filePath: string;

  constructor(dataDir: string) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.filePath = path.join(dataDir, "snippets.json");
  }

  private readCustom(): Record<string, StoredCustomSnippet> {
    if (!fs.existsSync(this.filePath)) return {};
    try {
      const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch {
      return {};
    }
  }

  private writeCustom(data: Record<string, StoredCustomSnippet>): void {
    const tmp = `${this.filePath}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, this.filePath);
  }

  public listSnippets(): CommandSnippet[] {
    const builtIns: CommandSnippet[] = BUILTIN_SNIPPETS.map((s) => ({
      ...s,
      safetyTier: classifyCommand(s.command).tier
    }));

    const customMap = this.readCustom();
    const customs: CommandSnippet[] = Object.values(customMap).map((c) => ({
      id: c.id,
      title: c.title,
      description: c.description ?? "",
      command: c.command,
      category: c.category ?? "custom",
      defaultTag: c.defaultTag,
      builtIn: false,
      safetyTier: classifyCommand(c.command).tier
    }));

    return [...customs, ...builtIns];
  }

  public getSnippet(id: string): CommandSnippet | undefined {
    return this.listSnippets().find((s) => s.id === id);
  }

  public saveCustomSnippet(input: {
    id?: string;
    title: string;
    description?: string;
    command: string;
    category?: SnippetCategory;
    defaultTag?: string;
  }): CommandSnippet {
    const title = input.title.trim();
    const command = input.command.trim();
    if (!title || !command) {
      throw new Error("Snippet title and command are required.");
    }

    const verdict = classifyCommand(command);
    if (verdict.tier === "CRITICAL_BLOCKED") {
      throw new Error(`Cannot save destructive command snippet: ${verdict.reason}`);
    }

    const rawId =
      input.id?.trim() ||
      `snip-${
        title
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, "-")
          .replace(/^-|-$/g, "")
          .slice(0, 24) || Date.now().toString(36)
      }`;

    if (BUILTIN_SNIPPETS.some((b) => b.id === rawId)) {
      throw new Error(`"${rawId}" is a reserved built-in snippet ID.`);
    }

    const store = this.readCustom();
    store[rawId] = {
      id: rawId,
      title,
      description: input.description?.trim() ?? "",
      command,
      category: input.category ?? "custom",
      defaultTag: input.defaultTag?.trim() || undefined
    };
    this.writeCustom(store);

    return {
      ...store[rawId],
      description: store[rawId].description ?? "",
      category: store[rawId].category ?? "custom",
      builtIn: false,
      safetyTier: verdict.tier
    };
  }

  public deleteCustomSnippet(id: string): boolean {
    const store = this.readCustom();
    if (!store[id]) return false;
    delete store[id];
    this.writeCustom(store);
    return true;
  }
}
