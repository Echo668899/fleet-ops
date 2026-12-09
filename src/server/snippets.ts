import fs from "node:fs";
import path from "node:path";
import { classifyCommand, type SafetyTier } from "../shared/safety.js";

export interface CommandSnippet {
  id: string;
  title: string;
  description: string;
  command: string;
  category: "system" | "network" | "docker" | "logs" | "custom";
  defaultTag?: string;
  builtIn: boolean;
  safetyTier: SafetyTier;
}

interface StoredCustomSnippet {
  id: string;
  title: string;
  description?: string;
  command: string;
  category?: "system" | "network" | "docker" | "logs" | "custom";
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
    command: "ss -tulpn 2>/dev/null | head -n 35 && echo '---' && ss -s 2>/dev/null || netstat -tulpn 2>/dev/null | head -n 35",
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
    category?: "system" | "network" | "docker" | "logs" | "custom";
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
      `snip-${title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 24) || Date.now().toString(36)}`;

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
