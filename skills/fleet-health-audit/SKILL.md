---
name: fleet-health-audit
description: >-
  Perform agentless multi-host Linux server health inspections, resource bottleneck
  diagnosis (CPU, memory, disk space, inodes, network sockets), and cross-node
  configuration baseline comparisons using Fleet Ops. Activate whenever the user
  asks to inspect, compare, audit, or check the status of one or multiple remote
  Linux servers, VPS instances, Alpine containers, routers, or NAS hosts.
---

# Multi-Host Linux Fleet Health Audit

Follow this procedure to inspect and compare remote Linux hosts cleanly and without installing any remote software.

## Step 1: Discover Targets & Run Telemetry Probe

1. If target host IDs or tags are not yet known, call `fleet_list_hosts`.
2. Call `fleet_probe_status` (or `fleet_dashboard` with `probe: true` if the user wants a visual panel) for the target hosts or role tag (e.g., `tag: "web"`).
3. Review the returned snapshot for immediate red flags:
   - **Unreachable hosts** (`reachable: false`) -> inspect SSH error (`Connection timed out`, `Permission denied`, `Host key verification failed`, jump host failure).
   - **CPU / Load saturation** (`cpuPercent >= 80%` or `load1 > cpuCores`).
   - **Memory pressure** (`memPercent >= 85%`).
   - **Disk exhaustion** (`diskPercent >= 85%`).
   - **Failed systemd services** (`failedUnits > 0`).

## Step 2: Deep-Dive Only on Flagged Bottlenecks (Read-Only)

Run targeted `SAFE_READ` commands via `fleet_exec` **only** on hosts exhibiting anomalies, adapting commands to `libc` / `initSystem` from Step 1:

- **High CPU / Load**:
  - Standard glibc/procps: `ps -eo pid,user,%cpu,%mem,stat,comm --sort=-%cpu | head -n 12`
  - BusyBox / Alpine / OpenWrt fallback: `ps -o pid,user,vsz,stat,comm | head -n 20`
  - Check I/O wait & Zombie processes: `vmstat 1 3` (if installed) or `awk '/^procs_/{print}' /proc/stat`
- **High Memory / Swap / OOM**:
  - `cat /proc/meminfo | grep -E 'MemTotal|MemAvailable|SwapTotal|SwapFree|Slab|Dirty'`
  - Check recent OOM kills: `dmesg -T 2>/dev/null | grep -i -E 'out of memory|oom-killer|killed process' | tail -n 15` (fallback `dmesg | grep -i 'killed process' | tail -n 15`)
- **High Disk or Mysterious "No space left on device"**:
  - Check both block AND inode usage across all mounts: `df -Pk && df -Pi`
  - Find largest top-level directories under `/var`: `du -xsk /var/* 2>/dev/null | sort -rn | head -n 10`
  - Check deleted-but-open unlinked files holding space: `lsof -nP +L1 2>/dev/null | head -n 20`
- **Network / Connection Backlog**:
  - `ss -s 2>/dev/null || netstat -an 2>/dev/null | awk '/^tcp/{c[$6]++} END{for(s in c) print s, c[s]}'`

## Step 3: Cross-Node Drift & Baseline Comparison

When comparing a cluster group (e.g., `web-1`, `web-2`, `web-3`):
1. Highlight kernel/OS version skew, uptime discrepancies (unexpected recent reboots), and uneven traffic/CPU distribution.
2. To compare critical config files across nodes without downloading everything locally, run `fleet_exec` with `sha256sum /etc/nginx/nginx.conf /etc/sysctl.conf 2>/dev/null` first, and only call `fleet_sftp_read` on nodes whose checksums diverge.

## Step 4: Report & Remediate Safely

Present findings grouped by **Critical**, **Warning**, and **Healthy**, citing exact host IDs and metrics. If remediation requires state changes (e.g., rotating/truncating a runaway log, restarting a stuck service), explain the exact command and affected hosts first and wait for user approval before calling `fleet_exec` with `confirmMutating: true`.
