---
name: log-forensics
description: >-
  Search, correlate, and analyze system, application, container, and security logs
  across multiple remote Linux servers over SSH without flooding bandwidth or context.
  Activate when the user asks to analyze remote error logs, trace 5xx spikes,
  investigate SSH login attempts, or correlate events across web, gateway, and
  database hosts.
---

# Multi-Host Remote Log Forensics

Analyze logs across multiple Linux servers efficiently using bounded, read-only pipelines over `fleet_exec`.

## Core Guardrail: Bounded Read-Only Queries

Production log files frequently exceed several gigabytes. **Never** run unbounded `cat /var/log/...` or `journalctl` without `-n` or `--since`. Always bound output on the remote side using `tail -n`, `head -n`, `--since`, or `awk` aggregation.

## Common Multi-Host Investigation Recipes

### 1. Time-Aligned System & Kernel Errors
Correlate errors across nodes within a specific time window (always check `date -u` across nodes first to detect clock skew!):
- **systemd journal**:
  ```sh
  date -u && journalctl -p err..emerg --since '30 minutes ago' -n 60 --no-pager
  ```
- **Alpine / BusyBox / Syslog**:
  ```sh
  date -u && tail -n 200 /var/log/messages 2>/dev/null | grep -i -E 'err|crit|fail|panic|oom|segfault' | tail -n 50
  ```

### 2. Web / Reverse Proxy HTTP 5xx & Latency Triage
Aggregate top failing endpoints and upstream errors before pulling raw lines:
```sh
tail -n 5000 /var/log/nginx/access.log 2>/dev/null | awk '$9 ~ /^5[0-9][0-9]$/ {print $9, $7}' | sort | uniq -c | sort -rn | head -n 20
```
Followed by recent error log context:
```sh
tail -n 60 /var/log/nginx/error.log 2>/dev/null
```

### 3. SSH Authentication & Brute-Force Security Audit
Inspect failed and accepted SSH logins without modifying firewall state:
- **Debian / Ubuntu**:
  ```sh
  grep -E 'Failed password|Invalid user|Accepted ' /var/log/auth.log 2>/dev/null | tail -n 50
  ```
- **RHEL / Rocky**:
  ```sh
  grep -E 'Failed password|Invalid user|Accepted ' /var/log/secure 2>/dev/null | tail -n 50
  ```
- **Journald fallback**:
  ```sh
  journalctl -u ssh -u sshd --since '24 hours ago' --no-pager 2>/dev/null | grep -E 'Failed|Invalid|Accepted' | tail -n 50
  ```

## Cross-Tier Correlation Output

When reporting findings across tiers (e.g., `gateway` -> `web` -> `db`), order events chronologically in UTC, note any NTP clock drift between servers, and distinguish root-cause errors (such as DB connection pool exhaustion) from downstream cascading timeouts.
