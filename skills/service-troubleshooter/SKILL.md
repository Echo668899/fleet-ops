---
name: service-troubleshooter
description: >-
  Diagnose and recover failing or degraded services and containers across remote
  Linux hosts supporting systemd, Alpine OpenRC, OpenWrt procd, Docker, and Podman.
  Activate when the user asks to check service status, investigate crashed daemons
  or restarting containers, validate service configs, or perform controlled rolling
  restarts across remote servers.
---

# Remote Linux Service & Container Troubleshooter

Use this runbook to diagnose and safely recover system services and containers across heterogeneous Linux servers.

## Step 1: Identify Init System & Enumerate Failures

Check `initSystem` from `fleet_probe_status` (or detect via `fleet_exec`) and run the matching read-only status check:

- **systemd** (Ubuntu, Debian, RHEL, Rocky, Arch):
  ```sh
  systemctl --failed --no-pager && systemctl list-units --type=service --state=activating,reloading --no-pager
  ```
- **OpenRC** (Alpine Linux):
  ```sh
  rc-status -a && rc-status --crashed
  ```
- **procd / SysVinit** (OpenWrt, embedded, legacy):
  ```sh
  ps -w | head -n 40
  ```
- **Docker / Podman Containers**:
  ```sh
  docker ps -a --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}\t{{.Ports}}'
  ```

## Step 2: Pinpoint Root Cause Before Restarting

Never blindly restart a failing service before capturing why it failed:

1. **Inspect Service Exit Code, OOM Flag & Recent Logs**:
   - **systemd**:
     ```sh
     systemctl status <service> --no-pager -l && journalctl -u <service> -n 80 --no-pager
     ```
   - **OpenRC**:
     ```sh
     rc-service <service> status ; tail -n 80 /var/log/messages 2>/dev/null
     ```
   - **Docker / Podman**:
     ```sh
     docker inspect --format 'State={{.State.Status}} ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} Error={{.State.Error}} Restarts={{.RestartCount}}' <container> && docker logs --tail 80 <container>
     ```
2. **Check Common Failure Modes**:
   - **Port conflict**: `ss -tulpn | grep ':<port>\b'`
   - **Invalid configuration syntax**: read config via `fleet_sftp_read`, and run dry-run syntax testers (`nginx -t`, `haproxy -c -f /etc/haproxy/haproxy.cfg`, ` caddy validate`, `docker compose config`).
   - **Permissions / missing paths / full disk**: `df -Pk` and `ls -la <path>`.

## Step 3: Controlled Remediation & Rolling Recovery

1. If a config edit is needed, read the current file with `fleet_sftp_read`, propose the diff to the user, and upon confirmation write it via `fleet_sftp_transfer` (`operation: "write_text"`, `createBackup: true`, `confirmMutating: true`).
2. Validate config syntax via `fleet_exec` (`SAFE_READ` where supported) **before** reloading/restarting.
3. For multi-host clusters (`targets: ["web-1", "web-2", ...]`), execute the restart on **one canary host** first (with user approval and `confirmMutating: true`), verify active status and port listener health, and only then proceed to remaining hosts.
