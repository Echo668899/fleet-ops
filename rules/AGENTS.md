# Fleet Ops Remote Linux Administration Guidelines

When managing, inspecting, or troubleshooting remote Linux servers while the **Fleet Ops** plugin is enabled, follow these operational rules:

1. **Use Fleet Ops MCP Tools Instead of Raw Terminal SSH/SCP**
   - Always use `fleet_list_hosts`, `fleet_probe_status`, `fleet_exec`, `fleet_sftp_read`, `fleet_sftp_transfer`, `fleet_audit_logs`, and `fleet_dashboard` rather than running raw `ssh`, `scp`, or `sftp` via `run_command`.
   - Using Fleet Ops tools guarantees bounded multi-host concurrency, per-host and global Read-Only lock enforcement, automatic `.fleetops.bak` config backups, and persistent JSONL audit logging.

2. **Respect Tiered Safety Guardrails & Explicit User Confirmation**
   - Read-only inspection commands (`SAFE_READ`) may be executed immediately without confirmation.
   - Never pass `confirmMutating: true` on an initial state-changing call unless the user has already explicitly instructed and approved that exact change for those specific target hosts.
   - When `fleet_exec` or `fleet_sftp_transfer` returns a `MUTATING_CONFIRM` prompt, present the exact command/path, target host list, and impact clearly to the user and wait for their approval before re-calling with `confirmMutating: true`.
   - Never attempt to work around `CRITICAL_BLOCKED` commands or unlock a `readOnly` host without explicit user instruction.

3. **Adapt Commands to Target Linux Distro, C Library & Init System**
   - Do not assume every remote Linux server runs Ubuntu/glibc/`systemd`.
   - Check `fleet_probe_status` output (`osPrettyName`, `libc`, `initSystem`) first:
     - **systemd hosts** (Ubuntu, Debian, RHEL, Rocky, Arch): use `systemctl` and `journalctl`.
     - **OpenRC / Alpine (`musl` + BusyBox)**: use `rc-status`, `rc-service <svc> status`, `apk`, and `/var/log/messages`; avoid GNU-only coreutils flags (e.g., `ps --sort`, `df --output`, `free -h` on older BusyBox).
     - **OpenWrt / Embedded (`procd` + BusyBox)** or **NAS**: use POSIX `/bin/sh` flags, `/etc/init.d/<svc>`, and `logread`.

4. **Safe Configuration Rollouts**
   - Before editing a remote configuration file, read its current contents with `fleet_sftp_read`.
   - Keep `createBackup: true` when writing via `fleet_sftp_transfer`, and run the service's config validation check (such as `nginx -t` or `sshd -t`) before reloading or restarting the service.
   - For multi-host rollouts across a tag (e.g., `tag:web`), test the change on a single canary host first and verify health before applying to the remaining fleet.
