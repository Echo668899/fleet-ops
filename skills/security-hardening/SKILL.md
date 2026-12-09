---
name: security-hardening
description: >-
  Run non-intrusive, read-only Linux security baseline and CIS-inspired hardening
  audits across remote servers (SSH daemon posture, host firewall rules, publicly
  exposed ports, UID-0 accounts, and file permissions) using Fleet Ops. Activate
  when the user asks to check server security, scan exposed ports, audit SSH config,
  or harden a VPS.
---

# Agentless Linux Security Baseline & Hardening Audit

Use this workflow to audit remote Linux security posture safely without risking SSH lockout.

## Step 1: Run the Built-In Read-Only Security Scanner

Call `fleet_security_audit` against the target host(s) (`targets: ["vps-01"]` or `targets: ["all"]`).
Review the returned **Security Score (0–100)**, **Findings** (`high` / `medium` / `low` / `pass`), and **Public Wildcard Listeners** (`0.0.0.0` / `::`).

## Step 2: Correlate Recent Authentication Threats

If `PasswordAuthentication` is enabled or `PermitRootLogin` is `yes`, inspect recent brute-force activity via `fleet_exec` (`SAFE_READ`):
```sh
grep -E 'Failed password|Invalid user' /var/log/auth.log /var/log/secure 2>/dev/null | tail -n 30 || journalctl -u ssh -u sshd --since '24 hours ago' --no-pager 2>/dev/null | grep -E 'Failed|Invalid' | tail -n 30
```

## Step 3: Safe Remediation Guardrails (Prevent SSH Lockout!)

Never modify `/etc/ssh/sshd_config` or enable a firewall without strict lockout prevention:
1. **Before disabling SSH password authentication**: verify that public-key login (`~/.ssh/authorized_keys` permissions `700`/`600`) is already active and working for the current session.
2. **Use `fleet_atomic_deploy` for config changes**: when the user approves hardening a config file, use `fleet_atomic_deploy` with `validateCommand` (e.g. `sshd -t` or `nginx -t`) so any syntax error automatically rolls back `.fleetops.bak` before reloading.
3. **Prefer `fleet_tunnel` over public DB ports**: when databases (`5432`, `3306`, `6379`, `27017`) are bound to `0.0.0.0`, recommend binding them to `127.0.0.1` and accessing them locally via `fleet_tunnel`.
