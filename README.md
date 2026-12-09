# Fleet Ops — Agentless Multi-Host Linux Management for Antigravity

**English** | [简体中文](./README.zh-CN.md)

**Fleet Ops** (`fleet-ops`) is an all-in-one Google Antigravity plugin for inspecting, comparing, troubleshooting, and operating multiple remote Linux servers in a single conversation — without installing any remote daemon or agent.

---

## Core Features

1. **Multi-Host Fleet Management (`~/.ssh/config` + Tagged Inventory)**
   - Automatically discovers non-wildcard hosts from `~/.ssh/config` (inheriting SSH keys, `ssh-agent`, 1Password agent, and `ProxyJump` bastions).
   - Overlays role tags (`web`, `db`, `gateway`, `prod`), logical groups, custom SSH ports/keys, and per-host Read-Only locks in `${PLUGIN_DATA}/inventory.json`.
   - Executes commands, health probes, and config reads concurrently across host sets (`targets: ["web-1", "web-2"]` or `targets: ["tag:web"]`).

2. **100% Agentless, Multiplexed & Universal Linux Compatibility**
   - Uses standard OpenSSH (`ssh` / `scp` SFTP mode) accelerated with **`ControlMaster` connection multiplexing** (~10x faster repeat probes/commands) and a pure POSIX `/bin/sh` telemetry probe reading `/proc` and `df -Pk`.
   - Works out-of-the-box on **Ubuntu/Debian, RHEL/Rocky, Alpine Linux (`musl` + OpenRC), OpenWrt (`procd` + BusyBox), Synology/QNAP NAS, and minimal containers**.

3. **Defense-in-Depth Safety Guardrails, Secret Redaction & Audit Logging**
   - **Automatic Secret & Credential Redaction**: Scrubs PEM private keys, AWS/GitHub/OpenAI/Google API keys, JWTs, database URI passwords, and `.env` secrets before outputs enter the LLM context window.
   - **Sliding-Window Circuit Breaker & Orphan Process Cleanup**: Protects servers against runaway LLM loops and reaps timed-out remote child processes.
   - **Three-Tier Command & SFTP Classification**:
     - `SAFE_READ`: Read-only diagnostics (`df`, `ps`, `systemctl status`, `rc-status`, `journalctl`, `docker ps`, `ss`, etc.) execute without friction.
     - `MUTATING_CONFIRM`: State-changing commands (`systemctl restart`, package installs, file writes) require unlocked hosts and explicit user approval (`confirmMutating: true`), with **pre-write Unified Diff (`diff -u`) previews** and one-click `.fleetops.bak` rollback.
     - `CRITICAL_BLOCKED`: Destructive operations (`rm -rf /`, `mkfs`, `dd of=/dev/*`, `iptables -F`, `curl | sh`, `systemctl stop sshd`, `poweroff`, overwriting `/etc/shadow`) are hard-blocked unconditionally.
   - **Transactional Atomic Deploy (`fleet_atomic_deploy`)**: Stages config edits, backs up `.fleetops.bak`, runs validation (`nginx -t`, `sshd -t`, `docker compose config`), automatically rolls back on validation/reload failure, and enforces canary-first multi-host rollouts.
   - **Host-Level `PreToolUse` Hook (`hooks.json`) + Persistent Audit Log (`audit.jsonl`)**.

4. **Interactive Multi-Language MCP App Dashboard + Full Visual DevOps Suite (`v1.2.0`)**
   - **MCP App UI (`ui://fleet-ops/dashboard.html`)**: Live CPU/RAM/Disk progress bars with **SVG Sparkline trends**, Read-Only & Secret-Redaction toggles, and instant language switching (**English** default, **简体中文**, **日本語**).
   - **Visual SFTP File Explorer & Online Diff Editor (`fleet_files`)**: Browse remote directories, open/edit text configs (`<=128 KiB`), preview `diff -u` changes, and save with automatic `.fleetops.bak` backups.
   - **Command Snippets & Natural-Language Command Generator (`fleet_snippets`)**: 8 curated built-in Linux/Docker/Nginx/Systemd playbooks, **Text Description → Shell Command Synthesis** (type plain English/Chinese/Japanese like *"Check process on port 8080"* or *"Find files >100MB in /var"* to auto-generate POSIX commands with safety classification), plus persistent custom snippets with one-click multi-host execution.
   - **Disk Space Analyzer & Safe Cleanup Wizard (`fleet_disk_cleanup`)**: Read-only scan of reclaimable Docker cache, systemd journals, OS package caches, rotated logs, and largest `/var` directories, plus guarded cleanup measuring exact MB freed (Docker volumes are strictly preserved).
   - **HTTPS / SSL Certificate Expiry Radar (`fleet_ssl_radar`)**: Auto-discover hosted domains from remote Nginx/OpenResty/1Panel/Caddy configs and probe HTTP status, latency, TLS issuer, and days remaining (`<14d` warning, `<7d` critical).
   - **Interactive Container & Service Controls + Live Log Viewer (`fleet_container_service_action`)**: Docker Compose project stack badges, in-panel live container/`journalctl` log viewer with keyword filtering, and guarded `start`/`stop`/`restart` actions (hard-blocking `sshd` stop).
   - **1-Click SSH Key Onboarding & Connection Doctor (`fleet_ssh_doctor`)**: Local `~/.ssh` public-key & permission check, non-destructive Ed25519 key generation, copy-ready `ssh-copy-id` / `~/.ssh/config` snippets, and verbose `ssh -v` failure root-cause classification.
   - **Visual Crontab & Systemd Timers Manager (`fleet_cron_manager`)**: Aggregates user crontab, `/etc/crontab`, `/etc/cron.d/*`, and `systemctl list-timers` with human-readable schedule translations and safe `.bak` updates.
   - **Visual Firewall Rules Viewer & Exportable Fleet Report (`fleet_firewall_and_report`)**: Parses `ufw` / `firewalld` / `iptables` / `nftables` rules with wildcard exposure alerts (`0.0.0.0` on DB/VNC/Docker ports) and exports one-click Markdown / standalone HTML Fleet Health & Security Reports.
   - **Managed SSH Tunnels (`fleet_tunnel`) & Persistent Background Jobs (`fleet_bg_job`)**.
   - **Bundled Skills**: `fleet-health-audit`, `service-troubleshooter`, `log-forensics`, and `security-hardening`.
   - **Bundled Subagent**: `fleet-operator` for large parallel multi-host audits without cluttering main chat context.

---

## Plugin Structure

```text
fleet-ops/
├── plugin.json                        # Antigravity plugin manifest
├── mcp_config.json                    # Stdio MCP server config (${PLUGIN_ROOT} & ${PLUGIN_DATA})
├── hooks.json                         # PreToolUse safety gate hook
├── assets/logo.svg                    # 1:1 square plugin icon
├── dist/
│   ├── server.mjs                     # Pre-bundled zero-install Node.js MCP server
│   └── dashboard.html                 # Single-file CSP-compliant MCP App UI
├── hooks/
│   └── safety-gate.mjs                # Pre-bundled PreToolUse safety gate script
├── rules/AGENTS.md                    # Operational safety rules active when plugin is enabled
├── agents/fleet-operator.md           # Dedicated multi-host SRE subagent
└── skills/
    ├── fleet-health-audit/SKILL.md
    ├── service-troubleshooter/SKILL.md
    └── log-forensics/SKILL.md
```

---

## Requirements

- **Node.js** `>= 20` on the local machine running Antigravity.
- **OpenSSH client** (`ssh` and `scp`) available in `PATH`.

---

## Local Development & Testing

```bash
# Install dev dependencies
npm install

# Rebuild single-file bundles (dist/server.mjs, dist/dashboard.html, hooks/safety-gate.mjs)
npm run build

# Run automated unit & end-to-end MCP tests
npm test

# Run strict Marketplace manifest & layout validation
npm run validate
```

### Quick Install from GitHub

```bash
agy plugin install https://github.com/Echo668899/fleet-ops
```

### Enable Locally in Antigravity

To test immediately on your machine before publishing:
1. Symlink or copy this folder into `~/.gemini/config/plugins/fleet-ops` (or open a project containing `.agents/plugins/fleet-ops`), **or** run:
   ```bash
   agy plugin install ./fleet-ops
   ```
2. Antigravity discovers the plugin live without restarting. Open **Skills & Customizations** in the sidebar to inspect **Fleet Ops**, or ask in chat:
   > *"Open the Fleet Ops dashboard and check health across all remote Linux servers"*

---

## Publishing to the Antigravity Marketplace

1. Ensure strict validation passes with zero errors and zero warnings:
   ```bash
   npm run build && npm test && npm run validate
   # If agy CLI is installed:
   agy plugin validate --strict .
   ```
2. Commit the repository (including pre-built `dist/` and `hooks/safety-gate.mjs` so end users need no build step) and push a tagged GitHub release (`v1.0.0`).
3. Submit the repository URL via the **Antigravity Marketplace Partner Intake Form** linked at https://antigravity.google/docs/plugins.
