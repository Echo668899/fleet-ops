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

4. **Interactive Multi-Language MCP App Dashboard + Tunnels + Jobs + Security Baseline**
   - **MCP App UI (`ui://fleet-ops/dashboard.html`)**: Live CPU/RAM/Disk progress bars with **SVG Sparkline trends**, **Host Deep Inspector Drawer** (Docker/Podman containers, `systemd`/`OpenRC` services, listening ports, and 0–100 **Linux Security Baseline Audit**), **Managed SSH Tunnels Tab** (`127.0.0.1` port forwarding), Read-Only & Secret-Redaction toggles, and instant language switching (**English** default, **简体中文**, **日本語**).
   - **Persistent Background Jobs (`fleet_bg_job`)**: Run and monitor long-running tasks via `tmux` or POSIX `nohup`.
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
