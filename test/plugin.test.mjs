import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const hookBundlePath = path.join(rootDir, "hooks/safety-gate.mjs");
const serverBundlePath = path.join(rootDir, "dist/server.mjs");

function runHookStdin(payload) {
  const res = spawnSync(process.execPath, [hookBundlePath], {
    input: JSON.stringify(payload),
    encoding: "utf8"
  });
  assert.equal(res.status, 0, `Hook exited with ${res.status}: ${res.stderr}`);
  return JSON.parse(res.stdout.trim());
}

test("PreToolUse safety hook blocks destructive commands and asks on mutating commands", () => {
  // 1. Read-only fleet_exec -> allow
  const safeRes = runHookStdin({
    toolCall: {
      name: "fleet-ops_fleet-ops_fleet_exec",
      args: { targets: ["web-01"], command: "df -Pk && systemctl status nginx" }
    }
  });
  assert.equal(safeRes.decision, "allow");

  // 2. Destructive fleet_exec -> hard deny
  const critRes = runHookStdin({
    toolCall: {
      name: "fleet-ops_fleet-ops_fleet_exec",
      args: { targets: ["web-01"], command: "rm -rf /", confirmMutating: true }
    }
  });
  assert.equal(critRes.decision, "deny");

  // 3. Mutating fleet_exec with confirmMutating=true -> ask native user permission
  const mutRes = runHookStdin({
    toolCall: {
      name: "call_mcp_tool",
      args: {
        ServerName: "fleet-ops_fleet-ops",
        ToolName: "fleet_exec",
        Arguments: {
          targets: ["web-01"],
          command: "systemctl restart nginx",
          confirmMutating: true
        }
      }
    }
  });
  assert.equal(mutRes.decision, "ask");

  // 4. Raw terminal `ssh` destructive command -> hard deny!
  const rawSshCrit = runHookStdin({
    toolCall: {
      name: "run_command",
      args: { CommandLine: "ssh -p 2222 root@10.0.0.5 'iptables -F && reboot'" }
    }
  });
  assert.equal(rawSshCrit.decision, "deny");

  // 5. Raw terminal `ssh` read-only command -> allow
  const rawSshRead = runHookStdin({
    toolCall: {
      name: "run_command",
      args: { CommandLine: "ssh ubuntu@web-01 'uname -a && free -m'" }
    }
  });
  assert.equal(rawSshRead.decision, "allow");
});

test("End-to-end MCP Server: SSH config discovery, Alpine/Ubuntu telemetry, Read-Only locks, Guardrails & UI resource", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fleet-ops-e2e-"));
  const dataDir = path.join(tmpDir, "data");
  const mockSshConfig = path.join(tmpDir, "ssh_config");
  const mockSshBin = path.join(tmpDir, "mock-ssh.mjs");

  fs.writeFileSync(
    mockSshConfig,
    [
      "Host *",
      "  ServerAliveInterval 30",
      "",
      "Host web-ubuntu-01",
      "  HostName 10.10.1.11",
      "  User ubuntu",
      "  Port 22",
      "",
      "Host edge-alpine-01",
      "  HostName 10.10.2.21",
      "  User root",
      "  Port 2202"
    ].join("\n"),
    "utf8"
  );

  // Mock ssh executable simulating Ubuntu (glibc/systemd) and Alpine (musl/openrc)
  fs.writeFileSync(
    mockSshBin,
    `#!/usr/bin/env node
const args = process.argv.slice(2);
const sep = args.indexOf("--");
const host = sep >= 0 ? args[sep + 1] : args[args.length - 2];
const cmd = sep >= 0 ? args[sep + 2] : args[args.length - 1];

if (cmd.includes("CPUSTAT=")) {
  if (host.includes("alpine") || host === "10.10.2.21") {
    console.log([
      "HOSTNAME=edge-alpine-01",
      "UNAME=Linux 6.6.61-0-virt aarch64",
      "OS=Alpine Linux v3.20",
      "LIBC=musl",
      "INIT=openrc",
      "UPTIME=864120.5",
      "LOAD=0.18 0.14 0.09",
      "CORES=2",
      "CPUSTAT=1000 9000 1018 9082",
      "MEM_KB=1048576 786432",
      "DISK_KB=20971520 4194304 16777216",
      "CONTAINERS=3"
    ].join("\\n"));
  } else {
    console.log([
      "HOSTNAME=" + host,
      "UNAME=Linux 6.8.0-49-generic x86_64",
      "OS=Ubuntu 24.04.1 LTS",
      "LIBC=glibc",
      "INIT=systemd",
      "UPTIME=1729000.0",
      "LOAD=0.65 0.52 0.48",
      "CORES=4",
      "CPUSTAT=5000 15000 5040 15060",
      "MEM_KB=8388608 4194304",
      "DISK_KB=104857600 41943040 62914560",
      "FAILED_UNITS=0",
      "CONTAINERS=5"
    ].join("\\n"));
  }
  process.exit(0);
}

console.log("EXEC_OK on " + host + ": " + cmd);
`,
    { mode: 0o755 }
  );

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [serverBundlePath, "--data-dir", dataDir, "--ssh-config", mockSshConfig],
    env: {
      ...process.env,
      FLEET_OPS_SSH_BIN: mockSshBin
    }
  });

  const client = new Client({ name: "fleet-ops-test-client", version: "1.0.0" });
  await client.connect(transport);

  try {
    // 1. Verify tools and MCP App UI resource registration
    const { tools } = await client.listTools();
    const toolNames = tools.map((t) => t.name);
    assert.ok(toolNames.includes("fleet_dashboard"));
    assert.ok(toolNames.includes("fleet_probe_status"));
    assert.ok(toolNames.includes("fleet_exec"));
    assert.ok(toolNames.includes("fleet_sftp_transfer"));

    const dashboardTool = tools.find((t) => t.name === "fleet_dashboard");
    assert.equal(dashboardTool._meta?.ui?.resourceUri, "ui://fleet-ops/dashboard.html");

    const { resources } = await client.listResources();
    assert.ok(resources.some((r) => r.uri === "ui://fleet-ops/dashboard.html"));

    const uiResource = await client.readResource({ uri: "ui://fleet-ops/dashboard.html" });
    assert.equal(uiResource.contents[0].mimeType, "text/html;profile=mcp-app");
    assert.ok(uiResource.contents[0].text.includes("Fleet Ops"));
    assert.ok(uiResource.contents[0].text.includes("<dialog id=\"host-modal\""));

    // 2. Add a read-only locked DB host via fleet_manage_host
    await client.callTool({
      name: "fleet_manage_host",
      arguments: {
        action: "upsert",
        id: "db-prod-01",
        hostname: "10.10.3.31",
        user: "postgres",
        tags: ["db", "prod"],
        readOnly: true
      }
    });

    const listRes = await client.callTool({ name: "fleet_list_hosts", arguments: {} });
    const listed = JSON.parse(listRes.content[0].text);
    assert.equal(listed.count, 3);

    // 3. Probe telemetry concurrently across all 3 hosts (Ubuntu + Alpine + DB)
    const probeRes = await client.callTool({
      name: "fleet_probe_status",
      arguments: {}
    });
    const probeText = probeRes.content[0].text;
    assert.ok(probeText.includes("Alpine Linux v3.20 (openrc/musl)"));
    assert.ok(probeText.includes("Ubuntu 24.04.1 LTS (systemd)"));

    // 4. Read-only command succeeds on read-only locked db-prod-01
    const roReadExec = await client.callTool({
      name: "fleet_exec",
      arguments: {
        targets: ["db-prod-01"],
        command: "df -Pk && ps aux"
      }
    });
    assert.ok(!roReadExec.isError);
    assert.ok(roReadExec.content[0].text.includes("EXEC_OK on 10.10.3.31"));

    // 5. Mutating command is blocked on read-only locked db-prod-01 even with confirmMutating=true (English default)
    const roBlockExec = await client.callTool({
      name: "fleet_exec",
      arguments: {
        targets: ["db-prod-01"],
        command: "systemctl restart postgresql",
        confirmMutating: true
      }
    });
    assert.equal(roBlockExec.isError, true);
    assert.ok(roBlockExec.content[0].text.includes("Host Read-Only Lock Blocked"));

    // 6. Mutating command on unlocked host requires confirmMutating first, then succeeds
    const askFirst = await client.callTool({
      name: "fleet_exec",
      arguments: {
        targets: ["web-ubuntu-01"],
        command: "systemctl reload nginx"
      }
    });
    assert.ok(askFirst.content[0].text.includes("User Confirmation Required for Mutating Operation"));

    const confirmedExec = await client.callTool({
      name: "fleet_exec",
      arguments: {
        targets: ["web-ubuntu-01"],
        command: "systemctl reload nginx",
        confirmMutating: true
      }
    });
    assert.ok(!confirmedExec.isError);
    assert.ok(confirmedExec.content[0].text.includes("EXEC_OK on web-ubuntu-01"));

    // 7. Critical destructive command is hard-blocked even with confirmMutating=true
    const critBlock = await client.callTool({
      name: "fleet_exec",
      arguments: {
        targets: ["web-ubuntu-01"],
        command: "mkfs.ext4 /dev/sda1",
        confirmMutating: true
      }
    });
    assert.equal(critBlock.isError, true);
    assert.ok(critBlock.content[0].text.includes("Safety Guardrail Hard Block"));

    // 8. Dashboard entrypoint empty `{}` invocation returns English default locale & supports switching locale
    const dashEmpty = await client.callTool({
      name: "fleet_dashboard",
      arguments: {}
    });
    assert.equal(dashEmpty.structuredContent.locale, "en");
    assert.equal(dashEmpty.structuredContent.hosts.length, 3);
    assert.ok(dashEmpty.structuredContent.recentAudit.length >= 5);

    const switchedZh = await client.callTool({
      name: "fleet_app_action",
      arguments: { action: "set_locale", locale: "zh-CN" }
    });
    assert.equal(switchedZh.structuredContent.locale, "zh-CN");

    const askZh = await client.callTool({
      name: "fleet_exec",
      arguments: { targets: ["web-ubuntu-01"], command: "systemctl reload nginx" }
    });
    assert.ok(askZh.content[0].text.includes("需要用户确认变更操作"));

    const switchedBackEn = await client.callTool({
      name: "fleet_app_action",
      arguments: { action: "set_locale", locale: "en" }
    });
    assert.equal(switchedBackEn.structuredContent.locale, "en");
  } finally {
    await client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
