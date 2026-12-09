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

test("PreToolUse safety hook gates fleet_exec, fleet_atomic_deploy, fleet_bg_job, and raw ssh", () => {
  assert.equal(
    runHookStdin({
      toolCall: {
        name: "fleet-ops_fleet-ops_fleet_exec",
        args: {
          targets: ["web-01"],
          command: "docker logs --tail 10 app 2>&1 && ufw status && fail2ban-client status"
        }
      }
    }).decision,
    "allow"
  );

  assert.equal(
    runHookStdin({
      toolCall: {
        name: "fleet-ops_fleet-ops_fleet_exec",
        args: { targets: ["web-01"], command: "rm -rf /", confirmMutating: true }
      }
    }).decision,
    "deny"
  );

  assert.equal(
    runHookStdin({
      toolCall: {
        name: "fleet-ops_fleet-ops_fleet_atomic_deploy",
        args: {
          targets: ["web-01"],
          remotePath: "/etc/shadow",
          textContent: "bad",
          confirmMutating: true
        }
      }
    }).decision,
    "deny"
  );

  assert.equal(
    runHookStdin({
      toolCall: {
        name: "fleet-ops_fleet-ops_fleet_bg_job",
        args: {
          action: "start",
          hostId: "web-01",
          command: "mkfs.ext4 /dev/sdb",
          confirmMutating: true
        }
      }
    }).decision,
    "deny"
  );

  assert.equal(
    runHookStdin({
      toolCall: {
        name: "run_command",
        args: { CommandLine: "ssh -p 2222 root@10.0.0.5 'iptables -F && reboot'" }
      }
    }).decision,
    "deny"
  );
});

test("End-to-end F1-F10 MCP Server suite: redaction, tunnels, diff, atomic deploy, inspector, bg jobs, sparklines & security audit", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fleet-ops-e2e-"));
  const dataDir = path.join(tmpDir, "data");
  const mockSshConfig = path.join(tmpDir, "ssh_config");
  const mockSshBin = path.join(tmpDir, "mock-ssh.mjs");
  const remoteFsDir = path.join(tmpDir, "remote-fs");
  fs.mkdirSync(remoteFsDir, { recursive: true });

  // Seed simulated remote files for web-ubuntu-01 and edge-alpine-01 to test F5 cross-host diff & F6 atomic deploy
  fs.writeFileSync(
    path.join(remoteFsDir, "web-ubuntu-01__etc_nginx_nginx.conf"),
    "worker_processes 4;\nhttp {\n  keepalive_timeout 65;\n}\n"
  );
  fs.writeFileSync(
    path.join(remoteFsDir, "edge-alpine-01__etc_nginx_nginx.conf"),
    "worker_processes 2;\nhttp {\n  keepalive_timeout 30;\n}\n"
  );

  fs.writeFileSync(
    mockSshConfig,
    [
      "Host web-ubuntu-01",
      "  HostName 10.10.1.11",
      "  User ubuntu",
      "",
      "Host 10.10.1.11",
      "  HostName 10.10.1.11",
      "  User ubuntu",
      "",
      "Host edge-alpine-01",
      "  HostName 10.10.2.21",
      "  User root"
    ].join("\n"),
    "utf8"
  );

  fs.writeFileSync(
    mockSshBin,
    `#!/usr/bin/env node
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

const args = process.argv.slice(2);
const fsDir = ${JSON.stringify(remoteFsDir)};

// F4: Handle -N -L local port-forward tunnel simulation
const lIdx = args.indexOf("-L");
if (args.includes("-N") && lIdx >= 0) {
  const spec = args[lIdx + 1]; // 127.0.0.1:<lport>:<rhost>:<rport>
  const localPort = Number.parseInt(spec.split(":")[1], 10);
  const srv = net.createServer((sock) => sock.end("MOCK_TUNNEL"));
  srv.listen(localPort, "127.0.0.1");
  process.on("SIGTERM", () => srv.close(() => process.exit(0)));
  setInterval(() => {}, 10000);
} else {
  const sep = args.indexOf("--");
  const host = sep >= 0 ? args[sep + 1] : args[args.length - 2];
  const cmd = sep >= 0 ? args[sep + 2] : args[args.length - 1];

  const keyFor = (p) => path.join(fsDir, host + "_" + p.replace(/[^A-Za-z0-9._-]/g, "_"));

  if (cmd.includes("CPUSTAT=")) {
    if (host.includes("alpine")) {
      console.log([
        "HOSTNAME=edge-alpine-01",
        "UNAME=Linux 6.6.61-0-virt aarch64",
        "OS=Alpine Linux v3.20",
        "LIBC=musl",
        "INIT=openrc",
        "UPTIME=864120.5",
        "LOAD=0.18 0.14 0.09",
        "CORES=2",
        "CPUSTAT=1000 9000 1022 9078",
        "MEM_KB=1048576 786432",
        "DISK_KB=20971520 4194304 16777216",
        "CONTAINERS=2"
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
        "CPUSTAT=5000 15000 5035 15065",
        "MEM_KB=8388608 4194304",
        "DISK_KB=104857600 41943040 62914560",
        "FAILED_UNITS=1",
        "CONTAINERS=2"
      ].join("\\n"));
    }
    process.exit(0);
  }

  // F7: Deep Host Inspector
  if (cmd.includes("===SECTION:RUNTIME===")) {
    console.log([
      "===SECTION:RUNTIME===",
      "docker",
      "===SECTION:CONTAINERS===",
      "api-gateway|nginx:1.27-alpine|Up 4 days|0.0.0.0:443->443/tcp",
      "redis-cache|redis:7-alpine|Up 4 days|127.0.0.1:6379->6379/tcp",
      "===SECTION:CONTAINER_STATS===",
      "api-gateway|1.8%|42MiB / 2GiB",
      "redis-cache|0.4%|18MiB / 2GiB",
      "===SECTION:SERVICES===",
      "INIT=systemd",
      "backup-sync.service|failed|failed|Nightly Backup Job|1",
      "nginx.service|active|running|A high performance web server|0",
      "===SECTION:PORTS===",
      "tcp|0.0.0.0:443|users:((\\"nginx\\",pid=1020,fd=6))"
    ].join("\\n"));
    process.exit(0);
  }

  // F10: Security Baseline Audit
  if (cmd.includes("===PUBLIC_PORTS===")) {
    console.log([
      "PERMIT_ROOT_LOGIN=yes",
      "PASSWORD_AUTH=yes",
      "EMPTY_PASSWORDS=no",
      "FIREWALL=none",
      "UID0_EXTRA=",
      "SHADOW_PERM=ok (640)",
      "FAIL2BAN=inactive",
      "REBOOT_REQUIRED=yes",
      "===PUBLIC_PORTS===",
      "tcp:0.0.0.0:5432 (postgres)"
    ].join("\\n"));
    process.exit(0);
  }

  // F8: Background Jobs simulation
  if (cmd.includes("JOB_STARTED|")) {
    console.log("JOB_STARTED|42424|tmux");
    process.exit(0);
  }
  if (cmd.includes("===LOG===")) {
    console.log([
      "PID=42424",
      "EC=0",
      "ALIVE=0",
      "RUNNER=tmux",
      "STARTED=2026-12-09T00:00:00Z",
      "LABEL=db-dump",
      "===LOG===",
      "Connecting to postgres://admin:SuperSecretDbPass99@10.0.0.2:5432/prod",
      "Dump finished."
    ].join("\\n"));
    process.exit(0);
  }

  // Simulated head -c readRemoteFile
  const headMatch = cmd.match(/^head -c \\d+ -- '([^']+)'$/);
  if (headMatch) {
    const f = keyFor(headMatch[1]);
    if (!fs.existsSync(f)) {
      console.error("No such file: " + headMatch[1]);
      process.exit(1);
    }
    process.stdout.write(fs.readFileSync(f, "utf8"));
    process.exit(0);
  }

  // F6: Simulated Atomic Deploy
  if (cmd.includes("ATOMIC_DEPLOY_OK")) {
    const stdinText = fs.readFileSync(0, "utf8");
    const targetMatch = cmd.match(/mv -f "\\$TMP_FILE" '([^']+)'/);
    const rPath = targetMatch ? targetMatch[1] : "/etc/test.conf";
    const liveFile = keyFor(rPath);
    const bakFile = keyFor(rPath + ".fleetops.bak");
    if (fs.existsSync(liveFile)) {
      fs.copyFileSync(liveFile, bakFile);
    }
    if (cmd.includes("FAIL_VALIDATE")) {
      // Simulate validation failure -> auto-rollback!
      console.error("VALIDATION_FAILED: syntax error on line 2");
      process.exit(65);
    }
    fs.writeFileSync(liveFile, stdinText, "utf8");
    console.log("ATOMIC_DEPLOY_OK");
    process.exit(0);
  }

  // F5: Simulated Rollback
  if (cmd.includes("ROLLED_BACK_OK")) {
    const m = cmd.match(/cp -p '([^']+\\.fleetops\\.bak)' '([^']+)'/);
    if (m) {
      const bakFile = keyFor(m[1]);
      const liveFile = keyFor(m[2]);
      fs.copyFileSync(bakFile, liveFile);
    }
    console.log("ROLLED_BACK_OK");
    process.exit(0);
  }

  // Simulated env dump containing secrets for F1 redaction check
  if (cmd.includes("cat /app/.env")) {
    console.log([
      "OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop",
      "AWS_KEY=AKIAIOSFODNN7EXAMPLE",
      "DATABASE_URL=postgresql://appuser:MyPlaintextPass123@db.internal:5432/main",
      "SAFE_PORT=8080"
    ].join("\\n"));
    process.exit(0);
  }

  console.log("EXEC_OK on " + host + ": " + cmd);
}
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

  const client = new Client({ name: "fleet-ops-test-client", version: "1.1.0" });
  await client.connect(transport);

  try {
    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name);
    for (const expected of [
      "fleet_dashboard",
      "fleet_diff",
      "fleet_atomic_deploy",
      "fleet_tunnel",
      "fleet_inspect_host",
      "fleet_bg_job",
      "fleet_security_audit"
    ]) {
      assert.ok(names.includes(expected), `Missing tool ${expected}`);
    }

    // F1: Automatic Secret Redaction on command stdout + exact ID resolution (should run on 10.10.1.11 once, not also web-ubuntu-01)
    const exactIdRes = await client.callTool({
      name: "fleet_exec",
      arguments: { targets: ["10.10.1.11"], command: "docker logs --tail 5 api 2>&1" }
    });
    assert.ok(!exactIdRes.isError);
    assert.ok(!exactIdRes.content[0].text.includes("#### `web-ubuntu-01`"), "Exact ID match should not duplicate shared-IP alias");

    const envRes = await client.callTool({
      name: "fleet_exec",
      arguments: { targets: ["web-ubuntu-01"], command: "cat /app/.env" }
    });
    const envOut = envRes.content[0].text;
    assert.ok(!envOut.includes("sk-proj-1234567890abcdefghijklmnop"), "API key should be redacted");
    assert.ok(!envOut.includes("AKIAIOSFODNN7EXAMPLE"), "AWS key should be redacted");
    assert.ok(!envOut.includes("MyPlaintextPass123"), "DB URI password should be redacted");
    assert.ok(envOut.includes("SAFE_PORT=8080"), "Non-secret values remain intact");

    // F9: Probe twice to populate sparkline telemetry history ring buffer
    await client.callTool({ name: "fleet_probe_status", arguments: {} });
    await client.callTool({ name: "fleet_probe_status", arguments: {} });
    const dash = await client.callTool({ name: "fleet_dashboard", arguments: {} });
    assert.equal(dash.structuredContent.history["web-ubuntu-01"].length, 2);

    // F5: Cross-host configuration drift diff
    const driftRes = await client.callTool({
      name: "fleet_diff",
      arguments: {
        targets: ["web-ubuntu-01", "edge-alpine-01"],
        remotePath: "/etc/nginx/nginx.conf"
      }
    });
    assert.ok(driftRes.content[0].text.includes("Configuration drift detected"));
    assert.ok(driftRes.content[0].text.includes("-worker_processes 4;"));
    assert.ok(driftRes.content[0].text.includes("+worker_processes 2;"));

    // F6: Atomic Config Deploy — preview diff first, then failed canary auto-rollback, then valid deploy + F5 rollback
    const deployPreview = await client.callTool({
      name: "fleet_atomic_deploy",
      arguments: {
        targets: ["web-ubuntu-01", "edge-alpine-01"],
        remotePath: "/etc/nginx/nginx.conf",
        textContent: "worker_processes 8;\nhttp {\n  keepalive_timeout 65;\n}\n",
        validateCommand: "nginx -t"
      }
    });
    assert.ok(deployPreview.content[0].text.includes("+worker_processes 8;"));

    const failedCanary = await client.callTool({
      name: "fleet_atomic_deploy",
      arguments: {
        targets: ["web-ubuntu-01", "edge-alpine-01"],
        remotePath: "/etc/nginx/nginx.conf",
        textContent: "broken_directive;",
        validateCommand: "FAIL_VALIDATE",
        confirmMutating: true
      }
    });
    assert.equal(failedCanary.isError, true);
    assert.ok(failedCanary.content[0].text.includes("Canary Deploy Failed"));

    const goodDeploy = await client.callTool({
      name: "fleet_atomic_deploy",
      arguments: {
        targets: ["web-ubuntu-01"],
        remotePath: "/etc/nginx/nginx.conf",
        textContent: "worker_processes 8;\nhttp {\n  keepalive_timeout 65;\n}\n",
        validateCommand: "nginx -t",
        confirmMutating: true
      }
    });
    assert.ok(!goodDeploy.isError);

    const rollbackRes = await client.callTool({
      name: "fleet_sftp_transfer",
      arguments: {
        operation: "rollback",
        targets: ["web-ubuntu-01"],
        remotePath: "/etc/nginx/nginx.conf",
        confirmMutating: true
      }
    });
    assert.ok(!rollbackRes.isError);
    assert.ok(rollbackRes.content[0].text.includes("Restored"));

    // F4: Managed SSH Port-Forwarding Tunnel create -> list -> close
    const randPort = 24000 + Math.floor(Math.random() * 10000);
    const tunCreate = await client.callTool({
      name: "fleet_tunnel",
      arguments: {
        action: "create",
        hostId: "web-ubuntu-01",
        localPort: randPort,
        remotePort: 5432,
        label: "test-pg"
      }
    });
    assert.ok(!tunCreate.isError, tunCreate.content[0].text);
    assert.ok(tunCreate.content[0].text.includes(`127.0.0.1:${randPort}`));

    const tunList = JSON.parse(
      (await client.callTool({ name: "fleet_tunnel", arguments: { action: "list" } })).content[0].text
    );
    assert.equal(tunList.length, 1);

    await client.callTool({
      name: "fleet_tunnel",
      arguments: { action: "close", tunnelId: tunList[0].id }
    });

    // F7: Deep Host Inspector (Docker containers, systemd services, listening ports)
    const inspectRes = await client.callTool({
      name: "fleet_inspect_host",
      arguments: { hostId: "web-ubuntu-01" }
    });
    assert.ok(inspectRes.content[0].text.includes("api-gateway"));
    assert.ok(inspectRes.content[0].text.includes("backup-sync.service"));
    assert.ok(inspectRes.content[0].text.includes("0.0.0.0:443"));

    // F8: Persistent Background Job + F1 log redaction
    const bgStart = await client.callTool({
      name: "fleet_bg_job",
      arguments: {
        action: "start",
        hostId: "web-ubuntu-01",
        command: "pg_dump prod > /tmp/prod.sql",
        confirmMutating: true
      }
    });
    assert.ok(bgStart.content[0].text.includes("Started background job"));
    const bgLogs = await client.callTool({
      name: "fleet_bg_job",
      arguments: { action: "logs", hostId: "web-ubuntu-01", jobId: "job_test" }
    });
    assert.ok(!bgLogs.content[0].text.includes("SuperSecretDbPass99"));
    assert.ok(bgLogs.content[0].text.includes("[REDACTED:URI_PASSWORD]"));

    // F10: Agentless Linux Security Baseline Audit
    const secAudit = await client.callTool({
      name: "fleet_security_audit",
      arguments: { targets: ["web-ubuntu-01"] }
    });
    assert.ok(secAudit.content[0].text.includes("Security Score:"));
    assert.ok(secAudit.content[0].text.includes("SSH Password Authentication Enabled"));
    assert.ok(secAudit.content[0].text.includes("0.0.0.0:5432"));
  } finally {
    await client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
