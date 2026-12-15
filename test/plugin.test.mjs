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

test("PreToolUse safety hook gates F1-F10 & G1-G8 mutating/destructive operations", () => {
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

  // G1: fleet_files write to /etc/shadow denied
  assert.equal(
    runHookStdin({
      toolCall: {
        name: "fleet-ops_fleet-ops_fleet_files",
        args: {
          action: "write",
          hostId: "web-01",
          remotePath: "/etc/shadow",
          content: "x",
          confirmMutating: true
        }
      }
    }).decision,
    "deny"
  );

  // G5: fleet_container_service_action blocks stopping sshd.service
  assert.equal(
    runHookStdin({
      toolCall: {
        name: "fleet-ops_fleet-ops_fleet_container_service_action",
        args: {
          action: "stop",
          hostId: "web-01",
          targetType: "service",
          targetName: "sshd.service",
          confirmMutating: true
        }
      }
    }).decision,
    "deny"
  );

  assert.equal(
    runHookStdin({
      toolCall: {
        name: "fleet-ops_fleet-ops_fleet_container_service_action",
        args: {
          action: "restart",
          hostId: "web-01",
          targetType: "container",
          targetName: "api-gateway",
          confirmMutating: true
        }
      }
    }).decision,
    "ask"
  );

  // G7: fleet_cron_manager blocks destructive cron command
  assert.equal(
    runHookStdin({
      toolCall: {
        name: "fleet-ops_fleet-ops_fleet_cron_manager",
        args: {
          action: "upsert",
          hostId: "web-01",
          idTag: "evil",
          schedule: "0 0 * * *",
          command: "rm -rf /",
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

test("End-to-end F1-F10 + G1-G8 MCP Server suite", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fleet-ops-e2e-"));
  const dataDir = path.join(tmpDir, "data");
  const localSshDir = path.join(tmpDir, "local-ssh");
  const mockSshConfig = path.join(tmpDir, "ssh_config");
  const mockSshBin = path.join(tmpDir, "mock-ssh.mjs");
  const remoteFsDir = path.join(tmpDir, "remote-fs");
  fs.mkdirSync(remoteFsDir, { recursive: true });
  fs.mkdirSync(localSshDir, { recursive: true, mode: 0o700 });

  fs.writeFileSync(
    path.join(remoteFsDir, "web-ubuntu-01__etc_nginx_nginx.conf"),
    "worker_processes 4;\nhttp {\n  keepalive_timeout 65;\n}\n"
  );
  fs.writeFileSync(
    path.join(remoteFsDir, "edge-alpine-01__etc_nginx_nginx.conf"),
    "worker_processes 2;\nhttp {\n  keepalive_timeout 30;\n}\n"
  );
  fs.writeFileSync(
    path.join(remoteFsDir, "disk_used_kb"),
    "41943040"
  );
  fs.writeFileSync(
    path.join(remoteFsDir, "user_crontab"),
    "15 2 * * * /usr/local/bin/cleanup-temp.sh\n"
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

// G6: Verbose SSH connection doctor
if (args.includes("-v") && args[args.length - 1] === "echo FLEETOPS_DOCTOR_OK") {
  const dest = args[args.length - 2];
  if (dest.includes("alpine")) {
    process.stderr.write("debug1: Authentications that can continue: publickey\\nPermission denied (publickey).\\n");
    process.exit(255);
  }
  process.stderr.write("debug1: Authentication succeeded (publickey).\\n");
  console.log("FLEETOPS_DOCTOR_OK");
  process.exit(0);
}

// F4: Handle -N -L local port-forward tunnel simulation
const lIdx = args.indexOf("-L");
if (args.includes("-N") && lIdx >= 0) {
  const spec = args[lIdx + 1];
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

  // G1: Visual SFTP directory listing
  if (cmd.includes("===LS===")) {
    console.log([
      "/etc/nginx",
      "===LS===",
      "total 24",
      "drwxr-xr-x 2 root root 4096 Dec  9 07:00 .",
      "drwxr-xr-x 80 root root 4096 Dec  9 06:00 ..",
      "drwxr-xr-x 2 root root 4096 Dec  9 07:00 conf.d",
      "-rw-r--r-- 1 root root 64 Dec  9 07:05 nginx.conf",
      "lrwxrwxrwx 1 root root 32 Dec  9 07:01 sites-enabled -> /etc/nginx/sites-available"
    ].join("\\n"));
    process.exit(0);
  }

  // G1: Read remote file for inline editor
  if (cmd.includes("ERR_TOO_LARGE|")) {
    const catMatch = cmd.match(/cat -- '([^']+)'/);
    const rPath = catMatch ? catMatch[1] : "/etc/nginx/nginx.conf";
    const f = keyFor(rPath);
    if (!fs.existsSync(f)) {
      console.log("ERR_NOT_FOUND");
      process.exit(0);
    }
    const body = fs.readFileSync(f, "utf8");
    const hasBak = fs.existsSync(keyFor(rPath + ".fleetops.bak")) ? "1" : "0";
    process.stdout.write("OK|" + Buffer.byteLength(body) + "|" + hasBak + "\\n" + body);
    process.exit(0);
  }

  // G1: Download stat check & base64 bytes read
  if (cmd.includes("ERR_NOT_READABLE")) {
    const m = cmd.match(/wc -c < '([^']+)'/);
    const rPath = m ? m[1] : "/etc/nginx/nginx.conf";
    const f = keyFor(rPath);
    if (!fs.existsSync(f)) {
      console.log("ERR_NOT_FOUND");
      process.exit(0);
    }
    const sz = fs.statSync(f).size;
    console.log("OK|" + sz);
    process.exit(0);
  }
  if (cmd.includes("base64 '")) {
    const m = cmd.match(/base64 '([^']+)'/);
    const rPath = m ? m[1] : "/etc/nginx/nginx.conf";
    const f = keyFor(rPath);
    process.stdout.write(fs.readFileSync(f).toString("base64"));
    process.exit(0);
  }

  // G1: writeRemoteFile (cat > '/etc/...')
  if (cmd.includes("cat > '") && !cmd.includes("ATOMIC_DEPLOY_OK")) {
    const stdinText = fs.readFileSync(0, "utf8");
    const m = cmd.match(/cat > '([^']+)'$/);
    const rPath = m ? m[1] : "/etc/nginx/nginx.conf";
    const f = keyFor(rPath);
    if (fs.existsSync(f)) {
      fs.copyFileSync(f, keyFor(rPath + ".fleetops.bak"));
    }
    fs.writeFileSync(f, stdinText, "utf8");
    process.exit(0);
  }

  // G3: Disk Space Analysis & Cleanup
  if (cmd.includes("===SECTION:ROOT_DF===")) {
    const curKb = fs.readFileSync(path.join(fsDir, "disk_used_kb"), "utf8").trim();
    console.log([
      "===SECTION:ROOT_DF===",
      "104857600 " + curKb + " 62914560 40%",
      "===SECTION:ROOT_INODE===",
      "12%",
      "===SECTION:DOCKER===",
      "AVAILABLE=1",
      "Images|4.2GB|1.5GB (35%)",
      "Build Cache|800MB|512MB",
      "Local Volumes|2.0GB|1.0GB",
      "===SECTION:JOURNAL===",
      "AVAILABLE=1|307200",
      "===SECTION:PKG_CACHE===",
      "PM=apt|204800",
      "===SECTION:ROTATED_LOGS===",
      "KB=51200",
      "===SECTION:TOP_VAR===",
      "5242880 /var/lib",
      "512000 /var/log"
    ].join("\\n"));
    process.exit(0);
  }
  if (cmd.includes("df -Pk / 2>/dev/null | awk 'NR==2{print $3}'")) {
    console.log(fs.readFileSync(path.join(fsDir, "disk_used_kb"), "utf8").trim());
    process.exit(0);
  }
  if (cmd.includes("docker container prune -f") || cmd.includes("journalctl --vacuum-size=100M")) {
    const prev = Number.parseInt(fs.readFileSync(path.join(fsDir, "disk_used_kb"), "utf8").trim(), 10);
    fs.writeFileSync(path.join(fsDir, "disk_used_kb"), String(prev - 512000)); // Free 500 MB per category
    console.log("Pruned unused objects.");
    process.exit(0);
  }

  // G4: SSL Radar Domain Discovery & Remote openssl Probe
  if (cmd.includes("server_name")) {
    console.log("www.toyloopsg.com\\napi.toyloopsg.com\\nlocalhost\\n_");
    process.exit(0);
  }
  if (cmd.includes("===CERT===")) {
    console.log([
      "===CERT===",
      "subject=CN = www.toyloopsg.com",
      "issuer=C = US, O = Let's Encrypt, CN = E5",
      "notBefore=Nov  1 00:00:00 2026 GMT",
      "notAfter=Feb 28 23:59:59 2027 GMT",
      "===HTTP===",
      "200|0.085"
    ].join("\\n"));
    process.exit(0);
  }

  // F7 + G5: Deep Host Inspector (with Compose project label), Logs & Lifecycle Control
  if (cmd.includes("===SECTION:RUNTIME===")) {
    console.log([
      "===SECTION:RUNTIME===",
      "docker",
      "===SECTION:CONTAINERS===",
      "api-gateway|nginx:1.27-alpine|Up 4 days|0.0.0.0:443->443/tcp|core-stack|gateway",
      "redis-cache|redis:7-alpine|Up 4 days|127.0.0.1:6379->6379/tcp|core-stack|redis",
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
  if (cmd.includes("docker logs --tail")) {
    console.log("2026-12-09T07:00:00Z Ready token=ghp_1234567890abcdefghijklmnopqrstuvwx");
    process.exit(0);
  }
  if (cmd.includes("docker restart 'api-gateway'")) {
    console.log("api-gateway");
    process.exit(0);
  }

  // G7: Crontab & Systemd Timers
  if (cmd.includes("===SECTION:USER_CRON===")) {
    const uCron = fs.readFileSync(path.join(fsDir, "user_crontab"), "utf8");
    console.log([
      "===SECTION:USER_CRON===",
      uCron.trim(),
      "===SECTION:SYSTEM_CRON===",
      "/etc/cron.d/certbot|root|0 */12 * * *|certbot -q renew",
      "===SECTION:TIMERS===",
      "Wed 2026-12-09 12:00:00 UTC  4h left - Tue 2026-12-08 12:00:00 UTC apt-daily.timer apt-daily.service"
    ].join("\\n"));
    process.exit(0);
  }
  if (cmd === "LC_ALL=C crontab -l 2>/dev/null || true") {
    process.stdout.write(fs.readFileSync(path.join(fsDir, "user_crontab"), "utf8"));
    process.exit(0);
  }
  if (cmd.includes(".fleetops-crontab.bak")) {
    const newCron = cmd.includes("crontab -r") ? "" : fs.readFileSync(0, "utf8");
    fs.writeFileSync(path.join(fsDir, "user_crontab"), newCron, "utf8");
    process.exit(0);
  }

  // G8: Visual Firewall Inspection
  if (cmd.includes("ufw status numbered")) {
    console.log([
      "ENGINE=ufw",
      "Status: active",
      "Default: deny (incoming), allow (outgoing), disabled (routed)",
      "===RULES===",
      "[ 1] 22/tcp                     ALLOW IN    Anywhere",
      "[ 2] 443/tcp                    ALLOW IN    Anywhere",
      "[ 3] 5901/tcp                   ALLOW IN    Anywhere"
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
      FLEET_OPS_SSH_BIN: mockSshBin,
      FLEET_OPS_LOCAL_SSH_DIR: localSshDir
    }
  });

  const client = new Client({ name: "fleet-ops-test-client", version: "1.2.0" });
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
      "fleet_security_audit",
      "fleet_files",
      "fleet_snippets",
      "fleet_disk_cleanup",
      "fleet_ssl_radar",
      "fleet_container_service_action",
      "fleet_ssh_doctor",
      "fleet_cron_manager",
      "fleet_firewall_and_report"
    ]) {
      assert.ok(names.includes(expected), `Missing tool ${expected}`);
    }

    // F1: Secret redaction + exact host ID resolution
    const exactIdRes = await client.callTool({
      name: "fleet_exec",
      arguments: { targets: ["10.10.1.11"], command: "docker logs --tail 5 api 2>&1" }
    });
    assert.ok(!exactIdRes.isError);
    assert.ok(!exactIdRes.content[0].text.includes("#### `web-ubuntu-01`"));

    const envRes = await client.callTool({
      name: "fleet_exec",
      arguments: { targets: ["web-ubuntu-01"], command: "cat /app/.env" }
    });
    const envOut = envRes.content[0].text;
    assert.ok(!envOut.includes("sk-proj-1234567890abcdefghijklmnop"));
    assert.ok(!envOut.includes("AKIAIOSFODNN7EXAMPLE"));
    assert.ok(!envOut.includes("MyPlaintextPass123"));
    assert.ok(envOut.includes("SAFE_PORT=8080"));

    // F9: Sparklines history
    await client.callTool({ name: "fleet_probe_status", arguments: {} });
    await client.callTool({ name: "fleet_probe_status", arguments: {} });
    const dash = await client.callTool({ name: "fleet_dashboard", arguments: {} });
    assert.equal(dash.structuredContent.history["web-ubuntu-01"].length, 2);

    // G1: Visual SFTP File Explorer & Diff Editor
    const dirList = await client.callTool({
      name: "fleet_files",
      arguments: { action: "list", hostId: "web-ubuntu-01", remotePath: "/etc/nginx" }
    });
    assert.ok(dirList.content[0].text.includes("conf.d"));
    assert.ok(dirList.content[0].text.includes("nginx.conf"));

    const fileRead = await client.callTool({
      name: "fleet_files",
      arguments: { action: "read", hostId: "web-ubuntu-01", remotePath: "/etc/nginx/nginx.conf" }
    });
    assert.ok(fileRead.content[0].text.includes("worker_processes 4;"));

    const fileConfirmReq = await client.callTool({
      name: "fleet_files",
      arguments: {
        action: "write",
        hostId: "web-ubuntu-01",
        remotePath: "/etc/nginx/nginx.conf",
        content: "worker_processes 6;\nhttp {\n  keepalive_timeout 65;\n}\n"
      }
    });
    assert.ok(fileConfirmReq.content[0].text.includes("User Confirmation Required"));
    assert.ok(fileConfirmReq.content[0].text.includes("+worker_processes 6;"));

    const fileSaved = await client.callTool({
      name: "fleet_files",
      arguments: {
        action: "write",
        hostId: "web-ubuntu-01",
        remotePath: "/etc/nginx/nginx.conf",
        content: "worker_processes 6;\nhttp {\n  keepalive_timeout 65;\n}\n",
        confirmMutating: true
      }
    });
    assert.ok(!fileSaved.isError);
    assert.ok(fileSaved.content[0].text.includes(".fleetops.bak"));

    const dlTarget = path.join(tmpDir, "downloaded-nginx.conf");
    const fileDl = await client.callTool({
      name: "fleet_files",
      arguments: {
        action: "download",
        hostId: "web-ubuntu-01",
        remotePath: "/etc/nginx/nginx.conf",
        localPath: dlTarget
      }
    });
    assert.ok(!fileDl.isError);
    assert.ok(fs.existsSync(dlTarget));
    assert.ok(fs.readFileSync(dlTarget, "utf8").includes("worker_processes 6;"));

    // G2: Command Snippets & Playbooks (+ Natural-Language Description -> Command Generator)
    const nlPortGen = await client.callTool({
      name: "fleet_snippets",
      arguments: {
        action: "generate",
        prompt: "查看占用 8080 端口的进程"
      }
    });
    assert.ok(!nlPortGen.isError);
    assert.ok(nlPortGen.content[0].text.includes(":8080"));
    assert.ok(nlPortGen.content[0].text.includes("SAFE_READ"));

    const nlFileGen = await client.callTool({
      name: "fleet_snippets",
      arguments: {
        action: "generate",
        prompt: "查找 /var/log 下大于 200MB 的文件"
      }
    });
    assert.ok(!nlFileGen.isError);
    assert.ok(nlFileGen.content[0].text.includes("'/var/log'"));
    assert.ok(nlFileGen.content[0].text.includes("+200M"));

    const nlBlocked = await client.callTool({
      name: "fleet_snippets",
      arguments: {
        action: "generate",
        prompt: "清空磁盘删除根目录 rm -rf /"
      }
    });
    assert.equal(nlBlocked.isError, true);

    const nlDirectSave = await client.callTool({
      name: "fleet_snippets",
      arguments: {
        action: "save",
        snippetId: "nl-tcp-check",
        prompt: "统计 TCP 连接状态和连接最多的外部 IP"
      }
    });
    assert.ok(!nlDirectSave.isError);
    assert.ok(nlDirectSave.content[0].text.includes("ss -tan"));

    const snipSave = await client.callTool({
      name: "fleet_snippets",
      arguments: {
        action: "save",
        snippetId: "check-uptime-custom",
        title: "Custom Uptime Check",
        command: "uptime"
      }
    });
    assert.ok(!snipSave.isError);

    const snipRun = await client.callTool({
      name: "fleet_snippets",
      arguments: {
        action: "run",
        snippetId: "check-uptime-custom",
        targets: ["web-ubuntu-01", "edge-alpine-01"]
      }
    });
    assert.ok(!snipRun.isError);
    assert.ok(snipRun.content[0].text.includes("web-ubuntu-01"));
    assert.ok(snipRun.content[0].text.includes("edge-alpine-01"));

    // G3: Disk Space Analyzer & Safe Cleanup Wizard
    const diskScan = await client.callTool({
      name: "fleet_disk_cleanup",
      arguments: { action: "analyze", hostId: "web-ubuntu-01" }
    });
    assert.ok(!diskScan.isError);
    assert.ok(diskScan.content[0].text.includes("docker_unused"));
    // Notice Docker Local Volumes (1.0GB) must NOT be included in docker_unused (~2048 MB = 1.5GB + 512MB)
    assert.ok(diskScan.content[0].text.includes("volumes preserved"));

    const diskClean = await client.callTool({
      name: "fleet_disk_cleanup",
      arguments: {
        action: "clean",
        hostId: "web-ubuntu-01",
        categories: ["docker_unused", "journal_logs"],
        confirmMutating: true
      }
    });
    assert.ok(!diskClean.isError);
    assert.ok(diskClean.content[0].text.includes("1000 MB"));

    // G4: HTTPS / SSL Certificate Expiry Radar
    const sslDisc = await client.callTool({
      name: "fleet_ssl_radar",
      arguments: { action: "discover_from_host", hostId: "web-ubuntu-01" }
    });
    assert.ok(sslDisc.content[0].text.includes("www.toyloopsg.com"));

    const sslProbe = await client.callTool({
      name: "fleet_ssl_radar",
      arguments: { action: "probe", hostId: "web-ubuntu-01" }
    });
    assert.ok(!sslProbe.isError);
    assert.ok(sslProbe.content[0].text.includes("Let's Encrypt"));
    assert.ok(sslProbe.content[0].text.includes("200"));

    // G5: Container & Service Logs + Guarded Lifecycle Control
    const cLogs = await client.callTool({
      name: "fleet_container_service_action",
      arguments: {
        action: "logs",
        hostId: "web-ubuntu-01",
        targetType: "container",
        targetName: "api-gateway"
      }
    });
    assert.ok(!cLogs.isError);
    assert.ok(!cLogs.content[0].text.includes("ghp_1234567890abcdefghijklmnopqrstuvwx"), "GitHub token in container logs must be redacted");

    const blockedSshdStop = await client.callTool({
      name: "fleet_container_service_action",
      arguments: {
        action: "stop",
        hostId: "web-ubuntu-01",
        targetType: "service",
        targetName: "sshd",
        confirmMutating: true
      }
    });
    assert.equal(blockedSshdStop.isError, true);

    const restartApi = await client.callTool({
      name: "fleet_container_service_action",
      arguments: {
        action: "restart",
        hostId: "web-ubuntu-01",
        targetType: "container",
        targetName: "api-gateway",
        confirmMutating: true
      }
    });
    assert.ok(!restartApi.isError);

    // G6: 1-Click SSH Key Onboarding & Connection Doctor
    const keyGen = await client.callTool({
      name: "fleet_ssh_doctor",
      arguments: { action: "generate_key", keyComment: "test@fleet-ops" }
    });
    assert.ok(!keyGen.isError);
    assert.ok(keyGen.content[0].text.includes("ssh-ed25519 "));
    assert.ok(!keyGen.content[0].text.includes("PRIVATE KEY"), "Must never leak private key");

    const localSetup = JSON.parse(
      (
        await client.callTool({
          name: "fleet_ssh_doctor",
          arguments: {
            action: "inspect_local",
            sampleHostname: "203.0.113.50",
            sampleUser: "ubuntu"
          }
        })
      ).content[0].text
    );
    assert.equal(localSetup.publicKeys.length, 1);
    assert.ok(localSetup.onboardingCommands.sshCopyId.includes("ssh-copy-id"));

    const diagFail = await client.callTool({
      name: "fleet_ssh_doctor",
      arguments: { action: "diagnose_host", hostId: "edge-alpine-01" }
    });
    assert.ok(diagFail.content[0].text.includes("auth_publickey"));

    // G7: Visual Crontab & Systemd Timers Manager
    const cronUpsert = await client.callTool({
      name: "fleet_cron_manager",
      arguments: {
        action: "upsert",
        hostId: "web-ubuntu-01",
        idTag: "nightly-db-backup",
        schedule: "0 3 * * *",
        command: "/usr/local/bin/backup-db.sh",
        confirmMutating: true
      }
    });
    assert.ok(!cronUpsert.isError);
    assert.ok(cronUpsert.content[0].text.includes("Every day at 03:00"));

    const cronList = await client.callTool({
      name: "fleet_cron_manager",
      arguments: { action: "list", hostId: "web-ubuntu-01" }
    });
    assert.ok(cronList.content[0].text.includes("nightly-db-backup"));
    assert.ok(cronList.content[0].text.includes("apt-daily.timer"));

    // G8: Visual Firewall Rules Viewer & Exportable Fleet Report
    const fwRes = await client.callTool({
      name: "fleet_firewall_and_report",
      arguments: { action: "inspect_firewall", hostId: "web-ubuntu-01" }
    });
    assert.ok(!fwRes.isError);
    assert.ok(fwRes.content[0].text.includes("5901/tcp"));
    assert.ok(fwRes.content[0].text.includes("VNC desktop port exposed"));

    const reportMd = await client.callTool({
      name: "fleet_firewall_and_report",
      arguments: { action: "export_report", format: "markdown", probeFresh: true }
    });
    assert.ok(!reportMd.isError);
    assert.ok(reportMd.content[0].text.includes("Generated by Fleet Ops v1.2.0"));
    assert.ok(reportMd.content[0].text.includes("www.toyloopsg.com:443"));
  } finally {
    await client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
