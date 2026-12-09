import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { FleetHost } from "./inventory.js";
import { buildSshArgs, shellQuote } from "./ssh.js";

export interface LocalPublicKeyInfo {
  name: string;
  publicKeyPath: string;
  privateKeyPath: string;
  privateKeyExists: boolean;
  privateKeyModeOctal?: string;
  privateKeyPermissionsSafe: boolean;
  keyType: string;
  publicKeyText: string;
}

export interface LocalSshSetupReport {
  sshDir: string;
  sshDirExists: boolean;
  sshDirModeOctal?: string;
  sshDirPermissionsSafe: boolean;
  agentAvailable: boolean;
  agentLoadedCount: number;
  publicKeys: LocalPublicKeyInfo[];
  recommendedPublicKey?: string;
  onboardingCommands?: {
    sshCopyId: string;
    manualInstall: string;
    sshConfigBlock: string;
  };
}

export type SshDiagnosisCategory =
  | "ok"
  | "auth_publickey"
  | "bad_key_permissions"
  | "host_key_mismatch"
  | "connection_refused"
  | "timeout_firewall"
  | "dns_failed"
  | "unknown_error";

export interface SshConnectionDiagnosis {
  hostId: string;
  hostname: string;
  port: number;
  user?: string;
  ok: boolean;
  category: SshDiagnosisCategory;
  summary: string;
  suggestedFixes: string[];
  diagnosticExcerpt: string;
}

function getSshDir(): string {
  return process.env.FLEET_OPS_LOCAL_SSH_DIR || path.join(os.homedir(), ".ssh");
}

/**
 * G6: Inspects local `~/.ssh` directory permissions, available `.pub` public keys (NEVER reads private keys),
 * `ssh-agent` status, and generates copy-ready `ssh-copy-id` + `~/.ssh/config` snippets.
 */
export async function inspectLocalSshSetup(sampleTarget?: {
  alias?: string;
  hostname?: string;
  user?: string;
  port?: number;
}): Promise<LocalSshSetupReport> {
  const sshDir = getSshDir();
  const sshDirExists = fs.existsSync(sshDir);
  let sshDirModeOctal: string | undefined;
  let sshDirPermissionsSafe = true;

  if (sshDirExists) {
    try {
      const st = fs.statSync(sshDir);
      const mode = st.mode & 0o777;
      sshDirModeOctal = `0${mode.toString(8)}`;
      sshDirPermissionsSafe = (mode & 0o022) === 0;
    } catch {
      sshDirPermissionsSafe = false;
    }
  }

  const publicKeys: LocalPublicKeyInfo[] = [];
  if (sshDirExists) {
    try {
      const files = fs
        .readdirSync(sshDir)
        .filter((f) => f.endsWith(".pub"))
        .sort();
      for (const pubFile of files) {
        const pubPath = path.join(sshDir, pubFile);
        const privName = pubFile.slice(0, -4);
        const privPath = path.join(sshDir, privName);
        let pubText = "";
        try {
          pubText = fs.readFileSync(pubPath, "utf8").trim();
        } catch {
          continue;
        }
        if (!pubText || !pubText.startsWith("ssh-") && !pubText.startsWith("ecdsa-")) {
          continue;
        }

        const keyType = pubText.split(/\s+/)[0] ?? "unknown";
        const privateKeyExists = fs.existsSync(privPath);
        let privateKeyModeOctal: string | undefined;
        let privateKeyPermissionsSafe = true;

        if (privateKeyExists) {
          try {
            const st = fs.statSync(privPath);
            const mode = st.mode & 0o777;
            privateKeyModeOctal = `0${mode.toString(8)}`;
            // OpenSSH requires private keys not to be readable/writable by group or others
            privateKeyPermissionsSafe = (mode & 0o077) === 0;
          } catch {
            privateKeyPermissionsSafe = false;
          }
        }

        publicKeys.push({
          name: privName,
          publicKeyPath: pubPath,
          privateKeyPath: privPath,
          privateKeyExists,
          privateKeyModeOctal,
          privateKeyPermissionsSafe,
          keyType,
          publicKeyText: pubText
        });
      }
    } catch {
      // Ignore directory read error
    }
  }

  // Prefer ed25519 keys first
  publicKeys.sort((a, b) => {
    const aEd = a.keyType.includes("ed25519") ? 0 : 1;
    const bEd = b.keyType.includes("ed25519") ? 0 : 1;
    return aEd - bEd || a.name.localeCompare(b.name);
  });

  const agentCheck = await new Promise<{ available: boolean; count: number }>((resolve) => {
    const child = spawn("ssh-add", ["-l"], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      resolve({ available: false, count: 0 });
    }, 2500);
    child.stdout.on("data", (d: Buffer) => {
      out += d.toString("utf8");
    });
    child.on("error", () => {
      clearTimeout(timer);
      resolve({ available: false, count: 0 });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code === 0) {
        const lines = out
          .trim()
          .split(/\r?\n/)
          .filter((l) => l && !l.includes("no identities"));
        resolve({ available: true, count: lines.length });
      } else if (code === 1) {
        // Exit code 1 means agent is running, 0 keys loaded
        resolve({ available: true, count: 0 });
      } else {
        resolve({ available: false, count: 0 });
      }
    });
  });

  const bestKey = publicKeys[0];
  let onboardingCommands: LocalSshSetupReport["onboardingCommands"];

  if (sampleTarget?.hostname) {
    const host = sampleTarget.hostname.trim();
    const user = sampleTarget.user?.trim() || "root";
    const port = sampleTarget.port && sampleTarget.port > 0 ? sampleTarget.port : 22;
    const alias =
      sampleTarget.alias?.trim() || host.replace(/[^a-zA-Z0-9._-]+/g, "-");
    const pubRef = bestKey ? bestKey.publicKeyPath : "~/.ssh/id_ed25519_fleetops.pub";
    const privRef = bestKey ? bestKey.privateKeyPath : "~/.ssh/id_ed25519_fleetops";
    const portOptCopy = port !== 22 ? ` -p ${port}` : "";

    onboardingCommands = {
      sshCopyId: `ssh-copy-id -i ${shellQuote(pubRef)}${portOptCopy} ${shellQuote(`${user}@${host}`)}`,
      manualInstall: `cat ${shellQuote(pubRef)} | ssh${portOptCopy} ${shellQuote(`${user}@${host}`)} "umask 077; mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"`,
      sshConfigBlock: [
        `Host ${alias}`,
        `  HostName ${host}`,
        `  User ${user}`,
        ...(port !== 22 ? [`  Port ${port}`] : []),
        `  IdentityFile ${privRef}`,
        `  IdentitiesOnly yes`
      ].join("\n")
    };
  }

  return {
    sshDir,
    sshDirExists,
    sshDirModeOctal,
    sshDirPermissionsSafe,
    agentAvailable: agentCheck.available,
    agentLoadedCount: agentCheck.count,
    publicKeys,
    recommendedPublicKey: bestKey?.publicKeyPath,
    onboardingCommands
  };
}

/**
 * G6: Generates a dedicated non-passphrase Ed25519 SSH keypair (`~/.ssh/id_ed25519_fleetops`)
 * without ever overwriting an existing keypair, returning ONLY the `.pub` public key text.
 */
export async function generateFleetOpsSshKey(comment?: string): Promise<{
  ok: boolean;
  created: boolean;
  keyName: string;
  publicKeyPath: string;
  privateKeyPath: string;
  publicKeyText?: string;
  error?: string;
}> {
  const sshDir = getSshDir();
  fs.mkdirSync(sshDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(sshDir, 0o700);
  } catch {
    // Best effort on non-POSIX filesystems
  }

  const keyName = "id_ed25519_fleetops";
  const privPath = path.join(sshDir, keyName);
  const pubPath = `${privPath}.pub`;

  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    const pubText = fs.readFileSync(pubPath, "utf8").trim();
    return {
      ok: true,
      created: false,
      keyName,
      publicKeyPath: pubPath,
      privateKeyPath: privPath,
      publicKeyText: pubText
    };
  }

  const safeComment =
    (comment?.trim() || `fleet-ops@${os.hostname()}`).replace(/[\r\n"']/g, "").slice(0, 64);

  const keygenRes = await new Promise<{ ok: boolean; stderr: string }>((resolve) => {
    const child = spawn(
      "ssh-keygen",
      ["-t", "ed25519", "-a", "64", "-N", "", "-C", safeComment, "-f", privPath],
      { stdio: ["ignore", "pipe", "pipe"] }
    );
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      resolve({ ok: false, stderr: "ssh-keygen timed out" });
    }, 10_000);
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString("utf8");
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({ ok: false, stderr: err.message });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ ok: code === 0, stderr });
    });
  });

  if (!keygenRes.ok || !fs.existsSync(pubPath)) {
    return {
      ok: false,
      created: false,
      keyName,
      publicKeyPath: pubPath,
      privateKeyPath: privPath,
      error: keygenRes.stderr.trim() || "Failed to generate Ed25519 SSH key."
    };
  }

  const pubText = fs.readFileSync(pubPath, "utf8").trim();
  return {
    ok: true,
    created: true,
    keyName,
    publicKeyPath: pubPath,
    privateKeyPath: privPath,
    publicKeyText: pubText
  };
}

/**
 * G6: Runs an isolated verbose SSH handshake (`ssh -v`) and classifies root causes of connection failures.
 */
export async function diagnoseHostSshConnection(
  host: FleetHost
): Promise<SshConnectionDiagnosis> {
  const sshBin = process.env.FLEET_OPS_SSH_BIN ?? "ssh";
  const { destination, baseArgs } = buildSshArgs(host, 6, {
    enableMux: false,
    sshBinary: sshBin
  });

  const args = ["-v", ...baseArgs, "-n", "--", destination, "echo FLEETOPS_DOCTOR_OK"];

  const run = await new Promise<{
    ok: boolean;
    code: number | null;
    stdout: string;
    stderr: string;
    timedOut: boolean;
  }>((resolve) => {
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const child = spawn(sshBin, args, { stdio: ["ignore", "pipe", "pipe"] });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
    }, 10_000);

    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      if (stderr.length < 24_000) stderr += d.toString("utf8");
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({ ok: false, code: null, stdout, stderr: err.message, timedOut });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({
        ok: !timedOut && code === 0 && stdout.includes("FLEETOPS_DOCTOR_OK"),
        code,
        stdout,
        stderr,
        timedOut
      });
    });
  });

  const user = host.user || "root";
  const port = host.port || 22;
  const portFlag = port !== 22 ? ` -p ${port}` : "";

  // Extract concise diagnostic lines from ssh -v output
  const relevantLines = run.stderr
    .split(/\r?\n/)
    .filter(
      (l) =>
        !l.startsWith("debug1: Local version") &&
        !l.startsWith("debug1: kex:") &&
        !l.startsWith("debug1: SSH2_MSG_") &&
        !l.startsWith("debug1: expecting ") &&
        !l.startsWith("debug1: pledge:") &&
        l.trim().length > 0
    )
    .slice(-18)
    .join("\n");

  if (run.ok) {
    return {
      hostId: host.id,
      hostname: host.hostname,
      port,
      user: host.user,
      ok: true,
      category: "ok",
      summary: `SSH public-key authentication to ${host.hostname}:${port} succeeded.`,
      suggestedFixes: [],
      diagnosticExcerpt: relevantLines || "FLEETOPS_DOCTOR_OK"
    };
  }

  const lower = run.stderr.toLowerCase();

  if (lower.includes("unprotected private key file") || lower.includes("bad permissions")) {
    const keyRef = host.identityFile || "~/.ssh/id_*";
    return {
      hostId: host.id,
      hostname: host.hostname,
      port,
      user: host.user,
      ok: false,
      category: "bad_key_permissions",
      summary: "OpenSSH rejected the local private key because its file permissions are too open.",
      suggestedFixes: [
        `Tighten permissions on your local SSH directory and key: chmod 700 ~/.ssh && chmod 600 ${keyRef}`
      ],
      diagnosticExcerpt: relevantLines
    };
  }

  if (lower.includes("remote host identification has changed") || lower.includes("host key verification failed")) {
    return {
      hostId: host.id,
      hostname: host.hostname,
      port,
      user: host.user,
      ok: false,
      category: "host_key_mismatch",
      summary: "Remote server host key does not match ~/.ssh/known_hosts (server reinstalled or MITM).",
      suggestedFixes: [
        `Verify the server was legitimately rebuilt, then clear the stale key: ssh-keygen -R "${port !== 22 ? `[${host.hostname}]:${port}` : host.hostname}"`
      ],
      diagnosticExcerpt: relevantLines
    };
  }

  if (lower.includes("permission denied (publickey") || lower.includes("no more authentication methods")) {
    return {
      hostId: host.id,
      hostname: host.hostname,
      port,
      user: host.user,
      ok: false,
      category: "auth_publickey",
      summary: `Server ${host.hostname} is reachable, but public-key authentication failed for user "${user}".`,
      suggestedFixes: [
        `Install your local public key onto the server in a terminal: ssh-copy-id${portFlag} ${user}@${host.hostname}`,
        `Ensure remote ~/.ssh is mode 700, ~/.ssh/authorized_keys is mode 600, and PubkeyAuthentication yes is enabled in /etc/ssh/sshd_config.`
      ],
      diagnosticExcerpt: relevantLines
    };
  }

  if (lower.includes("connection refused")) {
    return {
      hostId: host.id,
      hostname: host.hostname,
      port,
      user: host.user,
      ok: false,
      category: "connection_refused",
      summary: `TCP connection to ${host.hostname}:${port} was actively refused.`,
      suggestedFixes: [
        `Confirm the SSH daemon (sshd) is running and listening on port ${port}.`,
        `Check if the server uses a custom non-22 SSH port and update the host configuration.`
      ],
      diagnosticExcerpt: relevantLines
    };
  }

  if (
    lower.includes("could not resolve hostname") ||
    lower.includes("nodename nor servname") ||
    lower.includes("name or service not known")
  ) {
    return {
      hostId: host.id,
      hostname: host.hostname,
      port,
      user: host.user,
      ok: false,
      category: "dns_failed",
      summary: `DNS lookup failed for hostname "${host.hostname}".`,
      suggestedFixes: [
        `Verify the hostname spelling or configure a direct IPv4/IPv6 address for "${host.id}".`
      ],
      diagnosticExcerpt: relevantLines
    };
  }

  if (
    run.timedOut ||
    lower.includes("timed out") ||
    lower.includes("no route to host") ||
    lower.includes("network is unreachable")
  ) {
    return {
      hostId: host.id,
      hostname: host.hostname,
      port,
      user: host.user,
      ok: false,
      category: "timeout_firewall",
      summary: `Connection to ${host.hostname}:${port} timed out without a response.`,
      suggestedFixes: [
        `Check cloud provider Security Group / firewall (UFW/iptables) rules allowing TCP port ${port} from your IP.`,
        `Verify the instance is powered on and whether a Bastion / JumpHost (-J) is required.`
      ],
      diagnosticExcerpt: relevantLines
    };
  }

  return {
    hostId: host.id,
    hostname: host.hostname,
    port,
    user: host.user,
    ok: false,
    category: "unknown_error",
    summary: `SSH connection failed (exit code ${run.code ?? "unknown"}).`,
    suggestedFixes: [
      `Review the verbose SSH diagnostic log below and test interactively with: ssh -v${portFlag} ${user}@${host.hostname}`
    ],
    diagnosticExcerpt: relevantLines
  };
}
