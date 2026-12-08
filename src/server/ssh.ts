import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { FleetHost } from "./inventory.js";

export interface SshExecResult {
  hostId: string;
  hostname: string;
  ok: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  timedOut: boolean;
}

export interface HostTelemetry {
  hostId: string;
  hostname: string;
  reachable: boolean;
  latencyMs: number;
  checkedAt: string;
  error?: string;
  remoteHostname?: string;
  osPrettyName?: string;
  kernel?: string;
  arch?: string;
  libc?: string;
  initSystem?: string;
  uptimeSeconds?: number;
  uptimeHuman?: string;
  cpuCores?: number;
  cpuPercent?: number;
  load1?: number;
  load5?: number;
  load15?: number;
  memTotalMb?: number;
  memUsedMb?: number;
  memPercent?: number;
  diskTotalGb?: number;
  diskUsedGb?: number;
  diskPercent?: number;
  runningContainers?: number | null;
  failedUnits?: number | null;
}

const MAX_OUTPUT_BYTES = 128 * 1024; // 128 KiB per stream per host to avoid flooding context

/**
 * Builds safe OpenSSH CLI arguments without shell interpolation.
 */
export function buildSshArgs(
  host: FleetHost,
  connectTimeoutSec = 8
): { destination: string; baseArgs: string[] } {
  const baseArgs: string[] = [
    "-o",
    "BatchMode=yes",
    "-o",
    `ConnectTimeout=${Math.max(2, Math.min(60, connectTimeoutSec))}`,
    "-o",
    "StrictHostKeyChecking=accept-new",
    "-o",
    "ServerAliveInterval=15",
    "-o",
    "ServerAliveCountMax=2"
  ];

  // If the host came solely from ~/.ssh/config with no overrides, pass its alias directly
  // so OpenSSH applies every directive in ~/.ssh/config (ProxyJump, IdentityAgent, ControlMaster, etc.).
  const useAliasDestination = host.source === "ssh_config";

  if (!useAliasDestination) {
    if (host.port && host.port !== 22) {
      baseArgs.push("-p", String(host.port));
    }
    if (host.user) {
      baseArgs.push("-l", host.user);
    }
    if (host.identityFile) {
      baseArgs.push("-i", host.identityFile);
    }
    if (host.jumpHost) {
      baseArgs.push("-J", host.jumpHost);
    }
  } else {
    // For merged entries, only pass explicit overrides that differ from ~/.ssh/config
    if (host.identityFile) {
      baseArgs.push("-i", host.identityFile);
    }
  }

  const destination = host.source === "inventory" ? host.hostname : host.id;
  return { destination, baseArgs };
}

export function buildScpSftpArgs(
  host: FleetHost,
  portFlag: "-P" | "-P",
  connectTimeoutSec = 10
): { destination: string; baseArgs: string[] } {
  const baseArgs: string[] = [
    "-o",
    "BatchMode=yes",
    "-o",
    `ConnectTimeout=${Math.max(2, Math.min(60, connectTimeoutSec))}`,
    "-o",
    "StrictHostKeyChecking=accept-new"
  ];

  const useAlias = host.source !== "inventory";
  if (!useAlias) {
    if (host.port && host.port !== 22) {
      baseArgs.push(portFlag, String(host.port));
    }
    if (host.identityFile) {
      baseArgs.push("-i", host.identityFile);
    }
    if (host.jumpHost) {
      baseArgs.push("-J", host.jumpHost);
    }
  }

  const targetHost = useAlias ? host.id : host.hostname;
  const destination = !useAlias && host.user ? `${host.user}@${targetHost}` : targetHost;
  return { destination, baseArgs };
}

/**
 * Executes a shell command on a single remote Linux host over OpenSSH.
 */
export async function execOnHost(
  host: FleetHost,
  remoteCommand: string,
  options?: {
    timeoutMs?: number;
    connectTimeoutSec?: number;
    stdinData?: Buffer | string;
    sshBinary?: string;
  }
): Promise<SshExecResult> {
  const timeoutMs = options?.timeoutMs ?? 25_000;
  const connectTimeoutSec = options?.connectTimeoutSec ?? 8;
  const sshBin = options?.sshBinary ?? process.env.FLEET_OPS_SSH_BIN ?? "ssh";

  const { destination, baseArgs } = buildSshArgs(host, connectTimeoutSec);
  const args = [
    ...baseArgs,
    ...(options?.stdinData !== undefined ? [] : ["-n"]),
    "--",
    destination,
    remoteCommand
  ];

  const started = Date.now();

  return new Promise<SshExecResult>((resolve) => {
    let stdoutBuf = Buffer.alloc(0);
    let stderrBuf = Buffer.alloc(0);
    let stdoutTruncated = false;
    let stderrTruncated = false;
    let timedOut = false;
    let settled = false;

    const child = spawn(sshBin, args, {
      stdio: ["pipe", "pipe", "pipe"]
    });

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
      setTimeout(() => child.kill("SIGKILL"), 1500).unref();
    }, timeoutMs);

    child.stdout.on("data", (chunk: Buffer) => {
      if (stdoutBuf.length < MAX_OUTPUT_BYTES) {
        const remaining = MAX_OUTPUT_BYTES - stdoutBuf.length;
        stdoutBuf = Buffer.concat([stdoutBuf, chunk.subarray(0, remaining)]);
        if (chunk.length > remaining) stdoutTruncated = true;
      } else {
        stdoutTruncated = true;
      }
    });

    child.stderr.on("data", (chunk: Buffer) => {
      if (stderrBuf.length < MAX_OUTPUT_BYTES) {
        const remaining = MAX_OUTPUT_BYTES - stderrBuf.length;
        stderrBuf = Buffer.concat([stderrBuf, chunk.subarray(0, remaining)]);
        if (chunk.length > remaining) stderrTruncated = true;
      } else {
        stderrTruncated = true;
      }
    });

    if (options?.stdinData !== undefined) {
      child.stdin.on("error", () => {});
      child.stdin.end(options.stdinData);
    } else {
      child.stdin.end();
    }

    const finish = (exitCode: number | null, errMessage?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      let stdout = stdoutBuf.toString("utf8");
      let stderr = stderrBuf.toString("utf8");
      if (stdoutTruncated) stdout += "\n...[stdout truncated at 128 KiB]";
      if (stderrTruncated) stderr += "\n...[stderr truncated at 128 KiB]";
      if (errMessage) stderr = stderr ? `${stderr}\n${errMessage}` : errMessage;
      if (timedOut) {
        stderr = stderr
          ? `${stderr}\nSSH command timed out after ${timeoutMs}ms.`
          : `SSH command timed out after ${timeoutMs}ms.`;
      }

      resolve({
        hostId: host.id,
        hostname: host.hostname,
        ok: !timedOut && exitCode === 0,
        exitCode,
        stdout,
        stderr,
        durationMs: Date.now() - started,
        timedOut
      });
    };

    child.on("error", (err) => finish(null, err.message));
    child.on("close", (code) => finish(code));
  });
}

/**
 * Runs an async task across multiple hosts with bounded concurrency.
 */
export async function runAcrossHosts<T>(
  hosts: FleetHost[],
  concurrency: number,
  worker: (host: FleetHost) => Promise<T>
): Promise<T[]> {
  const results = new Array<T>(hosts.length);
  let cursor = 0;
  const poolSize = Math.max(1, Math.min(concurrency, hosts.length || 1));

  const runners = Array.from({ length: poolSize }, async () => {
    while (true) {
      const index = cursor++;
      if (index >= hosts.length) break;
      results[index] = await worker(hosts[index]);
    }
  });

  await Promise.all(runners);
  return results;
}

/**
 * 100% POSIX /bin/sh telemetry script compatible with glibc Linux, Alpine (musl/BusyBox),
 * OpenWrt routers, Synology/QNAP NAS, and minimal containers.
 */
export const POSIX_TELEMETRY_SCRIPT = `LC_ALL=C
echo "HOSTNAME=$(hostname 2>/dev/null || uname -n)"
echo "UNAME=$(uname -srm 2>/dev/null)"
OS_NAME=""
if [ -r /etc/os-release ]; then
  OS_NAME=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | head -n 1 | tr -d '"')
fi
if [ -z "$OS_NAME" ] && [ -r /etc/alpine-release ]; then
  OS_NAME="Alpine Linux $(cat /etc/alpine-release)"
fi
if [ -z "$OS_NAME" ]; then
  OS_NAME=$(uname -s 2>/dev/null)
fi
echo "OS=$OS_NAME"
if ldd --version 2>&1 | grep -qi musl || ls /lib/ld-musl-* >/dev/null 2>&1; then
  echo "LIBC=musl"
elif ldd --version 2>&1 | grep -qi 'glibc\\|gnu libc'; then
  echo "LIBC=glibc"
else
  echo "LIBC=unknown"
fi
if [ -d /run/systemd/system ]; then
  echo "INIT=systemd"
elif [ -f /sbin/openrc-run ] || command -v rc-status >/dev/null 2>&1; then
  echo "INIT=openrc"
elif [ -f /sbin/procd ]; then
  echo "INIT=procd"
elif [ -f /.dockerenv ] || grep -qa 'docker\\|lxc\\|kubepods\\|containerd' /proc/1/cgroup 2>/dev/null; then
  echo "INIT=container"
else
  echo "INIT=sysvinit"
fi
if [ -r /proc/uptime ]; then
  echo "UPTIME=$(awk '{print $1}' /proc/uptime)"
fi
if [ -r /proc/loadavg ]; then
  echo "LOAD=$(awk '{print $1,$2,$3}' /proc/loadavg)"
fi
CORES=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1)
echo "CORES=$CORES"
if [ -r /proc/stat ]; then
  S1=$(awk '/^cpu /{print $2+$3+$4+$6+$7+$8, $5+$6}' /proc/stat)
  sleep 0.15 2>/dev/null || sleep 1
  S2=$(awk '/^cpu /{print $2+$3+$4+$6+$7+$8, $5+$6}' /proc/stat)
  echo "CPUSTAT=$S1 $S2"
fi
if [ -r /proc/meminfo ]; then
  MEM=$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^MemFree:/{f=$2} /^Buffers:/{b=$2} /^Cached:/{c=$2} END{if(a=="") a=f+b+c; printf "%d %d", t, a}' /proc/meminfo)
  echo "MEM_KB=$MEM"
fi
DISK=$(df -Pk / 2>/dev/null | awk 'NR==2{print $2,$3,$4}')
echo "DISK_KB=$DISK"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  FAILED=$(systemctl --failed --no-legend --no-pager 2>/dev/null | grep -c '\\.service' || true)
  echo "FAILED_UNITS=$FAILED"
fi
if command -v docker >/dev/null 2>&1; then
  CT=$(docker ps -q 2>/dev/null | wc -l | tr -d ' ')
  echo "CONTAINERS=$CT"
elif command -v podman >/dev/null 2>&1; then
  CT=$(podman ps -q 2>/dev/null | wc -l | tr -d ' ')
  echo "CONTAINERS=$CT"
fi
`;

export function formatUptimeHuman(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "unknown";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export function parseTelemetryOutput(
  host: FleetHost,
  res: SshExecResult
): HostTelemetry {
  const checkedAt = new Date().toISOString();
  if (!res.ok) {
    return {
      hostId: host.id,
      hostname: host.hostname,
      reachable: false,
      latencyMs: res.durationMs,
      checkedAt,
      error: (res.stderr || `SSH exited with code ${res.exitCode ?? "unknown"}`).trim()
    };
  }

  const kv = new Map<string, string>();
  for (const line of res.stdout.split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      kv.set(line.slice(0, idx).trim(), line.slice(idx + 1).trim());
    }
  }

  const unameParts = (kv.get("UNAME") ?? "").split(/\s+/).filter(Boolean);
  const kernel = unameParts[1] ?? unameParts[0] ?? undefined;
  const arch = unameParts[2] ?? undefined;

  const uptimeSec = Number.parseFloat(kv.get("UPTIME") ?? "");
  const loadParts = (kv.get("LOAD") ?? "").split(/\s+/).map(Number);
  const cores = Number.parseInt(kv.get("CORES") ?? "1", 10) || 1;

  let cpuPercent: number | undefined;
  const cpuStatParts = (kv.get("CPUSTAT") ?? "").split(/\s+/).map(Number);
  if (cpuStatParts.length === 4 && cpuStatParts.every(Number.isFinite)) {
    const [busy1, idle1, busy2, idle2] = cpuStatParts;
    const dBusy = Math.max(0, busy2 - busy1);
    const dTotal = dBusy + Math.max(0, idle2 - idle1);
    if (dTotal > 0) {
      cpuPercent = Math.round((dBusy / dTotal) * 1000) / 10;
    }
  }

  let memTotalMb: number | undefined;
  let memUsedMb: number | undefined;
  let memPercent: number | undefined;
  const memParts = (kv.get("MEM_KB") ?? "").split(/\s+/).map(Number);
  if (memParts.length >= 2 && memParts[0] > 0) {
    const totalKb = memParts[0];
    const availKb = Math.min(totalKb, Math.max(0, memParts[1]));
    const usedKb = totalKb - availKb;
    memTotalMb = Math.round(totalKb / 1024);
    memUsedMb = Math.round(usedKb / 1024);
    memPercent = Math.round((usedKb / totalKb) * 1000) / 10;
  }

  let diskTotalGb: number | undefined;
  let diskUsedGb: number | undefined;
  let diskPercent: number | undefined;
  const diskParts = (kv.get("DISK_KB") ?? "").split(/\s+/).map(Number);
  if (diskParts.length >= 2 && diskParts[0] > 0) {
    const totalKb = diskParts[0];
    const usedKb = diskParts[1];
    diskTotalGb = Math.round((totalKb / 1048576) * 10) / 10;
    diskUsedGb = Math.round((usedKb / 1048576) * 10) / 10;
    diskPercent = Math.round((usedKb / totalKb) * 1000) / 10;
  }

  const failedUnits = kv.has("FAILED_UNITS")
    ? Number.parseInt(kv.get("FAILED_UNITS")!, 10) || 0
    : null;
  const runningContainers = kv.has("CONTAINERS")
    ? Number.parseInt(kv.get("CONTAINERS")!, 10) || 0
    : null;

  return {
    hostId: host.id,
    hostname: host.hostname,
    reachable: true,
    latencyMs: res.durationMs,
    checkedAt,
    remoteHostname: kv.get("HOSTNAME") || host.id,
    osPrettyName: kv.get("OS") || "Linux",
    kernel,
    arch,
    libc: kv.get("LIBC") || "unknown",
    initSystem: kv.get("INIT") || "unknown",
    uptimeSeconds: Number.isFinite(uptimeSec) ? Math.round(uptimeSec) : undefined,
    uptimeHuman: Number.isFinite(uptimeSec) ? formatUptimeHuman(uptimeSec) : undefined,
    cpuCores: cores,
    cpuPercent,
    load1: Number.isFinite(loadParts[0]) ? loadParts[0] : undefined,
    load5: Number.isFinite(loadParts[1]) ? loadParts[1] : undefined,
    load15: Number.isFinite(loadParts[2]) ? loadParts[2] : undefined,
    memTotalMb,
    memUsedMb,
    memPercent,
    diskTotalGb,
    diskUsedGb,
    diskPercent,
    runningContainers,
    failedUnits
  };
}

export async function probeHostTelemetry(
  host: FleetHost,
  options?: { timeoutMs?: number; connectTimeoutSec?: number; sshBinary?: string }
): Promise<HostTelemetry> {
  const res = await execOnHost(host, POSIX_TELEMETRY_SCRIPT, {
    timeoutMs: options?.timeoutMs ?? 12_000,
    connectTimeoutSec: options?.connectTimeoutSec ?? 6,
    sshBinary: options?.sshBinary
  });
  return parseTelemetryOutput(host, res);
}

/**
 * Safely single-quotes a POSIX shell string for remote file streaming commands.
 */
export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * Reads a text file from a remote host with maxBytes cap over agentless SSH stream.
 */
export async function readRemoteFile(
  host: FleetHost,
  remotePath: string,
  maxBytes = 65_536
): Promise<SshExecResult> {
  const capped = Math.max(512, Math.min(262_144, maxBytes));
  const cmd = `head -c ${capped} -- ${shellQuote(remotePath)}`;
  return execOnHost(host, cmd, { timeoutMs: 15_000 });
}

/**
 * Writes text content atomically (or with optional .bak backup) to a remote host over SSH stdin stream.
 */
export async function writeRemoteFile(
  host: FleetHost,
  remotePath: string,
  content: string,
  createBackup = true
): Promise<SshExecResult> {
  const quoted = shellQuote(remotePath);
  const backupSnippet = createBackup
    ? `if [ -f ${quoted} ]; then cp -p ${quoted} ${shellQuote(`${remotePath}.fleetops.bak`)}; fi && `
    : "";
  const cmd = `${backupSnippet}cat > ${quoted}`;
  return execOnHost(host, cmd, {
    timeoutMs: 20_000,
    stdinData: Buffer.from(content, "utf8")
  });
}

/**
 * Transfers a binary or large file via native `scp` (uses SFTP protocol by default in OpenSSH 9+).
 */
export async function transferFileScp(
  host: FleetHost,
  direction: "upload" | "download",
  localPath: string,
  remotePath: string,
  timeoutMs = 60_000
): Promise<SshExecResult> {
  const scpBin = process.env.FLEET_OPS_SCP_BIN ?? "scp";
  const { destination, baseArgs } = buildScpSftpArgs(host, "-P", 10);

  if (direction === "download") {
    fs.mkdirSync(path.dirname(localPath), { recursive: true });
  }

  const remoteSpec = `${destination}:${remotePath}`;
  const args =
    direction === "upload"
      ? [...baseArgs, "--", localPath, remoteSpec]
      : [...baseArgs, "--", remoteSpec, localPath];

  const started = Date.now();
  return new Promise<SshExecResult>((resolve) => {
    let stdout = "";
    let stderr = "";
    let timedOut = false;

    const child = spawn(scpBin, args, { stdio: ["ignore", "pipe", "pipe"] });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
    }, timeoutMs);

    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString("utf8");
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({
        hostId: host.id,
        hostname: host.hostname,
        ok: false,
        exitCode: null,
        stdout,
        stderr: err.message,
        durationMs: Date.now() - started,
        timedOut
      });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({
        hostId: host.id,
        hostname: host.hostname,
        ok: !timedOut && code === 0,
        exitCode: code,
        stdout,
        stderr: timedOut ? `${stderr}\nTransfer timed out.` : stderr,
        durationMs: Date.now() - started,
        timedOut
      });
    });
  });
}
