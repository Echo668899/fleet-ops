import { spawn, type ChildProcess } from "node:child_process";
import net from "node:net";
import type { FleetHost } from "./inventory.js";
import { buildSshArgs } from "./ssh.js";

export interface ManagedTunnel {
  id: string;
  hostId: string;
  localHost: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  label: string;
  pid: number | null;
  startedAt: string;
  expiresAt: string;
  status: "active" | "exited";
  lastError?: string;
}

interface TunnelRecord {
  info: ManagedTunnel;
  proc: ChildProcess;
  expiryTimer: NodeJS.Timeout;
}

function checkLocalPortFree(port: number, host = "127.0.0.1"): Promise<boolean> {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once("error", () => resolve(false));
    srv.once("listening", () => {
      srv.close(() => resolve(true));
    });
    srv.listen(port, host);
  });
}

function probeLocalTcpOpen(port: number, host = "127.0.0.1", timeoutMs = 400): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true));
    socket.once("timeout", () => finish(false));
    socket.once("error", () => finish(false));
  });
}

export class TunnelManager {
  private readonly tunnels = new Map<string, TunnelRecord>();

  constructor() {
    const cleanup = () => this.closeAll();
    process.once("exit", cleanup);
    process.once("SIGINT", cleanup);
    process.once("SIGTERM", cleanup);
  }

  public list(): ManagedTunnel[] {
    return Array.from(this.tunnels.values())
      .map((r) => ({ ...r.info }))
      .sort((a, b) => a.localPort - b.localPort);
  }

  public async create(opts: {
    host: FleetHost;
    localPort: number;
    remoteHost?: string;
    remotePort: number;
    label?: string;
    ttlMinutes?: number;
  }): Promise<ManagedTunnel> {
    const { host, localPort, remotePort } = opts;
    const remoteHost = (opts.remoteHost?.trim() || "127.0.0.1").replace(/\s+/g, "");
    if (localPort < 1024 || localPort > 65535) {
      throw new Error("localPort must be an unprivileged port between 1024 and 65535.");
    }
    if (remotePort < 1 || remotePort > 65535) {
      throw new Error("remotePort must be between 1 and 65535.");
    }

    for (const [id, existing] of this.tunnels.entries()) {
      if (existing.info.status === "exited") {
        this.tunnels.delete(id);
      } else if (existing.info.localPort === localPort) {
        throw new Error(
          `Local port 127.0.0.1:${localPort} is already used by tunnel "${id}" (${existing.info.hostId}).`
        );
      }
    }

    const free = await checkLocalPortFree(localPort, "127.0.0.1");
    if (!free) {
      throw new Error(`Local port 127.0.0.1:${localPort} is already in use on this machine.`);
    }

    const sshBin = process.env.FLEET_OPS_SSH_BIN ?? "ssh";
    // Disable ControlMaster sharing for dedicated -N port-forward processes so their lifecycle is independent
    const { destination, baseArgs } = buildSshArgs(host, 8, {
      enableMux: false,
      sshBinary: sshBin
    });

    const forwardSpec = `127.0.0.1:${localPort}:${remoteHost}:${remotePort}`;
    const args = [
      ...baseArgs,
      "-N",
      "-o",
      "ExitOnForwardFailure=yes",
      "-L",
      forwardSpec,
      "--",
      destination
    ];

    const id = `tun-${host.id}-${localPort}`;
    const ttlMinutes = Math.max(1, Math.min(720, opts.ttlMinutes ?? 60));
    const startedAt = new Date();
    const expiresAt = new Date(startedAt.getTime() + ttlMinutes * 60_000);

    const proc = spawn(sshBin, args, { stdio: ["ignore", "ignore", "pipe"] });
    let stderrText = "";
    proc.stderr?.on("data", (chunk: Buffer) => {
      if (stderrText.length < 4096) stderrText += chunk.toString("utf8");
    });

    const info: ManagedTunnel = {
      id,
      hostId: host.id,
      localHost: "127.0.0.1",
      localPort,
      remoteHost,
      remotePort,
      label: opts.label?.trim() || `${host.id}:${remotePort}`,
      pid: proc.pid ?? null,
      startedAt: startedAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
      status: "active"
    };

    const expiryTimer = setTimeout(() => {
      this.close(id);
    }, ttlMinutes * 60_000);
    expiryTimer.unref();

    let earlyExitCode: number | null = null;
    let earlyError: string | undefined;
    proc.once("error", (err) => {
      earlyError = err.message;
      info.status = "exited";
      info.lastError = err.message;
      clearTimeout(expiryTimer);
    });
    proc.once("close", (code) => {
      earlyExitCode = code;
      info.status = "exited";
      if (stderrText.trim()) info.lastError = stderrText.trim();
      clearTimeout(expiryTimer);
    });

    this.tunnels.set(id, { info, proc, expiryTimer });

    // Wait until either local TCP listener binds or SSH exits with error (up to 6s)
    const isMockSsh = sshBin !== "ssh" && !sshBin.endsWith("/ssh");
    const deadline = Date.now() + (isMockSsh ? 600 : 6000);
    while (Date.now() < deadline) {
      if (earlyError || earlyExitCode !== null) {
        this.tunnels.delete(id);
        throw new Error(
          `SSH tunnel failed to start: ${(stderrText || earlyError || `exit code ${earlyExitCode}`).trim()}`
        );
      }
      if (await probeLocalTcpOpen(localPort, "127.0.0.1", 250)) {
        return { ...info };
      }
      await new Promise((r) => setTimeout(r, 150));
    }

    if (info.status === "exited") {
      this.tunnels.delete(id);
      throw new Error(`SSH tunnel exited unexpectedly: ${info.lastError ?? "unknown error"}`);
    }

    return { ...info };
  }

  public close(id: string): boolean {
    const rec = this.tunnels.get(id);
    if (!rec) return false;
    clearTimeout(rec.expiryTimer);
    rec.info.status = "exited";
    try {
      rec.proc.kill("SIGTERM");
      setTimeout(() => {
        try {
          rec.proc.kill("SIGKILL");
        } catch {}
      }, 1000).unref();
    } catch {}
    this.tunnels.delete(id);
    return true;
  }

  public closeAll(): number {
    const ids = Array.from(this.tunnels.keys());
    for (const id of ids) {
      this.close(id);
    }
    return ids.length;
  }
}
