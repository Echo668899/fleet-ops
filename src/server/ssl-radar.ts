import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import tls from "node:tls";
import type { FleetHost } from "./inventory.js";
import { execOnHost, shellQuote } from "./ssh.js";

export interface MonitoredSslEndpoint {
  id: string;
  domain: string;
  port: number;
  path: string;
  viaHostId?: string;
  source: "manual" | "discovered";
  addedAt: string;
}

export interface SslProbeResult {
  id: string;
  domain: string;
  port: number;
  path: string;
  viaHostId?: string;
  checkedAt: string;
  ok: boolean;
  httpStatus: number | null;
  latencyMs: number;
  issuer?: string;
  subject?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining: number | null;
  level: "healthy" | "warning" | "critical" | "error";
  error?: string;
}

const DOMAIN_REGEX = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

export function normalizeDomainInput(raw: string): {
  domain: string;
  port: number;
  path: string;
} | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  try {
    const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const u = new URL(withProto);
    const domain = u.hostname.toLowerCase();
    if (!DOMAIN_REGEX.test(domain)) return null;
    const port = u.port ? Number.parseInt(u.port, 10) : 443;
    if (!Number.isFinite(port) || port < 1 || port > 65535) return null;
    return {
      domain,
      port,
      path: u.pathname || "/"
    };
  } catch {
    return null;
  }
}

export class SslRadarManager {
  private readonly filePath: string;

  constructor(dataDir: string) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.filePath = path.join(dataDir, "ssl-endpoints.json");
  }

  private readStore(): Record<string, MonitoredSslEndpoint> {
    if (!fs.existsSync(this.filePath)) return {};
    try {
      const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch {
      return {};
    }
  }

  private writeStore(store: Record<string, MonitoredSslEndpoint>): void {
    const tmp = `${this.filePath}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(store, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, this.filePath);
  }

  public listEndpoints(): MonitoredSslEndpoint[] {
    return Object.values(this.readStore()).sort((a, b) => a.domain.localeCompare(b.domain));
  }

  public addEndpoints(
    inputs: Array<{
      domainOrUrl: string;
      viaHostId?: string;
      source?: "manual" | "discovered";
    }>
  ): MonitoredSslEndpoint[] {
    const store = this.readStore();
    const added: MonitoredSslEndpoint[] = [];

    for (const item of inputs) {
      const parsed = normalizeDomainInput(item.domainOrUrl);
      if (!parsed) continue;
      const id = `${parsed.domain}:${parsed.port}`;
      const record: MonitoredSslEndpoint = {
        id,
        domain: parsed.domain,
        port: parsed.port,
        path: parsed.path,
        viaHostId: item.viaHostId?.trim() || store[id]?.viaHostId,
        source: item.source ?? store[id]?.source ?? "manual",
        addedAt: store[id]?.addedAt ?? new Date().toISOString()
      };
      store[id] = record;
      added.push(record);
    }

    this.writeStore(store);
    return added;
  }

  public removeEndpoint(idOrDomain: string): boolean {
    const store = this.readStore();
    const key = idOrDomain.includes(":") ? idOrDomain : `${idOrDomain.toLowerCase()}:443`;
    if (!store[key] && !store[idOrDomain]) return false;
    delete store[key];
    delete store[idOrDomain];
    this.writeStore(store);
    return true;
  }
}

export const POSIX_DISCOVER_DOMAINS_SCRIPT = `LC_ALL=C
for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf /etc/nginx/nginx.conf /opt/1panel/apps/openresty/*/www/sites/*/index.conf /opt/1panel/apps/openresty/*/conf/conf.d/*.conf /opt/1panel/www/conf/*.conf /www/server/panel/vhost/nginx/*.conf; do
  [ -f "$f" ] || continue
  awk '/^[ \\t]*server_name[ \\t]+/ {
    sub(/#.*/, "");
    sub(/^[ \\t]*server_name[ \\t]+/, "");
    gsub(/;/, " ");
    for (i = 1; i <= NF; i++) print $i;
  }' "$f" 2>/dev/null
done
if [ -f /etc/caddy/Caddyfile ]; then
  awk '/^[a-zA-Z0-9.-]+(\\.[a-zA-Z]{2,})(:[0-9]+)?[ \\t]*\\{/ {
    gsub(/\\{/, "");
    print $1;
  }' /etc/caddy/Caddyfile 2>/dev/null
fi
`;

/**
 * G4: Auto-discovers hosted HTTPS domain names from remote Nginx / OpenResty / 1Panel / Caddy configs.
 */
export async function discoverDomainsFromHost(host: FleetHost): Promise<{
  hostId: string;
  ok: boolean;
  domains: string[];
  error?: string;
}> {
  const res = await execOnHost(host, POSIX_DISCOVER_DOMAINS_SCRIPT, {
    timeoutMs: 12_000,
    connectTimeoutSec: 6
  });

  if (!res.ok) {
    return {
      hostId: host.id,
      ok: false,
      domains: [],
      error: (res.stderr || `SSH exited with code ${res.exitCode ?? "unknown"}`).trim()
    };
  }

  const found = new Set<string>();
  for (const rawLine of res.stdout.split(/\r?\n/)) {
    const token = rawLine.trim().replace(/^https?:\/\//i, "").split(":")[0].toLowerCase();
    if (!token || token === "_" || token === "localhost" || token.startsWith("*.")) continue;
    if (/^\d+\.\d+\.\d+\.\d+$/.test(token)) continue;
    if (DOMAIN_REGEX.test(token)) {
      found.add(token);
    }
  }

  return {
    hostId: host.id,
    ok: true,
    domains: Array.from(found).sort()
  };
}

function classifySslLevel(
  daysRemaining: number | null,
  httpStatus: number | null
): SslProbeResult["level"] {
  if (daysRemaining === null) return "error";
  if (daysRemaining < 7) return "critical";
  if (daysRemaining < 14) return "warning";
  if (httpStatus !== null && httpStatus >= 500) return "warning";
  return "healthy";
}

/**
 * Probes TLS certificate + HTTPS status via a remote SSH host using `openssl` & `curl`.
 * Ideal when the local client is behind a proxy/sandbox or when verifying from server vantage.
 */
async function probeSslViaHost(
  host: FleetHost,
  endpoint: { id: string; domain: string; port: number; path: string },
  timeoutSec: number
): Promise<SslProbeResult> {
  const checkedAt = new Date().toISOString();
  const qDomain = shellQuote(endpoint.domain);
  const qConn = shellQuote(`${endpoint.domain}:${endpoint.port}`);
  const qUrl = shellQuote(`https://${endpoint.domain}:${endpoint.port}${endpoint.path}`);

  const script = [
    `LC_ALL=C`,
    `CERT=$(timeout ${timeoutSec} openssl s_client -servername ${qDomain} -connect ${qConn} </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates 2>/dev/null || openssl s_client -servername ${qDomain} -connect ${qConn} </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates 2>/dev/null)`,
    `echo "===CERT==="`,
    `echo "$CERT"`,
    `echo "===HTTP==="`,
    `if command -v curl >/dev/null 2>&1; then`,
    `  curl -skIL --max-time ${timeoutSec} -o /dev/null -w '%{http_code}|%{time_total}' ${qUrl} 2>/dev/null || echo "0|0"`,
    `else`,
    `  echo "0|0"`,
    `fi`
  ].join("\n");

  const started = Date.now();
  const res = await execOnHost(host, script, {
    timeoutMs: (timeoutSec + 6) * 1000,
    connectTimeoutSec: 6
  });

  if (!res.ok) {
    return {
      id: endpoint.id,
      domain: endpoint.domain,
      port: endpoint.port,
      path: endpoint.path,
      viaHostId: host.id,
      checkedAt,
      ok: false,
      httpStatus: null,
      latencyMs: Date.now() - started,
      daysRemaining: null,
      level: "error",
      error: (res.stderr || `SSH probe failed (exit ${res.exitCode})`).trim()
    };
  }

  const [, rest = ""] = res.stdout.split("===CERT===\n");
  const [certPart = "", httpPart = ""] = rest.split("===HTTP===\n");

  let subject = "";
  let issuer = "";
  let validFrom = "";
  let validTo = "";

  for (const line of certPart.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith("subject=")) subject = trimmed.slice(8).trim();
    else if (trimmed.startsWith("issuer=")) issuer = trimmed.slice(7).trim();
    else if (trimmed.startsWith("notBefore=")) validFrom = trimmed.slice(10).trim();
    else if (trimmed.startsWith("notAfter=")) validTo = trimmed.slice(9).trim();
  }

  if (!validTo) {
    return {
      id: endpoint.id,
      domain: endpoint.domain,
      port: endpoint.port,
      path: endpoint.path,
      viaHostId: host.id,
      checkedAt,
      ok: false,
      httpStatus: null,
      latencyMs: Date.now() - started,
      daysRemaining: null,
      level: "error",
      error: `Unable to retrieve TLS certificate for ${endpoint.domain}:${endpoint.port}`
    };
  }

  const expiryMs = Date.parse(validTo);
  const fromMs = Date.parse(validFrom);
  const daysRemaining = Number.isFinite(expiryMs)
    ? Math.floor((expiryMs - Date.now()) / 86_400_000)
    : null;

  const [codeStr = "0", timeStr = "0"] = httpPart.trim().split("|");
  const parsedCode = Number.parseInt(codeStr, 10) || 0;
  const httpStatus = parsedCode > 0 ? parsedCode : null;
  const curlLatencyMs = Math.round((Number.parseFloat(timeStr) || 0) * 1000);

  return {
    id: endpoint.id,
    domain: endpoint.domain,
    port: endpoint.port,
    path: endpoint.path,
    viaHostId: host.id,
    checkedAt,
    ok: daysRemaining !== null && daysRemaining >= 0,
    httpStatus,
    latencyMs: curlLatencyMs > 0 ? curlLatencyMs : res.durationMs,
    issuer: issuer || undefined,
    subject: subject || undefined,
    validFrom: Number.isFinite(fromMs) ? new Date(fromMs).toISOString() : validFrom || undefined,
    validTo: Number.isFinite(expiryMs) ? new Date(expiryMs).toISOString() : validTo,
    daysRemaining,
    level: classifySslLevel(daysRemaining, httpStatus)
  };
}

/**
 * Probes TLS certificate + HTTPS status directly from local Node.js runtime (`node:tls` + `node:https`).
 */
async function probeSslDirectLocal(
  endpoint: { id: string; domain: string; port: number; path: string },
  timeoutMs: number
): Promise<SslProbeResult> {
  const checkedAt = new Date().toISOString();
  const started = Date.now();

  const certInfo = await new Promise<{
    ok: boolean;
    issuer?: string;
    subject?: string;
    validFrom?: string;
    validTo?: string;
    error?: string;
  }>((resolve) => {
    let settled = false;
    const done = (val: {
      ok: boolean;
      issuer?: string;
      subject?: string;
      validFrom?: string;
      validTo?: string;
      error?: string;
    }) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };

    const socket = tls.connect(
      {
        host: endpoint.domain,
        port: endpoint.port,
        servername: endpoint.domain,
        rejectUnauthorized: false
      },
      () => {
        const cert = socket.getPeerCertificate();
        socket.end();
        if (!cert || !cert.valid_to) {
          done({ ok: false, error: "Peer did not present an X.509 certificate." });
          return;
        }
        const issuerParts = cert.issuer
          ? [cert.issuer.O, cert.issuer.CN].filter(Boolean).join(" / ")
          : undefined;
        const subjectParts = cert.subject
          ? [cert.subject.CN, cert.subject.O].filter(Boolean).join(" / ")
          : undefined;
        done({
          ok: true,
          issuer: issuerParts,
          subject: subjectParts,
          validFrom: cert.valid_from,
          validTo: cert.valid_to
        });
      }
    );

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      done({ ok: false, error: `TLS handshake timed out after ${timeoutMs}ms` });
    });
    socket.on("error", (err) => {
      done({ ok: false, error: err.message });
    });
  });

  if (!certInfo.ok || !certInfo.validTo) {
    return {
      id: endpoint.id,
      domain: endpoint.domain,
      port: endpoint.port,
      path: endpoint.path,
      checkedAt,
      ok: false,
      httpStatus: null,
      latencyMs: Date.now() - started,
      daysRemaining: null,
      level: "error",
      error: certInfo.error || "TLS probe failed"
    };
  }

  const httpStatus = await new Promise<number | null>((resolve) => {
    const req = https.request(
      {
        hostname: endpoint.domain,
        port: endpoint.port,
        path: endpoint.path,
        method: "HEAD",
        rejectUnauthorized: false,
        timeout: timeoutMs
      },
      (res) => {
        res.resume();
        resolve(res.statusCode ?? null);
      }
    );
    req.on("timeout", () => {
      req.destroy();
      resolve(null);
    });
    req.on("error", () => resolve(null));
    req.end();
  });

  const latencyMs = Date.now() - started;
  const expiryMs = Date.parse(certInfo.validTo);
  const fromMs = certInfo.validFrom ? Date.parse(certInfo.validFrom) : NaN;
  const daysRemaining = Number.isFinite(expiryMs)
    ? Math.floor((expiryMs - Date.now()) / 86_400_000)
    : null;

  return {
    id: endpoint.id,
    domain: endpoint.domain,
    port: endpoint.port,
    path: endpoint.path,
    checkedAt,
    ok: daysRemaining !== null && daysRemaining >= 0,
    httpStatus,
    latencyMs,
    issuer: certInfo.issuer,
    subject: certInfo.subject,
    validFrom: Number.isFinite(fromMs) ? new Date(fromMs).toISOString() : certInfo.validFrom,
    validTo: Number.isFinite(expiryMs) ? new Date(expiryMs).toISOString() : certInfo.validTo,
    daysRemaining,
    level: classifySslLevel(daysRemaining, httpStatus)
  };
}

/**
 * G4: Probes HTTPS certificate expiry, issuer, HTTP status, and latency (either via a FleetHost or direct).
 */
export async function probeSslEndpoint(
  input: { domain: string; port?: number; path?: string },
  options?: { viaHost?: FleetHost; fallbackHost?: FleetHost; timeoutMs?: number }
): Promise<SslProbeResult> {
  const port = input.port ?? 443;
  const p = input.path || "/";
  const endpoint = {
    id: `${input.domain.toLowerCase()}:${port}`,
    domain: input.domain.toLowerCase(),
    port,
    path: p
  };
  const timeoutMs = Math.max(2000, Math.min(20_000, options?.timeoutMs ?? 8_000));

  if (options?.viaHost) {
    return probeSslViaHost(options.viaHost, endpoint, Math.ceil(timeoutMs / 1000));
  }

  const direct = await probeSslDirectLocal(endpoint, timeoutMs);
  if (!direct.ok && options?.fallbackHost) {
    return probeSslViaHost(options.fallbackHost, endpoint, Math.ceil(timeoutMs / 1000));
  }
  return direct;
}
