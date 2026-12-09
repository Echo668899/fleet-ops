import { redactSecrets } from "../shared/redact.js";
import type { FleetHost } from "./inventory.js";
import { execOnHost, shellQuote } from "./ssh.js";

export interface ContainerItem {
  name: string;
  image: string;
  status: string;
  ports: string;
  cpuPercent?: string;
  memUsage?: string;
  composeProject?: string;
  composeService?: string;
}

export interface ServiceItem {
  name: string;
  state: string;
  subState: string;
  description: string;
  failed: boolean;
}

export interface ListeningPortItem {
  proto: string;
  localAddress: string;
  process: string;
}

export interface HostDeepInspection {
  hostId: string;
  checkedAt: string;
  ok: boolean;
  error?: string;
  containerRuntime: "docker" | "podman" | "none";
  containers: ContainerItem[];
  initSystem: string;
  services: ServiceItem[];
  listeningPorts: ListeningPortItem[];
}

export type LifecycleTargetType = "container" | "service";
export type LifecycleOperation = "restart" | "start" | "stop" | "reload";

export interface TargetLogsResult {
  hostId: string;
  targetType: LifecycleTargetType;
  targetName: string;
  ok: boolean;
  tailLines: number;
  hasRedactedSecrets: boolean;
  logs: string;
  error?: string;
}

export interface TargetLifecycleResult {
  hostId: string;
  targetType: LifecycleTargetType;
  targetName: string;
  operation: LifecycleOperation;
  ok: boolean;
  output: string;
  error?: string;
}

const SAFE_UNIT_NAME_RE = /^[A-Za-z0-9_.@-]{1,128}$/;
const PROTECTED_STOP_SERVICES = new Set([
  "ssh",
  "sshd",
  "ssh.service",
  "sshd.service",
  "networking",
  "networking.service",
  "systemd-networkd",
  "systemd-networkd.service",
  "networkmanager",
  "networkmanager.service"
]);

export const POSIX_DEEP_INSPECT_SCRIPT = `LC_ALL=C
echo "===SECTION:RUNTIME==="
RT="none"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  RT="docker"
elif command -v podman >/dev/null 2>&1; then
  RT="podman"
fi
echo "$RT"

echo "===SECTION:CONTAINERS==="
if [ "$RT" != "none" ]; then
  $RT ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.service"}}' 2>/dev/null | head -n 40
fi

echo "===SECTION:CONTAINER_STATS==="
if [ "$RT" != "none" ]; then
  $RT stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}' 2>/dev/null | head -n 40
fi

echo "===SECTION:SERVICES==="
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  echo "INIT=systemd"
  systemctl list-units --plain --type=service --state=failed --no-legend --no-pager 2>/dev/null | awk '{name=$1; act=$3; subst=$4; desc=""; for(i=5;i<=NF;i++) desc=desc (i==5?"":" ") $i; print name "|" act "|" subst "|" desc "|1"}' | head -n 20
  systemctl list-units --plain --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{name=$1; act=$3; subst=$4; desc=""; for(i=5;i<=NF;i++) desc=desc (i==5?"":" ") $i; print name "|" act "|" subst "|" desc "|0"}' | head -n 25
elif command -v rc-status >/dev/null 2>&1; then
  echo "INIT=openrc"
  rc-status -a 2>/dev/null | awk '/\\[/{gsub(/\\[|\\]/,""); svc=$1; st=$NF; fail=(st=="crashed"||st=="stopped"?(st=="crashed"?1:0):0); print svc "|" st "|" st "|OpenRC service|" fail}' | head -n 30
else
  echo "INIT=other"
fi

echo "===SECTION:PORTS==="
if command -v ss >/dev/null 2>&1; then
  ss -tulpnH 2>/dev/null | awk '{proto=$1; local=$5; proc=$7; print proto "|" local "|" proc}' | head -n 35
elif command -v netstat >/dev/null 2>&1; then
  netstat -tulpn 2>/dev/null | awk 'NR>2 {proto=$1; local=$4; proc=$7; print proto "|" local "|" proc}' | head -n 35
fi
`;

export async function inspectHostDeep(host: FleetHost): Promise<HostDeepInspection> {
  const checkedAt = new Date().toISOString();
  const res = await execOnHost(host, POSIX_DEEP_INSPECT_SCRIPT, {
    timeoutMs: 18_000,
    connectTimeoutSec: 6
  });

  if (!res.ok) {
    return {
      hostId: host.id,
      checkedAt,
      ok: false,
      error: (res.stderr || `SSH exited with code ${res.exitCode ?? "unknown"}`).trim(),
      containerRuntime: "none",
      containers: [],
      initSystem: "unknown",
      services: [],
      listeningPorts: []
    };
  }

  const sections = new Map<string, string[]>();
  let current = "";
  for (const rawLine of res.stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = line.match(/^===SECTION:([A-Z_]+)===$/);
    if (match) {
      current = match[1];
      sections.set(current, []);
      continue;
    }
    if (current) {
      sections.get(current)!.push(line);
    }
  }

  const rtRaw = (sections.get("RUNTIME")?.[0] ?? "none").trim();
  const containerRuntime: "docker" | "podman" | "none" =
    rtRaw === "docker" || rtRaw === "podman" ? rtRaw : "none";

  const statsMap = new Map<string, { cpu: string; mem: string }>();
  for (const row of sections.get("CONTAINER_STATS") ?? []) {
    const [name, cpu, mem] = row.split("|");
    if (name) {
      statsMap.set(name.trim(), { cpu: (cpu ?? "").trim(), mem: (mem ?? "").trim() });
    }
  }

  const containers: ContainerItem[] = [];
  for (const row of sections.get("CONTAINERS") ?? []) {
    const [name, image, status, ports, composeProj, composeSvc] = row.split("|");
    if (!name) continue;
    const st = statsMap.get(name.trim());
    containers.push({
      name: name.trim(),
      image: (image ?? "").trim(),
      status: (status ?? "").trim(),
      ports: (ports ?? "").trim(),
      cpuPercent: st?.cpu,
      memUsage: st?.mem,
      composeProject: composeProj?.trim() || undefined,
      composeService: composeSvc?.trim() || undefined
    });
  }

  let initSystem = "unknown";
  const services: ServiceItem[] = [];
  for (const row of sections.get("SERVICES") ?? []) {
    if (row.startsWith("INIT=")) {
      initSystem = row.slice(5);
      continue;
    }
    const [name, state, subState, desc, failFlag] = row.split("|");
    if (!name) continue;
    services.push({
      name: name.trim(),
      state: (state ?? "").trim(),
      subState: (subState ?? "").trim(),
      description: (desc ?? "").trim(),
      failed: failFlag === "1"
    });
  }

  const listeningPorts: ListeningPortItem[] = [];
  const seenPortKeys = new Set<string>();
  for (const row of sections.get("PORTS") ?? []) {
    const [proto, localAddress, proc] = row.split("|");
    if (!proto || !localAddress) continue;
    const key = `${proto}|${localAddress}`;
    if (seenPortKeys.has(key)) continue;
    seenPortKeys.add(key);
    listeningPorts.push({
      proto: proto.trim(),
      localAddress: localAddress.trim(),
      process: (proc ?? "").trim()
    });
  }

  return {
    hostId: host.id,
    checkedAt,
    ok: true,
    containerRuntime,
    containers,
    initSystem,
    services,
    listeningPorts
  };
}

/**
 * G5: Fetches recent container or init-service logs for the in-panel live log viewer with automatic secret redaction.
 */
export async function fetchTargetLogs(
  host: FleetHost,
  targetType: LifecycleTargetType,
  rawName: string,
  tailLines = 120,
  redact = true
): Promise<TargetLogsResult> {
  const targetName = rawName.trim();
  if (!SAFE_UNIT_NAME_RE.test(targetName) || targetName.startsWith("-")) {
    return {
      hostId: host.id,
      targetType,
      targetName,
      ok: false,
      tailLines,
      hasRedactedSecrets: false,
      logs: "",
      error: `Invalid ${targetType} identifier: "${targetName}"`
    };
  }

  const lines = Math.max(20, Math.min(500, Math.floor(tailLines)));
  const qName = shellQuote(targetName);

  const script =
    targetType === "container"
      ? [
          `LC_ALL=C`,
          `if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then`,
          `  docker logs --tail ${lines} --timestamps ${qName} 2>&1`,
          `elif command -v podman >/dev/null 2>&1; then`,
          `  podman logs --tail ${lines} --timestamps ${qName} 2>&1`,
          `else`,
          `  echo "No Docker or Podman runtime detected." >&2; exit 2`,
          `fi`
        ].join("\n")
      : [
          `LC_ALL=C`,
          `if command -v journalctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then`,
          `  journalctl -u ${qName} -n ${lines} --no-pager 2>&1`,
          `elif [ -r /var/log/messages ]; then`,
          `  grep -i -F ${qName} /var/log/messages | tail -n ${lines}`,
          `elif command -v logread >/dev/null 2>&1; then`,
          `  logread | grep -i -F ${qName} | tail -n ${lines}`,
          `else`,
          `  echo "No journalctl, /var/log/messages, or logread available." >&2; exit 2`,
          `fi`
        ].join("\n");

  const res = await execOnHost(host, script, { timeoutMs: 15_000 });
  const rawCombined = (res.stdout || res.stderr || "").trim();
  const scrubbed = redactSecrets(rawCombined, true);

  if (!res.ok) {
    return {
      hostId: host.id,
      targetType,
      targetName,
      ok: false,
      tailLines: lines,
      hasRedactedSecrets: scrubbed.redactedCount > 0,
      logs: redact ? scrubbed.text : rawCombined,
      error: (res.stderr || `Failed to read logs (exit ${res.exitCode})`).trim()
    };
  }

  return {
    hostId: host.id,
    targetType,
    targetName,
    ok: true,
    tailLines: lines,
    hasRedactedSecrets: scrubbed.redactedCount > 0,
    logs: redact ? scrubbed.text : rawCombined
  };
}

/**
 * G5: Guarded start / stop / restart / reload lifecycle control for Docker/Podman containers and systemd/OpenRC services.
 */
export async function controlTargetLifecycle(
  host: FleetHost,
  targetType: LifecycleTargetType,
  rawName: string,
  operation: LifecycleOperation
): Promise<TargetLifecycleResult> {
  const targetName = rawName.trim();
  if (!SAFE_UNIT_NAME_RE.test(targetName) || targetName.startsWith("-")) {
    return {
      hostId: host.id,
      targetType,
      targetName,
      operation,
      ok: false,
      output: "",
      error: `Invalid ${targetType} identifier: "${targetName}"`
    };
  }

  if (
    targetType === "service" &&
    operation === "stop" &&
    PROTECTED_STOP_SERVICES.has(targetName.toLowerCase())
  ) {
    return {
      hostId: host.id,
      targetType,
      targetName,
      operation,
      ok: false,
      output: "",
      error: `Safety guardrail blocked stopping critical remote access service "${targetName}" to prevent SSH lockout.`
    };
  }

  if (targetType === "container" && operation === "reload") {
    return {
      hostId: host.id,
      targetType,
      targetName,
      operation,
      ok: false,
      output: "",
      error: "Containers support start, stop, or restart."
    };
  }

  const qName = shellQuote(targetName);
  const plainSvc = targetName.replace(/\.service$/, "");
  const qPlainSvc = shellQuote(plainSvc);

  const script =
    targetType === "container"
      ? [
          `LC_ALL=C`,
          `if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then`,
          `  docker ${operation} ${qName}`,
          `elif command -v podman >/dev/null 2>&1; then`,
          `  podman ${operation} ${qName}`,
          `else`,
          `  echo "No container runtime detected." >&2; exit 2`,
          `fi`
        ].join("\n")
      : [
          `LC_ALL=C`,
          `if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then`,
          `  systemctl ${operation} ${qName} && systemctl status ${qName} --no-pager -n 5 || true`,
          `elif command -v rc-service >/dev/null 2>&1; then`,
          `  rc-service ${qPlainSvc} ${operation}`,
          `elif [ -x "/etc/init.d/${plainSvc}" ]; then`,
          `  "/etc/init.d/${plainSvc}" ${operation}`,
          `else`,
          `  echo "Unsupported init system for service control." >&2; exit 2`,
          `fi`
        ].join("\n");

  const res = await execOnHost(host, script, { timeoutMs: 30_000 });
  const output = ((res.stdout || "") + (res.stderr ? `\n${res.stderr}` : "")).trim();

  return {
    hostId: host.id,
    targetType,
    targetName,
    operation,
    ok: res.ok,
    output: redactSecrets(output, true).text,
    error: res.ok ? undefined : (res.stderr || `Exit code ${res.exitCode}`).trim()
  };
}
