import type { FleetHost } from "./inventory.js";
import { execOnHost } from "./ssh.js";

export interface ContainerItem {
  name: string;
  image: string;
  status: string;
  ports: string;
  cpuPercent?: string;
  memUsage?: string;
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
  $RT ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null | head -n 40
fi

echo "===SECTION:CONTAINER_STATS==="
if [ "$RT" != "none" ]; then
  $RT stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}' 2>/dev/null | head -n 40
fi

echo "===SECTION:SERVICES==="
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  echo "INIT=systemd"
  systemctl list-units --type=service --state=failed --no-legend --no-pager 2>/dev/null | sed 's/^[* ]*//' | awk '{name=$1; act=$3; subst=$4; desc=""; for(i=5;i<=NF;i++) desc=desc (i==5?"":" ") $i; print name "|" act "|" subst "|" desc "|1"}' | head -n 20
  systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | sed 's/^[* ]*//' | awk '{name=$1; act=$3; subst=$4; desc=""; for(i=5;i<=NF;i++) desc=desc (i==5?"":" ") $i; print name "|" act "|" subst "|" desc "|0"}' | head -n 25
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
    const [name, image, status, ports] = row.split("|");
    if (!name) continue;
    const st = statsMap.get(name.trim());
    containers.push({
      name: name.trim(),
      image: (image ?? "").trim(),
      status: (status ?? "").trim(),
      ports: (ports ?? "").trim(),
      cpuPercent: st?.cpu,
      memUsage: st?.mem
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
