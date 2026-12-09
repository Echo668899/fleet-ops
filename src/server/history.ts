import fs from "node:fs";
import path from "node:path";
import type { HostTelemetry } from "./ssh.js";

export interface TelemetryHistoryPoint {
  ts: string;
  cpu?: number;
  mem?: number;
  disk?: number;
  load1?: number;
  latencyMs: number;
}

export interface AlertThresholds {
  cpuWarn: number;
  cpuCrit: number;
  memWarn: number;
  memCrit: number;
  diskWarn: number;
  diskCrit: number;
}

export const DEFAULT_THRESHOLDS: AlertThresholds = {
  cpuWarn: 75,
  cpuCrit: 90,
  memWarn: 80,
  memCrit: 92,
  diskWarn: 80,
  diskCrit: 90
};

interface HistoryStoreFile {
  version: 1;
  maxPointsPerHost: number;
  series: Record<string, TelemetryHistoryPoint[]>;
}

const MAX_POINTS = 24;

export class MetricsHistoryManager {
  private readonly filePath: string;
  private cache: HistoryStoreFile | null = null;

  constructor(dataDir: string) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.filePath = path.join(dataDir, "metrics-history.json");
  }

  private load(): HistoryStoreFile {
    if (this.cache) return this.cache;
    if (!fs.existsSync(this.filePath)) {
      this.cache = { version: 1, maxPointsPerHost: MAX_POINTS, series: {} };
      return this.cache;
    }
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as Partial<HistoryStoreFile>;
      this.cache = {
        version: 1,
        maxPointsPerHost: MAX_POINTS,
        series: raw.series && typeof raw.series === "object" ? raw.series : {}
      };
      return this.cache;
    } catch {
      this.cache = { version: 1, maxPointsPerHost: MAX_POINTS, series: {} };
      return this.cache;
    }
  }

  private flush(): void {
    if (!this.cache) return;
    try {
      const tmp = `${this.filePath}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify(this.cache) + "\n", { mode: 0o600 });
      fs.renameSync(tmp, this.filePath);
    } catch {
      // Non-fatal if history persistence fails
    }
  }

  public recordBatch(items: HostTelemetry[]): void {
    const store = this.load();
    let changed = false;
    for (const item of items) {
      if (!item.reachable) continue;
      const arr = store.series[item.hostId] ?? [];
      arr.push({
        ts: item.checkedAt,
        cpu: item.cpuPercent,
        mem: item.memPercent,
        disk: item.diskPercent,
        load1: item.load1,
        latencyMs: item.latencyMs
      });
      if (arr.length > MAX_POINTS) {
        arr.splice(0, arr.length - MAX_POINTS);
      }
      store.series[item.hostId] = arr;
      changed = true;
    }
    if (changed) this.flush();
  }

  public getAllSeries(hostIds?: string[]): Record<string, TelemetryHistoryPoint[]> {
    const store = this.load();
    if (!hostIds) return { ...store.series };
    const out: Record<string, TelemetryHistoryPoint[]> = {};
    for (const id of hostIds) {
      if (store.series[id]) out[id] = store.series[id];
    }
    return out;
  }
}
