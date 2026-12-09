import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DEFAULT_LOCALE, normalizeLocale, type SupportedLocale } from "../shared/i18n.js";
import { DEFAULT_THRESHOLDS, type AlertThresholds } from "./history.js";

export interface SshConfigHost {
  alias: string;
  hostname?: string;
  user?: string;
  port?: number;
  identityFile?: string;
  proxyJump?: string;
  sourceFile: string;
}

export interface CustomHostOverlay {
  id: string;
  hostname?: string;
  user?: string;
  port?: number;
  identityFile?: string;
  jumpHost?: string;
  tags?: string[];
  group?: string;
  readOnly?: boolean;
  notes?: string;
  disabled?: boolean;
}

export interface InventoryStoreFile {
  version: 1;
  globalReadOnly: boolean;
  redactSecrets: boolean;
  locale: SupportedLocale;
  thresholds: AlertThresholds;
  hosts: Record<string, CustomHostOverlay>;
}

export interface FleetHost {
  id: string;
  hostname: string;
  user?: string;
  port: number;
  identityFile?: string;
  jumpHost?: string;
  tags: string[];
  group: string;
  readOnly: boolean;
  notes: string;
  source: "ssh_config" | "inventory" | "merged";
}

function expandHome(filepath: string): string {
  if (filepath === "~") return os.homedir();
  if (filepath.startsWith("~/")) return path.join(os.homedir(), filepath.slice(2));
  return filepath;
}

/**
 * Parses an OpenSSH config string, skipping wildcard entries like `Host *` or `Host *.corp`.
 */
export function parseSshConfigContent(
  content: string,
  sourceFile = "~/.ssh/config",
  baseDir = path.join(os.homedir(), ".ssh")
): { hosts: SshConfigHost[]; includes: string[] } {
  const hostsMap = new Map<string, SshConfigHost>();
  const includes: string[] = [];
  let currentAliases: string[] = [];

  const lines = content.split(/\r?\n/);
  for (const rawLine of lines) {
    const stripped = rawLine.replace(/#.*$/, "").trim();
    if (!stripped) continue;

    const match = stripped.match(/^([A-Za-z][A-Za-z0-9]*)\s*(?:=|\s+)\s*(.+)$/);
    if (!match) continue;

    const key = match[1].toLowerCase();
    const rawVal = match[2].trim().replace(/^"(.*)"$/, "$1");

    if (key === "include") {
      for (const token of rawVal.split(/\s+/)) {
        const expanded = expandHome(token);
        const resolved = path.isAbsolute(expanded) ? expanded : path.join(baseDir, expanded);
        includes.push(resolved);
      }
      continue;
    }

    if (key === "match") {
      // Stop attaching directives to previous Host block when entering a Match block
      currentAliases = [];
      continue;
    }

    if (key === "host") {
      const patterns = rawVal.split(/\s+/).filter(Boolean);
      currentAliases = patterns.filter(
        (p) => !p.includes("*") && !p.includes("?") && !p.startsWith("!")
      );
      for (const alias of currentAliases) {
        if (!hostsMap.has(alias)) {
          hostsMap.set(alias, { alias, sourceFile });
        }
      }
      continue;
    }

    if (currentAliases.length === 0) continue;

    for (const alias of currentAliases) {
      const entry = hostsMap.get(alias);
      if (!entry) continue;
      // In OpenSSH config, the first obtained value for each parameter is used
      if (key === "hostname" && !entry.hostname) {
        entry.hostname = rawVal;
      } else if (key === "user" && !entry.user) {
        entry.user = rawVal;
      } else if (key === "port" && !entry.port) {
        const parsed = Number.parseInt(rawVal, 10);
        if (Number.isFinite(parsed) && parsed > 0 && parsed <= 65535) {
          entry.port = parsed;
        }
      } else if (key === "identityfile" && !entry.identityFile) {
        entry.identityFile = expandHome(rawVal);
      } else if (key === "proxyjump" && !entry.proxyJump) {
        entry.proxyJump = rawVal;
      }
    }
  }

  return { hosts: Array.from(hostsMap.values()), includes };
}

function expandSimpleGlob(pattern: string): string[] {
  const dir = path.dirname(pattern);
  const base = path.basename(pattern);
  if (!fs.existsSync(dir)) return [];
  if (!base.includes("*") && !base.includes("?")) {
    return fs.existsSync(pattern) ? [pattern] : [];
  }
  const regexStr =
    "^" +
    base
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*")
      .replace(/\?/g, ".") +
    "$";
  const regex = new RegExp(regexStr);
  try {
    return fs
      .readdirSync(dir)
      .filter((name) => !name.startsWith(".") && regex.test(name))
      .sort()
      .map((name) => path.join(dir, name));
  } catch {
    return [];
  }
}

export function discoverSshConfigHosts(sshConfigPath?: string): SshConfigHost[] {
  const mainPath = sshConfigPath ?? path.join(os.homedir(), ".ssh", "config");
  if (!fs.existsSync(mainPath)) return [];

  const visited = new Set<string>();
  const orderedResults = new Map<string, SshConfigHost>();

  const loadFile = (filePath: string, depth: number) => {
    if (depth > 2) return;
    let real: string;
    try {
      real = fs.realpathSync(filePath);
    } catch {
      return;
    }
    if (visited.has(real)) return;
    visited.add(real);

    let content: string;
    try {
      const stat = fs.statSync(real);
      if (!stat.isFile()) return;
      content = fs.readFileSync(real, "utf8");
    } catch {
      return;
    }

    const { hosts, includes } = parseSshConfigContent(content, filePath, path.dirname(real));
    for (const incPattern of includes) {
      for (const matchedFile of expandSimpleGlob(incPattern)) {
        loadFile(matchedFile, depth + 1);
      }
    }
    for (const host of hosts) {
      const existing = orderedResults.get(host.alias);
      if (!existing) {
        orderedResults.set(host.alias, host);
      } else {
        orderedResults.set(host.alias, {
          ...host,
          ...existing,
          hostname: existing.hostname ?? host.hostname,
          user: existing.user ?? host.user,
          port: existing.port ?? host.port,
          identityFile: existing.identityFile ?? host.identityFile,
          proxyJump: existing.proxyJump ?? host.proxyJump
        });
      }
    }
  };

  loadFile(mainPath, 0);
  return Array.from(orderedResults.values());
}

export class InventoryManager {
  private readonly storePath: string;
  private readonly sshConfigPath?: string;

  constructor(dataDir: string, sshConfigPath?: string) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.storePath = path.join(dataDir, "inventory.json");
    this.sshConfigPath = sshConfigPath;
  }

  public readStore(): InventoryStoreFile {
    if (!fs.existsSync(this.storePath)) {
      return {
        version: 1,
        globalReadOnly: false,
        redactSecrets: true,
        locale: DEFAULT_LOCALE,
        thresholds: { ...DEFAULT_THRESHOLDS },
        hosts: {}
      };
    }
    try {
      const raw = JSON.parse(fs.readFileSync(this.storePath, "utf8")) as Partial<InventoryStoreFile>;
      return {
        version: 1,
        globalReadOnly: Boolean(raw.globalReadOnly),
        redactSecrets: raw.redactSecrets !== undefined ? Boolean(raw.redactSecrets) : true,
        locale: raw.locale ? normalizeLocale(raw.locale) : DEFAULT_LOCALE,
        thresholds: { ...DEFAULT_THRESHOLDS, ...(raw.thresholds ?? {}) },
        hosts: raw.hosts && typeof raw.hosts === "object" ? raw.hosts : {}
      };
    } catch {
      return {
        version: 1,
        globalReadOnly: false,
        redactSecrets: true,
        locale: DEFAULT_LOCALE,
        thresholds: { ...DEFAULT_THRESHOLDS },
        hosts: {}
      };
    }
  }

  private writeStore(store: InventoryStoreFile): void {
    const tmp = `${this.storePath}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(store, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, this.storePath);
  }

  public getGlobalReadOnly(): boolean {
    return this.readStore().globalReadOnly;
  }

  public setGlobalReadOnly(enabled: boolean): InventoryStoreFile {
    const store = this.readStore();
    store.globalReadOnly = enabled;
    this.writeStore(store);
    return store;
  }

  public getLocale(): SupportedLocale {
    return this.readStore().locale;
  }

  public setLocale(locale: SupportedLocale): InventoryStoreFile {
    const store = this.readStore();
    store.locale = normalizeLocale(locale);
    this.writeStore(store);
    return store;
  }

  public getRedactSecrets(): boolean {
    return this.readStore().redactSecrets;
  }

  public setRedactSecrets(enabled: boolean): InventoryStoreFile {
    const store = this.readStore();
    store.redactSecrets = enabled;
    this.writeStore(store);
    return store;
  }

  public getThresholds(): AlertThresholds {
    return this.readStore().thresholds;
  }

  public setThresholds(partial: Partial<AlertThresholds>): InventoryStoreFile {
    const store = this.readStore();
    store.thresholds = { ...store.thresholds, ...partial };
    this.writeStore(store);
    return store;
  }

  public upsertHost(input: CustomHostOverlay): FleetHost {
    const id = input.id.trim();
    if (!id || !/^[A-Za-z0-9._-]+$/.test(id)) {
      throw new Error(
        `Invalid host ID "${input.id}": only letters, numbers, dots, underscores, and hyphens are allowed.`
      );
    }
    const store = this.readStore();
    const prev = store.hosts[id] ?? { id };
    store.hosts[id] = {
      ...prev,
      ...input,
      id,
      tags: input.tags
        ? Array.from(new Set(input.tags.map((t) => t.trim().toLowerCase()).filter(Boolean)))
        : prev.tags
    };
    this.writeStore(store);
    const resolved = this.listHosts().find((h) => h.id === id);
    if (!resolved) {
      throw new Error(`Host "${id}" is marked disabled or could not be resolved.`);
    }
    return resolved;
  }

  public setHostReadOnly(id: string, readOnly: boolean): FleetHost {
    return this.upsertHost({ id, readOnly });
  }

  public removeHost(id: string): { removedFromInventory: boolean; stillInSshConfig: boolean } {
    const store = this.readStore();
    const existed = Boolean(store.hosts[id]);
    delete store.hosts[id];
    this.writeStore(store);
    const stillInSshConfig = discoverSshConfigHosts(this.sshConfigPath).some((h) => h.alias === id);
    return { removedFromInventory: existed, stillInSshConfig };
  }

  public listHosts(): FleetHost[] {
    const store = this.readStore();
    const sshHosts = discoverSshConfigHosts(this.sshConfigPath);
    const sshMap = new Map(sshHosts.map((h) => [h.alias, h]));
    const allIds = new Set<string>([
      ...sshHosts.map((h) => h.alias),
      ...Object.keys(store.hosts)
    ]);

    const fleet: FleetHost[] = [];
    for (const id of allIds) {
      const sshEntry = sshMap.get(id);
      const custom = store.hosts[id];
      if (custom?.disabled) continue;

      const hostname = custom?.hostname || sshEntry?.hostname || id;
      const user = custom?.user || sshEntry?.user;
      const port = custom?.port || sshEntry?.port || 22;
      const identityFile = custom?.identityFile
        ? expandHome(custom.identityFile)
        : sshEntry?.identityFile;
      const jumpHost = custom?.jumpHost || sshEntry?.proxyJump;

      const defaultTags = sshEntry ? ["ssh-config"] : ["custom"];
      const tags = Array.from(
        new Set([...(custom?.tags ?? []), ...defaultTags].map((t) => t.toLowerCase()))
      );
      const group = custom?.group?.trim() || (sshEntry ? "ssh-config" : "default");
      const readOnly = Boolean(custom?.readOnly);
      const notes = custom?.notes?.trim() || "";
      const source: FleetHost["source"] =
        sshEntry && custom ? "merged" : sshEntry ? "ssh_config" : "inventory";

      fleet.push({
        id,
        hostname,
        user,
        port,
        identityFile,
        jumpHost,
        tags,
        group,
        readOnly,
        notes,
        source
      });
    }

    return fleet.sort((a, b) => a.id.localeCompare(b.id));
  }

  /**
   * Resolves hosts matching specific IDs, tag filter, or group filter.
   */
  public resolveTargets(opts?: {
    targets?: string[];
    tag?: string;
    group?: string;
  }): FleetHost[] {
    const all = this.listHosts();
    let filtered = all;

    if (opts?.tag) {
      const wantedTag = opts.tag.trim().toLowerCase();
      filtered = filtered.filter((h) => h.tags.includes(wantedTag));
    }

    if (opts?.group) {
      const wantedGroup = opts.group.trim().toLowerCase();
      filtered = filtered.filter((h) => h.group.toLowerCase() === wantedGroup);
    }

    if (opts?.targets && opts.targets.length > 0) {
      const normalized = opts.targets.map((t) => t.trim()).filter(Boolean);
      if (!normalized.includes("*") && !normalized.includes("all")) {
        // Preserve caller-specified host ordering so targets[0] acts reliably as baseline / canary
        const ordered: FleetHost[] = [];
        const seen = new Set<string>();
        for (const item of normalized) {
          const hasExactIdMatch =
            !item.startsWith("tag:") &&
            !item.startsWith("group:") &&
            filtered.some((h) => h.id === item);
          for (const h of filtered) {
            if (seen.has(h.id)) continue;
            const matches = item.startsWith("tag:")
              ? h.tags.includes(item.slice(4).toLowerCase())
              : item.startsWith("group:")
                ? h.group.toLowerCase() === item.slice(6).toLowerCase()
                : hasExactIdMatch
                  ? h.id === item
                  : h.hostname === item;
            if (matches) {
              seen.add(h.id);
              ordered.push(h);
            }
          }
        }
        filtered = ordered;
      }
    }

    return filtered;
  }
}
