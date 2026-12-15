import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createUnifiedDiff } from "../shared/diff.js";
import { redactSecrets } from "../shared/redact.js";
import type { FleetHost } from "./inventory.js";
import { execOnHost, shellQuote, transferFileScp, writeRemoteFile } from "./ssh.js";

export interface RemoteDirEntry {
  name: string;
  path: string;
  type: "dir" | "file" | "link" | "other";
  sizeBytes: number;
  permissions: string;
  owner: string;
  mtime: string;
}

export interface RemoteDirectoryListing {
  hostId: string;
  dirPath: string;
  ok: boolean;
  error?: string;
  entries: RemoteDirEntry[];
}

export interface RemoteFileEditPayload {
  hostId: string;
  filePath: string;
  ok: boolean;
  error?: string;
  isBinary?: boolean;
  sizeBytes?: number;
  backupExists?: boolean;
  content?: string;
  hasRedactedSecrets?: boolean;
}

export function normalizeRemotePosixPath(inputPath: string): string {
  const trimmed = inputPath.trim() || "/";
  const normalized = path.posix.normalize(trimmed.startsWith("/") ? trimmed : `/${trimmed}`);
  return normalized || "/";
}

/**
 * G1: Lists a remote directory over agentless SSH using POSIX `ls -la` parsing compatible with
 * GNU coreutils, BusyBox (Alpine/OpenWrt), and BSD/NAS userlands.
 */
export async function listRemoteDirectory(
  host: FleetHost,
  rawDirPath: string
): Promise<RemoteDirectoryListing> {
  const dirPath = normalizeRemotePosixPath(rawDirPath);
  const qDir = shellQuote(dirPath);

  const script = [
    `LC_ALL=C`,
    `if [ ! -e ${qDir} ]; then echo "ERR:Path does not exist: ${dirPath}" >&2; exit 2; fi`,
    `if [ ! -d ${qDir} ]; then echo "ERR:Not a directory: ${dirPath}" >&2; exit 3; fi`,
    `cd ${qDir} && pwd`,
    `echo "===LS==="`,
    `ls -la 2>/dev/null | head -n 305`
  ].join("\n");

  const res = await execOnHost(host, script, { timeoutMs: 12_000 });
  if (!res.ok) {
    return {
      hostId: host.id,
      dirPath,
      ok: false,
      error: (res.stderr || `Failed to list directory (exit ${res.exitCode})`).trim(),
      entries: []
    };
  }

  const [pwdPart, lsPart = ""] = res.stdout.split("===LS===\n");
  const resolvedDir = normalizeRemotePosixPath(pwdPart.trim().split(/\r?\n/).pop() || dirPath);
  const entries: RemoteDirEntry[] = [];

  for (const rawLine of lsPart.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("total ")) continue;
    // Standard POSIX ls -la line:
    // drwxr-xr-x 2 root root 4096 Dec  9 07:00 conf.d
    const match = line.match(
      /^([dlcbps-][rwxstST-]{9}[+@.]?)\s+\d+\s+(\S+)\s+\S+\s+(\d+)\s+([A-Za-z]{3}\s+\d+\s+[\d:]+|\d{4}-\d{2}-\d{2}\s+[\d:]+)\s+(.+)$/
    );
    if (!match) continue;

    const perms = match[1];
    const owner = match[2];
    const sizeBytes = Number.parseInt(match[3], 10) || 0;
    const mtime = match[4].replace(/\s+/g, " ");
    let namePart = match[5];

    const firstChar = perms[0];
    let type: RemoteDirEntry["type"] = "other";
    if (firstChar === "d") type = "dir";
    else if (firstChar === "-") type = "file";
    else if (firstChar === "l") {
      type = "link";
      const arrowIdx = namePart.indexOf(" -> ");
      if (arrowIdx > 0) {
        namePart = namePart.slice(0, arrowIdx);
      }
    }

    if (namePart === "." || namePart === "..") continue;

    const fullPath =
      resolvedDir === "/" ? `/${namePart}` : `${resolvedDir}/${namePart}`;

    entries.push({
      name: namePart,
      path: fullPath,
      type,
      sizeBytes,
      permissions: perms,
      owner,
      mtime
    });
  }

  entries.sort((a, b) => {
    if (a.type === "dir" && b.type !== "dir") return -1;
    if (a.type !== "dir" && b.type === "dir") return 1;
    return a.name.localeCompare(b.name);
  });

  return {
    hostId: host.id,
    dirPath: resolvedDir,
    ok: true,
    entries
  };
}

/**
 * G1: Reads a remote text file for viewing/editing in the visual editor (rejects binary or >128 KiB files).
 */
export async function readRemoteFileForEdit(
  host: FleetHost,
  rawFilePath: string,
  redact = false
): Promise<RemoteFileEditPayload> {
  const filePath = normalizeRemotePosixPath(rawFilePath);
  const qPath = shellQuote(filePath);
  const qBak = shellQuote(`${filePath}.fleetops.bak`);

  const script = [
    `LC_ALL=C`,
    `if [ ! -e ${qPath} ]; then echo "ERR_NOT_FOUND"; exit 0; fi`,
    `if [ -d ${qPath} ]; then echo "ERR_IS_DIR"; exit 0; fi`,
    `SIZE=$(wc -c < ${qPath} 2>/dev/null | tr -d ' ')`,
    `if [ "\${SIZE:-0}" -gt 131072 ]; then echo "ERR_TOO_LARGE|$SIZE"; exit 0; fi`,
    `if [ "\${SIZE:-0}" -gt 0 ] && ! grep -Iq . ${qPath} 2>/dev/null; then echo "ERR_BINARY|$SIZE"; exit 0; fi`,
    `BAK=0; [ -f ${qBak} ] && BAK=1`,
    `echo "OK|$SIZE|$BAK"`,
    `cat -- ${qPath}`
  ].join("\n");

  const res = await execOnHost(host, script, { timeoutMs: 12_000 });
  if (!res.ok) {
    return {
      hostId: host.id,
      filePath,
      ok: false,
      error: (res.stderr || `SSH exited with ${res.exitCode}`).trim()
    };
  }

  const firstNewline = res.stdout.indexOf("\n");
  const header = (firstNewline >= 0 ? res.stdout.slice(0, firstNewline) : res.stdout).trim();
  const body = firstNewline >= 0 ? res.stdout.slice(firstNewline + 1) : "";

  if (header === "ERR_NOT_FOUND") {
    return { hostId: host.id, filePath, ok: false, error: `File not found: ${filePath}` };
  }
  if (header === "ERR_IS_DIR") {
    return { hostId: host.id, filePath, ok: false, error: `Path is a directory: ${filePath}` };
  }
  if (header.startsWith("ERR_TOO_LARGE|")) {
    const sz = Number.parseInt(header.split("|")[1] ?? "0", 10);
    return {
      hostId: host.id,
      filePath,
      ok: false,
      sizeBytes: sz,
      error: `File exceeds 128 KiB inline editor limit (${sz} bytes).`
    };
  }
  if (header.startsWith("ERR_BINARY|")) {
    const sz = Number.parseInt(header.split("|")[1] ?? "0", 10);
    return {
      hostId: host.id,
      filePath,
      ok: false,
      isBinary: true,
      sizeBytes: sz,
      error: "Binary file cannot be opened in the text editor."
    };
  }

  const [, sizeStr = "0", bakStr = "0"] = header.split("|");
  const redactionCheck = redactSecrets(body, true);

  return {
    hostId: host.id,
    filePath,
    ok: true,
    sizeBytes: Number.parseInt(sizeStr, 10) || 0,
    backupExists: bakStr === "1",
    content: redact ? redactionCheck.text : body,
    hasRedactedSecrets: redactionCheck.redactedCount > 0
  };
}

/**
 * G1: Generates a Unified Diff between the live remote file and proposed editor content.
 */
export async function previewRemoteFileEditDiff(
  host: FleetHost,
  rawFilePath: string,
  newContent: string,
  redactOutput = true
): Promise<{
  filePath: string;
  existed: boolean;
  identical: boolean;
  added: number;
  removed: number;
  diff: string;
}> {
  const filePath = normalizeRemotePosixPath(rawFilePath);
  const current = await readRemoteFileForEdit(host, filePath, false);
  const existed = current.ok;
  const oldContent = current.ok ? (current.content ?? "") : "";
  const safeOld = redactOutput ? redactSecrets(oldContent, true).text : oldContent;
  const safeNew = redactOutput ? redactSecrets(newContent, true).text : newContent;

  const d = createUnifiedDiff(
    safeOld,
    safeNew,
    `${host.id}:${filePath}${existed ? "" : " (new file)"}`,
    `${host.id}:${filePath} (edited)`
  );

  return {
    filePath,
    existed,
    identical: d.identical,
    added: d.added,
    removed: d.removed,
    diff: d.diff
  };
}

/**
 * G1: Saves text content to a remote file with `.fleetops.bak` automatic backup.
 */
export async function saveRemoteEditedFile(
  host: FleetHost,
  rawFilePath: string,
  newContent: string
) {
  const filePath = normalizeRemotePosixPath(rawFilePath);
  return writeRemoteFile(host, filePath, newContent, true);
}

export interface RemoteFileDownloadPayload {
  hostId: string;
  filePath: string;
  fileName: string;
  ok: boolean;
  sizeBytes?: number;
  mimeType?: string;
  base64?: string;
  tooLargeForBrowser?: boolean;
  error?: string;
}

export interface RemoteFileLocalSaveResult {
  hostId: string;
  remotePath: string;
  localPath: string;
  fileName: string;
  ok: boolean;
  sizeBytes?: number;
  error?: string;
}

const MAX_BROWSER_DOWNLOAD_BYTES = 5 * 1024 * 1024; // 5 MiB
const INLINE_SSH_BASE64_THRESHOLD = 90 * 1024; // 90 KiB (~120 KiB base64 < 128 KiB stdout cap)

export function guessMimeType(fileName: string): string {
  const ext = path.posix.extname(fileName).toLowerCase();
  const map: Record<string, string> = {
    ".txt": "text/plain;charset=utf-8",
    ".log": "text/plain;charset=utf-8",
    ".conf": "text/plain;charset=utf-8",
    ".cfg": "text/plain;charset=utf-8",
    ".ini": "text/plain;charset=utf-8",
    ".env": "text/plain;charset=utf-8",
    ".sh": "text/plain;charset=utf-8",
    ".md": "text/markdown;charset=utf-8",
    ".json": "application/json;charset=utf-8",
    ".yaml": "application/yaml;charset=utf-8",
    ".yml": "application/yaml;charset=utf-8",
    ".xml": "application/xml;charset=utf-8",
    ".html": "text/html;charset=utf-8",
    ".css": "text/css;charset=utf-8",
    ".js": "text/javascript;charset=utf-8",
    ".ts": "text/plain;charset=utf-8",
    ".csv": "text/csv;charset=utf-8",
    ".sql": "text/plain;charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".pdf": "application/pdf",
    ".zip": "application/zip",
    ".gz": "application/gzip",
    ".tgz": "application/gzip",
    ".tar": "application/x-tar"
  };
  return map[ext] ?? "application/octet-stream";
}

function resolveUniqueLocalDownloadPath(fileName: string, customLocalPath?: string): string {
  if (customLocalPath && customLocalPath.trim()) {
    const raw = customLocalPath.trim();
    const expanded = raw.startsWith("~/") ? path.join(os.homedir(), raw.slice(2)) : raw;
    if (fs.existsSync(expanded) && fs.statSync(expanded).isDirectory()) {
      return path.join(expanded, fileName);
    }
    return expanded;
  }

  const downloadsDir = path.join(os.homedir(), "Downloads");
  fs.mkdirSync(downloadsDir, { recursive: true });
  const parsed = path.parse(fileName);
  let candidate = path.join(downloadsDir, fileName);
  let counter = 1;
  while (fs.existsSync(candidate) && counter < 1000) {
    candidate = path.join(downloadsDir, `${parsed.name} (${counter})${parsed.ext}`);
    counter += 1;
  }
  return candidate;
}

/**
 * G1: Downloads a remote file (text or binary) as base64 bytes for browser/UI download (<= 5 MiB).
 * Uses multiplexed SSH base64 for small files (<= 90 KiB) and SCP for larger files up to 5 MiB.
 */
export async function downloadRemoteFileBytes(
  host: FleetHost,
  rawFilePath: string,
  maxBytes = MAX_BROWSER_DOWNLOAD_BYTES
): Promise<RemoteFileDownloadPayload> {
  const filePath = normalizeRemotePosixPath(rawFilePath);
  const fileName = path.posix.basename(filePath) || "download";
  const qPath = shellQuote(filePath);

  const statScript = [
    `LC_ALL=C`,
    `if [ ! -e ${qPath} ]; then echo "ERR_NOT_FOUND"; exit 0; fi`,
    `if [ -d ${qPath} ]; then echo "ERR_IS_DIR"; exit 0; fi`,
    `if [ ! -r ${qPath} ]; then echo "ERR_NOT_READABLE"; exit 0; fi`,
    `SIZE=$(wc -c < ${qPath} 2>/dev/null | tr -d ' ')`,
    `echo "OK|\${SIZE:-0}"`
  ].join("\n");

  const statRes = await execOnHost(host, statScript, { timeoutMs: 10_000 });
  if (!statRes.ok) {
    return {
      hostId: host.id,
      filePath,
      fileName,
      ok: false,
      error: (statRes.stderr || `SSH exited with ${statRes.exitCode}`).trim()
    };
  }

  const header = statRes.stdout.trim().split(/\r?\n/)[0] ?? "";
  if (header === "ERR_NOT_FOUND") {
    return { hostId: host.id, filePath, fileName, ok: false, error: `File not found: ${filePath}` };
  }
  if (header === "ERR_IS_DIR") {
    return {
      hostId: host.id,
      filePath,
      fileName,
      ok: false,
      error: `Path is a directory (cannot download directory directly): ${filePath}`
    };
  }
  if (header === "ERR_NOT_READABLE") {
    return {
      hostId: host.id,
      filePath,
      fileName,
      ok: false,
      error: `Permission denied reading file: ${filePath}`
    };
  }

  const sizeBytes = Number.parseInt(header.split("|")[1] ?? "0", 10) || 0;
  if (sizeBytes > maxBytes) {
    return {
      hostId: host.id,
      filePath,
      fileName,
      ok: false,
      sizeBytes,
      tooLargeForBrowser: true,
      error: `File is ${(sizeBytes / (1024 * 1024)).toFixed(1)} MB (exceeds ${(maxBytes / (1024 * 1024)).toFixed(0)} MB inline browser limit). Use "Save to ~/Downloads" for direct SCP download.`
    };
  }

  const mimeType = guessMimeType(fileName);

  if (sizeBytes === 0) {
    return {
      hostId: host.id,
      filePath,
      fileName,
      ok: true,
      sizeBytes: 0,
      mimeType,
      base64: ""
    };
  }

  if (sizeBytes <= INLINE_SSH_BASE64_THRESHOLD) {
    const b64Cmd = `(base64 ${qPath} 2>/dev/null || openssl base64 -A -in ${qPath} 2>/dev/null) | tr -d '\\r\\n'`;
    const b64Res = await execOnHost(host, b64Cmd, { timeoutMs: 15_000 });
    if (!b64Res.ok) {
      return {
        hostId: host.id,
        filePath,
        fileName,
        ok: false,
        sizeBytes,
        error: (b64Res.stderr || `Failed to read file bytes (exit ${b64Res.exitCode})`).trim()
      };
    }
    return {
      hostId: host.id,
      filePath,
      fileName,
      ok: true,
      sizeBytes,
      mimeType,
      base64: b64Res.stdout.trim()
    };
  }

  // Larger files (90 KiB .. 5 MiB): download via OpenSSH SCP into a private temp file
  const tmpFile = path.join(
    os.tmpdir(),
    `fleetops-dl-${process.pid}-${Date.now().toString(36)}`
  );
  try {
    const scpRes = await transferFileScp(host, "download", tmpFile, filePath, 45_000);
    if (!scpRes.ok || !fs.existsSync(tmpFile)) {
      return {
        hostId: host.id,
        filePath,
        fileName,
        ok: false,
        sizeBytes,
        error: (scpRes.stderr || "SCP download failed").trim()
      };
    }
    const buf = fs.readFileSync(tmpFile);
    return {
      hostId: host.id,
      filePath,
      fileName,
      ok: true,
      sizeBytes: buf.length,
      mimeType,
      base64: buf.toString("base64")
    };
  } finally {
    try {
      fs.rmSync(tmpFile, { force: true });
    } catch {
      // Ignore cleanup error
    }
  }
}

/**
 * G1: Downloads a remote file (any size, text or binary) directly to local disk (defaults to `~/Downloads/<fileName>`).
 */
export async function downloadRemoteFileToLocal(
  host: FleetHost,
  rawFilePath: string,
  customLocalPath?: string
): Promise<RemoteFileLocalSaveResult> {
  const filePath = normalizeRemotePosixPath(rawFilePath);
  const fileName = path.posix.basename(filePath) || "download";
  const destPath = resolveUniqueLocalDownloadPath(fileName, customLocalPath);

  // Support mock SSH test environments when custom SSH binary is injected without a custom SCP binary
  if (process.env.FLEET_OPS_SSH_BIN && !process.env.FLEET_OPS_SCP_BIN) {
    const bytesRes = await downloadRemoteFileBytes(host, filePath, MAX_BROWSER_DOWNLOAD_BYTES);
    if (!bytesRes.ok) {
      return {
        hostId: host.id,
        remotePath: filePath,
        localPath: destPath,
        fileName,
        ok: false,
        error: bytesRes.error
      };
    }
    fs.mkdirSync(path.dirname(destPath), { recursive: true });
    const buf = Buffer.from(bytesRes.base64 ?? "", "base64");
    fs.writeFileSync(destPath, buf);
    return {
      hostId: host.id,
      remotePath: filePath,
      localPath: destPath,
      fileName,
      ok: true,
      sizeBytes: buf.length
    };
  }

  const scpRes = await transferFileScp(host, "download", destPath, filePath, 120_000);
  if (!scpRes.ok) {
    return {
      hostId: host.id,
      remotePath: filePath,
      localPath: destPath,
      fileName,
      ok: false,
      error: (scpRes.stderr || `SCP exited with code ${scpRes.exitCode}`).trim()
    };
  }

  const sizeBytes = fs.existsSync(destPath) ? fs.statSync(destPath).size : undefined;
  return {
    hostId: host.id,
    remotePath: filePath,
    localPath: destPath,
    fileName,
    ok: true,
    sizeBytes
  };
}
