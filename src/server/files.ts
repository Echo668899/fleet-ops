import path from "node:path";
import { createUnifiedDiff } from "../shared/diff.js";
import { redactSecrets } from "../shared/redact.js";
import type { FleetHost } from "./inventory.js";
import { execOnHost, shellQuote, writeRemoteFile } from "./ssh.js";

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
