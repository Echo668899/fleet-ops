import type { FleetHost } from "./inventory.js";
import { execOnHost, shellQuote } from "./ssh.js";

export interface RemoteJobStatus {
  jobId: string;
  hostId: string;
  state: "running" | "completed" | "failed" | "not_found";
  pid?: number;
  runner?: "tmux" | "nohup";
  startedAt?: string;
  exitCode?: number | null;
  label?: string;
  logTail?: string;
}

function sanitizeJobId(raw: string): string {
  const cleaned = raw.trim().replace(/[^A-Za-z0-9_-]/g, "");
  if (!cleaned) {
    throw new Error("Invalid jobId.");
  }
  return cleaned.slice(0, 48);
}

export async function startRemoteBackgroundJob(
  host: FleetHost,
  command: string,
  label?: string
): Promise<RemoteJobStatus> {
  const jobId = `job_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const jobDir = `/tmp/.fleetops-jobs/${jobId}`;
  const safeLabel = (label?.trim() || command.slice(0, 60)).replace(/[\r\n]/g, " ");

  const runnerScript = [
    `#!/bin/sh`,
    `echo $$ > ${shellQuote(`${jobDir}/pid`)}`,
    `(${command}) >> ${shellQuote(`${jobDir}/out.log`)} 2>&1`,
    `EC=$?`,
    `echo "$EC" > ${shellQuote(`${jobDir}/exit_code`)}`,
    `exit "$EC"`
  ].join("\n");

  const bootstrapCmd = [
    `mkdir -p -m 700 /tmp/.fleetops-jobs ${shellQuote(jobDir)}`,
    `cat > ${shellQuote(`${jobDir}/run.sh`)}`,
    `chmod 700 ${shellQuote(`${jobDir}/run.sh`)}`,
    `printf '%s\\n' ${shellQuote(new Date().toISOString())} > ${shellQuote(`${jobDir}/started_at`)}`,
    `printf '%s\\n' ${shellQuote(safeLabel)} > ${shellQuote(`${jobDir}/label`)}`,
    `if command -v tmux >/dev/null 2>&1; then`,
    `  echo "tmux" > ${shellQuote(`${jobDir}/runner`)}`,
    `  tmux new-session -d -s ${shellQuote(`fo_${jobId}`)} "sh ${jobDir}/run.sh"`,
    `  sleep 0.1 2>/dev/null || true`,
    `else`,
    `  echo "nohup" > ${shellQuote(`${jobDir}/runner`)}`,
    `  nohup sh ${shellQuote(`${jobDir}/run.sh`)} </dev/null >/dev/null 2>&1 &`,
    `  sleep 0.1 2>/dev/null || true`,
    `fi`,
    `PID=$(cat ${shellQuote(`${jobDir}/pid`)} 2>/dev/null || echo "")`,
    `RUNNER=$(cat ${shellQuote(`${jobDir}/runner`)} 2>/dev/null || echo "nohup")`,
    `echo "JOB_STARTED|$PID|$RUNNER"`
  ].join("\n");

  const res = await execOnHost(host, bootstrapCmd, {
    timeoutMs: 15_000,
    stdinData: Buffer.from(runnerScript, "utf8")
  });

  if (!res.ok) {
    throw new Error(res.stderr.trim() || `Failed to launch background job on ${host.id}`);
  }

  const line = res.stdout
    .split(/\r?\n/)
    .find((l) => l.startsWith("JOB_STARTED|"));
  const parts = line ? line.split("|") : [];
  const pid = parts[1] ? Number.parseInt(parts[1], 10) || undefined : undefined;
  const runner = parts[2] === "tmux" ? "tmux" : "nohup";

  return {
    jobId,
    hostId: host.id,
    state: "running",
    pid,
    runner,
    startedAt: new Date().toISOString(),
    label: safeLabel
  };
}

export async function queryRemoteBackgroundJob(
  host: FleetHost,
  rawJobId: string,
  tailLines = 60
): Promise<RemoteJobStatus> {
  const jobId = sanitizeJobId(rawJobId);
  const jobDir = `/tmp/.fleetops-jobs/${jobId}`;
  const lines = Math.max(5, Math.min(400, tailLines));

  const cmd = [
    `if [ ! -d ${shellQuote(jobDir)} ]; then echo "STATE=not_found"; exit 0; fi`,
    `PID=$(cat ${shellQuote(`${jobDir}/pid`)} 2>/dev/null || echo "")`,
    `EC=$(cat ${shellQuote(`${jobDir}/exit_code`)} 2>/dev/null || echo "")`,
    `RUNNER=$(cat ${shellQuote(`${jobDir}/runner`)} 2>/dev/null || echo "nohup")`,
    `STARTED=$(cat ${shellQuote(`${jobDir}/started_at`)} 2>/dev/null || echo "")`,
    `LABEL=$(cat ${shellQuote(`${jobDir}/label`)} 2>/dev/null || echo "")`,
    `ALIVE=0`,
    `if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then ALIVE=1; fi`,
    `echo "PID=$PID"`,
    `echo "EC=$EC"`,
    `echo "ALIVE=$ALIVE"`,
    `echo "RUNNER=$RUNNER"`,
    `echo "STARTED=$STARTED"`,
    `echo "LABEL=$LABEL"`,
    `echo "===LOG==="`,
    `tail -n ${lines} ${shellQuote(`${jobDir}/out.log`)} 2>/dev/null || true`
  ].join("\n");

  const res = await execOnHost(host, cmd, { timeoutMs: 12_000 });
  if (!res.ok) {
    throw new Error(res.stderr.trim() || `Failed to query job ${jobId} on ${host.id}`);
  }

  if (res.stdout.includes("STATE=not_found")) {
    return { jobId, hostId: host.id, state: "not_found" };
  }

  const [headerPart, logPart = ""] = res.stdout.split("===LOG===\n");
  const kv = new Map<string, string>();
  for (const row of headerPart.split(/\r?\n/)) {
    const idx = row.indexOf("=");
    if (idx > 0) kv.set(row.slice(0, idx), row.slice(idx + 1));
  }

  const pid = kv.get("PID") ? Number.parseInt(kv.get("PID")!, 10) || undefined : undefined;
  const ecStr = kv.get("EC") ?? "";
  const exitCode = ecStr !== "" ? Number.parseInt(ecStr, 10) : null;
  const alive = kv.get("ALIVE") === "1";

  let state: RemoteJobStatus["state"] = "running";
  if (!alive) {
    if (exitCode === 0) state = "completed";
    else state = "failed";
  }

  return {
    jobId,
    hostId: host.id,
    state,
    pid,
    runner: kv.get("RUNNER") === "tmux" ? "tmux" : "nohup",
    startedAt: kv.get("STARTED") || undefined,
    exitCode,
    label: kv.get("LABEL") || undefined,
    logTail: logPart.trimEnd()
  };
}

export async function listRemoteBackgroundJobs(host: FleetHost): Promise<RemoteJobStatus[]> {
  const cmd = [
    `if [ ! -d /tmp/.fleetops-jobs ]; then exit 0; fi`,
    `for d in /tmp/.fleetops-jobs/job_*; do`,
    `  [ -d "$d" ] || continue`,
    `  JID=$(basename "$d")`,
    `  PID=$(cat "$d/pid" 2>/dev/null || echo "")`,
    `  EC=$(cat "$d/exit_code" 2>/dev/null || echo "")`,
    `  RUNNER=$(cat "$d/runner" 2>/dev/null || echo "nohup")`,
    `  STARTED=$(cat "$d/started_at" 2>/dev/null || echo "")`,
    `  LABEL=$(cat "$d/label" 2>/dev/null || echo "")`,
    `  ALIVE=0`,
    `  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then ALIVE=1; fi`,
    `  echo "$JID|$PID|$EC|$ALIVE|$RUNNER|$STARTED|$LABEL"`,
    `done`
  ].join("\n");

  const res = await execOnHost(host, cmd, { timeoutMs: 12_000 });
  if (!res.ok) return [];

  const items: RemoteJobStatus[] = [];
  for (const line of res.stdout.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [jobId, pidStr, ecStr, aliveStr, runner, startedAt, label] = line.split("|");
    if (!jobId) continue;
    const exitCode = ecStr !== "" ? Number.parseInt(ecStr, 10) : null;
    const alive = aliveStr === "1";
    const state: RemoteJobStatus["state"] = alive
      ? "running"
      : exitCode === 0
        ? "completed"
        : "failed";
    items.push({
      jobId,
      hostId: host.id,
      state,
      pid: pidStr ? Number.parseInt(pidStr, 10) || undefined : undefined,
      runner: runner === "tmux" ? "tmux" : "nohup",
      startedAt: startedAt || undefined,
      exitCode,
      label: label || undefined
    });
  }

  return items.reverse();
}

export async function killRemoteBackgroundJob(
  host: FleetHost,
  rawJobId: string
): Promise<{ killed: boolean; message: string }> {
  const jobId = sanitizeJobId(rawJobId);
  const jobDir = `/tmp/.fleetops-jobs/${jobId}`;
  const cmd = [
    `if [ ! -d ${shellQuote(jobDir)} ]; then echo "NOT_FOUND"; exit 0; fi`,
    `if command -v tmux >/dev/null 2>&1; then tmux kill-session -t ${shellQuote(`fo_${jobId}`)} 2>/dev/null || true; fi`,
    `PID=$(cat ${shellQuote(`${jobDir}/pid`)} 2>/dev/null || echo "")`,
    `if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then kill -TERM "$PID" 2>/dev/null || true; fi`,
    `echo "143" > ${shellQuote(`${jobDir}/exit_code`)}`,
    `echo "KILLED_OK"`
  ].join("\n");

  const res = await execOnHost(host, cmd, { timeoutMs: 10_000 });
  if (!res.ok) {
    return { killed: false, message: res.stderr.trim() || "Failed to terminate job." };
  }
  if (res.stdout.includes("NOT_FOUND")) {
    return { killed: false, message: `Job ${jobId} not found on ${host.id}.` };
  }
  return { killed: true, message: `Terminated background job ${jobId} on ${host.id}.` };
}
