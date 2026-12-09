import { classifyCommand, classifyRemoteWritePath } from "../shared/safety.js";

interface PreToolUsePayload {
  toolCall?: {
    id?: string;
    name?: string;
    args?: Record<string, unknown>;
  };
}

interface HookDecision {
  decision: "allow" | "deny" | "ask" | "force_ask";
  reason?: string;
}

/**
 * Extracts a trailing remote command from a raw `ssh [options] [user@]host <remote_cmd>` invocation.
 */
export function extractRawSshRemoteCommand(commandLine: string): {
  isRemoteCli: boolean;
  tool?: "ssh" | "scp" | "sftp" | "rsync";
  remoteCommand?: string;
} {
  const trimmed = commandLine.trim();
  const firstMatch = trimmed.match(/^(?:sudo\s+)?(ssh|scp|sftp|rsync)\b(.*)$/s);
  if (!firstMatch) {
    return { isRemoteCli: false };
  }

  const bin = firstMatch[1] as "ssh" | "scp" | "sftp" | "rsync";
  if (bin !== "ssh") {
    return { isRemoteCli: true, tool: bin };
  }

  const rest = firstMatch[2].trim();
  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && /\s/.test(ch)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (current) tokens.push(current);

  const flagsWithArg = new Set([
    "-b",
    "-B",
    "-c",
    "-D",
    "-E",
    "-e",
    "-F",
    "-I",
    "-i",
    "-J",
    "-L",
    "-l",
    "-m",
    "-O",
    "-o",
    "-p",
    "-Q",
    "-R",
    "-S",
    "-W",
    "-w"
  ]);

  let i = 0;
  let foundHost = false;
  while (i < tokens.length) {
    const tok = tokens[i];
    if (tok === "--") {
      i++;
      if (i < tokens.length) {
        foundHost = true;
        i++;
      }
      break;
    }
    if (flagsWithArg.has(tok)) {
      i += 2;
      continue;
    }
    if (tok.startsWith("-")) {
      i++;
      continue;
    }
    foundHost = true;
    i++;
    break;
  }

  if (!foundHost || i >= tokens.length) {
    return { isRemoteCli: true, tool: "ssh" };
  }

  return {
    isRemoteCli: true,
    tool: "ssh",
    remoteCommand: tokens.slice(i).join(" ")
  };
}

function matchesTool(effectiveTool: string, name: string): boolean {
  return effectiveTool === name || effectiveTool.endsWith(`_${name}`);
}

export function evaluatePreToolUse(payload: PreToolUsePayload): HookDecision {
  const toolName = payload.toolCall?.name ?? "";
  const rawArgs = payload.toolCall?.args ?? {};

  const effectiveTool =
    toolName === "call_mcp_tool" && typeof rawArgs.ToolName === "string"
      ? rawArgs.ToolName
      : toolName;
  const effectiveArgs =
    toolName === "call_mcp_tool" && rawArgs.Arguments && typeof rawArgs.Arguments === "object"
      ? (rawArgs.Arguments as Record<string, unknown>)
      : rawArgs;

  // 1. Inspect Fleet Ops MCP command execution (`fleet_exec`)
  if (matchesTool(effectiveTool, "fleet_exec")) {
    const cmd = typeof effectiveArgs.command === "string" ? effectiveArgs.command : "";
    const verdict = classifyCommand(cmd, "en");
    if (verdict.tier === "CRITICAL_BLOCKED") {
      return {
        decision: "deny",
        reason: `🛑 Fleet Ops Safety Guardrail blocked [${verdict.matchedRule}]: ${verdict.reason}`
      };
    }
    if (verdict.tier === "MUTATING_CONFIRM" && effectiveArgs.confirmMutating === true) {
      const targets = Array.isArray(effectiveArgs.targets)
        ? effectiveArgs.targets.join(", ")
        : "remote hosts";
      return {
        decision: "ask",
        reason: `Fleet Ops is about to execute a mutating command on [${targets}]: ${cmd} (${verdict.reason})`
      };
    }
    return { decision: "allow" };
  }

  // 2. Inspect Fleet Ops SFTP writes/uploads/rollbacks (`fleet_sftp_transfer`)
  if (matchesTool(effectiveTool, "fleet_sftp_transfer")) {
    const op = typeof effectiveArgs.operation === "string" ? effectiveArgs.operation : "";
    const remotePath =
      typeof effectiveArgs.remotePath === "string" ? effectiveArgs.remotePath : "";
    if (op === "upload" || op === "write_text" || op === "rollback") {
      const verdict = classifyRemoteWritePath(remotePath, "en");
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `🛑 Fleet Ops SFTP Safety Guardrail blocked: ${verdict.reason}`
        };
      }
      if (effectiveArgs.confirmMutating === true) {
        return {
          decision: "ask",
          reason: `Fleet Ops is about to modify remote path ${remotePath} (operation: ${op}).`
        };
      }
    }
    return { decision: "allow" };
  }

  // 2b. Inspect Fleet Ops Atomic Config Deploy (`fleet_atomic_deploy`)
  if (matchesTool(effectiveTool, "fleet_atomic_deploy")) {
    const remotePath =
      typeof effectiveArgs.remotePath === "string" ? effectiveArgs.remotePath : "";
    const pathVerdict = classifyRemoteWritePath(remotePath, "en");
    if (pathVerdict.tier === "CRITICAL_BLOCKED") {
      return {
        decision: "deny",
        reason: `🛑 Fleet Ops Atomic Deploy blocked critical path: ${pathVerdict.reason}`
      };
    }
    for (const cmdKey of ["validateCommand", "reloadCommand"]) {
      const cmdVal =
        typeof effectiveArgs[cmdKey] === "string" ? (effectiveArgs[cmdKey] as string) : "";
      if (cmdVal) {
        const cmdVerdict = classifyCommand(cmdVal, "en");
        if (cmdVerdict.tier === "CRITICAL_BLOCKED") {
          return {
            decision: "deny",
            reason: `🛑 Fleet Ops Atomic Deploy blocked destructive ${cmdKey}: ${cmdVerdict.reason}`
          };
        }
      }
    }
    if (effectiveArgs.confirmMutating === true) {
      return {
        decision: "ask",
        reason: `Fleet Ops is about to deploy configuration to ${remotePath}.`
      };
    }
    return { decision: "allow" };
  }

  // 2c. Inspect Fleet Ops Background Jobs (`fleet_bg_job`)
  if (matchesTool(effectiveTool, "fleet_bg_job")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    if (action === "start") {
      const cmd = typeof effectiveArgs.command === "string" ? effectiveArgs.command : "";
      const verdict = classifyCommand(cmd, "en");
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `🛑 Fleet Ops Background Job Guardrail blocked [${verdict.matchedRule}]: ${verdict.reason}`
        };
      }
      if (verdict.tier === "MUTATING_CONFIRM" && effectiveArgs.confirmMutating === true) {
        return {
          decision: "ask",
          reason: `Fleet Ops is about to launch background job on ${String(effectiveArgs.hostId ?? "remote host")}: ${cmd}`
        };
      }
    } else if (action === "kill" && effectiveArgs.confirmMutating === true) {
      return {
        decision: "ask",
        reason: `Fleet Ops is about to terminate background job ${String(effectiveArgs.jobId ?? "")} on ${String(effectiveArgs.hostId ?? "remote host")}.`
      };
    }
    return { decision: "allow" };
  }

  // 2d. G1: Visual SFTP File Explorer writes (`fleet_files`)
  if (matchesTool(effectiveTool, "fleet_files")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    if (action === "write") {
      const remotePath =
        typeof effectiveArgs.remotePath === "string" ? effectiveArgs.remotePath : "";
      const verdict = classifyRemoteWritePath(remotePath, "en");
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `🛑 Fleet Ops File Editor Guardrail blocked: ${verdict.reason}`
        };
      }
      if (effectiveArgs.confirmMutating === true) {
        return {
          decision: "ask",
          reason: `Fleet Ops is about to save edits to ${remotePath} on ${String(effectiveArgs.hostId ?? "remote host")}.`
        };
      }
    }
    return { decision: "allow" };
  }

  // 2e. G2: Command Snippets (`fleet_snippets`)
  if (matchesTool(effectiveTool, "fleet_snippets")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    const cmd = typeof effectiveArgs.command === "string" ? effectiveArgs.command : "";
    if ((action === "save" || action === "run") && cmd) {
      const verdict = classifyCommand(cmd, "en");
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `🛑 Fleet Ops Snippet Guardrail blocked [${verdict.matchedRule}]: ${verdict.reason}`
        };
      }
    }
    if (action === "run" && effectiveArgs.confirmMutating === true) {
      return {
        decision: "ask",
        reason: `Fleet Ops is about to execute mutating snippet "${String(effectiveArgs.snippetId ?? "")}".`
      };
    }
    return { decision: "allow" };
  }

  // 2f. G3: Disk Space Cleanup (`fleet_disk_cleanup`)
  if (matchesTool(effectiveTool, "fleet_disk_cleanup")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    if (action === "clean" && effectiveArgs.confirmMutating === true) {
      const cats = Array.isArray(effectiveArgs.categories)
        ? effectiveArgs.categories.join(", ")
        : "selected categories";
      return {
        decision: "ask",
        reason: `Fleet Ops is about to clean disk categories [${cats}] on ${String(effectiveArgs.hostId ?? "remote host")}.`
      };
    }
    return { decision: "allow" };
  }

  // 2g. G5: Container & Service Lifecycle Control (`fleet_container_service_action`)
  if (matchesTool(effectiveTool, "fleet_container_service_action")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    const targetType =
      typeof effectiveArgs.targetType === "string" ? effectiveArgs.targetType : "service";
    const targetName =
      typeof effectiveArgs.targetName === "string" ? effectiveArgs.targetName.trim() : "";

    if (
      action === "stop" &&
      targetType === "service" &&
      /^(ssh|sshd|networking|systemd-networkd|networkmanager)(\.service)?$/i.test(targetName)
    ) {
      return {
        decision: "deny",
        reason: `🛑 Fleet Ops Lifecycle Guardrail blocked stopping "${targetName}" to prevent remote SSH lockout.`
      };
    }
    if (
      (action === "restart" || action === "start" || action === "stop" || action === "reload") &&
      effectiveArgs.confirmMutating === true
    ) {
      return {
        decision: "ask",
        reason: `Fleet Ops is about to ${action} ${targetType} "${targetName}" on ${String(effectiveArgs.hostId ?? "remote host")}.`
      };
    }
    return { decision: "allow" };
  }

  // 2h. G7: Crontab Manager (`fleet_cron_manager`)
  if (matchesTool(effectiveTool, "fleet_cron_manager")) {
    const action = typeof effectiveArgs.action === "string" ? effectiveArgs.action : "";
    const cmd = typeof effectiveArgs.command === "string" ? effectiveArgs.command : "";
    if (action === "upsert" && cmd) {
      const verdict = classifyCommand(cmd, "en");
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `🛑 Fleet Ops Cron Guardrail blocked destructive cron command [${verdict.matchedRule}]: ${verdict.reason}`
        };
      }
    }
    if ((action === "upsert" || action === "remove") && effectiveArgs.confirmMutating === true) {
      return {
        decision: "ask",
        reason: `Fleet Ops is about to ${action} managed cron job "${String(effectiveArgs.idTag ?? "")}" on ${String(effectiveArgs.hostId ?? "remote host")}.`
      };
    }
    return { decision: "allow" };
  }

  // 3. Guard raw terminal `run_command` calls that invoke ssh/scp/sftp/rsync directly
  if (toolName === "run_command") {
    const cmdLine =
      typeof rawArgs.CommandLine === "string" ? rawArgs.CommandLine : "";
    const parsed = extractRawSshRemoteCommand(cmdLine);
    if (parsed.isRemoteCli) {
      if (parsed.tool === "ssh" && parsed.remoteCommand) {
        const verdict = classifyCommand(parsed.remoteCommand, "en");
        if (verdict.tier === "CRITICAL_BLOCKED") {
          return {
            decision: "deny",
            reason: `🛑 Fleet Ops PreToolUse hook blocked destructive raw SSH command [${verdict.matchedRule}]: ${verdict.reason}`
          };
        }
        if (verdict.tier === "MUTATING_CONFIRM") {
          return {
            decision: "ask",
            reason: `Detected direct terminal SSH state-changing command (${verdict.reason}). Prefer Fleet Ops MCP tools for read-only lock & audit enforcement.`
          };
        }
      } else if (parsed.tool === "scp" || parsed.tool === "sftp" || parsed.tool === "rsync") {
        return {
          decision: "ask",
          reason: `Detected direct terminal ${parsed.tool} file transfer. Please confirm target path (prefer fleet_sftp_transfer for automatic backups & audit logging).`
        };
      }
    }
  }

  return { decision: "allow" };
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function main() {
  const raw = await readStdin();
  if (!raw.trim()) {
    process.stdout.write(JSON.stringify({ decision: "allow" }) + "\n");
    return;
  }
  try {
    const payload = JSON.parse(raw) as PreToolUsePayload;
    const result = evaluatePreToolUse(payload);
    process.stdout.write(JSON.stringify(result) + "\n");
  } catch {
    process.stdout.write(JSON.stringify({ decision: "allow" }) + "\n");
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
