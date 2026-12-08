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

  // Parse tokens after `ssh` to skip flags and destination host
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

export function evaluatePreToolUse(payload: PreToolUsePayload): HookDecision {
  const toolName = payload.toolCall?.name ?? "";
  const rawArgs = payload.toolCall?.args ?? {};

  // Unwrap lazy-loaded `call_mcp_tool` wrapper if used
  const effectiveTool =
    toolName === "call_mcp_tool" && typeof rawArgs.ToolName === "string"
      ? rawArgs.ToolName
      : toolName;
  const effectiveArgs =
    toolName === "call_mcp_tool" && rawArgs.Arguments && typeof rawArgs.Arguments === "object"
      ? (rawArgs.Arguments as Record<string, unknown>)
      : rawArgs;

  // 1. Inspect Fleet Ops MCP command execution (`fleet_exec`)
  if (effectiveTool === "fleet_exec" || effectiveTool.endsWith("_fleet_exec")) {
    const cmd = typeof effectiveArgs.command === "string" ? effectiveArgs.command : "";
    const verdict = classifyCommand(cmd);
    if (verdict.tier === "CRITICAL_BLOCKED") {
      return {
        decision: "deny",
        reason: `🛑 Fleet Ops 安全护栏硬拦截 [${verdict.matchedRule}]：${verdict.reason}`
      };
    }
    if (verdict.tier === "MUTATING_CONFIRM" && effectiveArgs.confirmMutating === true) {
      const targets = Array.isArray(effectiveArgs.targets)
        ? effectiveArgs.targets.join(", ")
        : "远程主机";
      return {
        decision: "ask",
        reason: `Fleet Ops 即将对 [${targets}] 执行远程变更命令：${cmd}（${verdict.reason}）`
      };
    }
    return { decision: "allow" };
  }

  // 2. Inspect Fleet Ops SFTP writes/uploads (`fleet_sftp_transfer`)
  if (
    effectiveTool === "fleet_sftp_transfer" ||
    effectiveTool.endsWith("_fleet_sftp_transfer")
  ) {
    const op = typeof effectiveArgs.operation === "string" ? effectiveArgs.operation : "";
    const remotePath =
      typeof effectiveArgs.remotePath === "string" ? effectiveArgs.remotePath : "";
    if (op === "upload" || op === "write_text") {
      const verdict = classifyRemoteWritePath(remotePath);
      if (verdict.tier === "CRITICAL_BLOCKED") {
        return {
          decision: "deny",
          reason: `🛑 Fleet Ops SFTP 安全护栏硬拦截：${verdict.reason}`
        };
      }
      if (effectiveArgs.confirmMutating === true) {
        return {
          decision: "ask",
          reason: `Fleet Ops 即将写入远程文件 ${remotePath}（操作：${op}）`
        };
      }
    }
    return { decision: "allow" };
  }

  // 3. Guard raw terminal `run_command` calls that invoke ssh/scp/sftp/rsync directly
  if (toolName === "run_command") {
    const cmdLine =
      typeof rawArgs.CommandLine === "string" ? rawArgs.CommandLine : "";
    // Also check every segment in case ssh is chained after `&&` or `;`
    const parsed = extractRawSshRemoteCommand(cmdLine);
    if (parsed.isRemoteCli) {
      if (parsed.tool === "ssh" && parsed.remoteCommand) {
        const verdict = classifyCommand(parsed.remoteCommand);
        if (verdict.tier === "CRITICAL_BLOCKED") {
          return {
            decision: "deny",
            reason: `🛑 Fleet Ops 安全钩子拦截了终端直接执行的高危 SSH 命令 [${verdict.matchedRule}]：${verdict.reason}`
          };
        }
        if (verdict.tier === "MUTATING_CONFIRM") {
          return {
            decision: "ask",
            reason: `检测到通过终端直接执行远程 SSH 变更命令（${verdict.reason}）。建议改用 Fleet Ops 工具以纳入只读保护与审计日志。`
          };
        }
      } else if (parsed.tool === "scp" || parsed.tool === "sftp" || parsed.tool === "rsync") {
        return {
          decision: "ask",
          reason: `检测到通过终端直接调用 ${parsed.tool} 传输文件，请确认目标路径无误（推荐使用 fleet_sftp_transfer 自动创建备份与记录审计）。`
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
    // Fail safe without crashing the agent loop on malformed JSON
    process.stdout.write(JSON.stringify({ decision: "allow" }) + "\n");
  }
}

// Run CLI handler only when invoked directly as script
if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
