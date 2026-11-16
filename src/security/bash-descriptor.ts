import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { JsonValue } from "../jev/types.js";

export interface BashDescriptorInput {
  sessionId: string; toolCallId: string; toolName?: string; command: string; cwd: string;
  timeoutSeconds?: number; deadlineMs?: number; cancellation?: "signal" | "none";
  shellPath?: string; shellArgs?: readonly string[]; commandPrefix?: string;
  environment?: NodeJS.ProcessEnv;
}
export interface BashExecutionDescriptor {
  readonly version: 1; readonly sessionId: string; readonly toolCallId: string; readonly toolName: "bash";
  readonly command: string; readonly shellPath: string; readonly shellArgs: readonly string[];
  readonly cwd: string; readonly environment: Readonly<Record<string, string>>;
  readonly commandPrefix: string; readonly timeoutSeconds?: number; readonly deadlineMs?: number;
  /** Effective absolute deadline used by the final pre-spawn check. */
  readonly effectiveDeadlineMs?: number;
  readonly cancellation: "signal" | "none"; readonly processTree: "taskkill" | "process-group" | "none";
  readonly processControlPath?: string;
  readonly fingerprint: string;
}

function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value as Record<string, unknown>).sort().map(k => `${JSON.stringify(k)}:${canonical((value as Record<string, unknown>)[k])}`).join(",")}}`;
}
function freezeDeep<T>(value: T): T {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value as Record<string, unknown>)) freezeDeep(child);
  }
  return value;
}
function trustedWindowsRoot(): string | undefined {
  if (process.platform !== "win32") return undefined;
  // Do not treat SystemRoot/WINDIR as a trust anchor: both are inherited
  // process inputs. The controlled profile intentionally uses the canonical
  // Windows installation root and verifies the binaries below it.
  const root = path.win32.normalize("C:\\Windows");
  return fs.existsSync(path.win32.join(root, "System32", "cmd.exe")) ? root : undefined;
}
function defaultShell(): { path: string; args: string[]; tree: BashExecutionDescriptor["processTree"]; processControlPath?: string; root?: string } | undefined {
  if (process.platform === "win32") {
    const root = trustedWindowsRoot();
    if (!root) return undefined;
    const shell = path.join(root, "System32", "cmd.exe");
    const taskkill = path.join(root, "System32", "taskkill.exe");
    return fs.existsSync(taskkill) ? { path: shell, args: ["/d", "/s", "/c"], tree: "taskkill", processControlPath: taskkill, root } : undefined;
  }
  const shell = "/bin/bash";
  return fs.existsSync(shell) ? { path: shell, args: ["--noprofile", "--norc", "-c"], tree: "process-group" } : undefined;
}
function safeEnvironment(source: NodeJS.ProcessEnv | undefined, windowsRoot?: string): Readonly<Record<string, string>> {
  const result: Record<string, string> = {};
  if (process.platform === "win32") {
    if (!windowsRoot) return result;
    const systemDrive = path.parse(windowsRoot).root.replace(/\\$/, "");
    // Do not derive process-control configuration from TMP/TEMP or other
    // inherited variables. A fixed directory keeps the controlled profile
    // deterministic; commands do not receive the host's temporary path.
    const temp = path.win32.join(windowsRoot, "Temp");
    Object.assign(result, {
      SystemRoot: windowsRoot, WINDIR: windowsRoot,
      ComSpec: path.win32.join(windowsRoot, "System32", "cmd.exe"),
      SystemDrive: systemDrive, TEMP: temp, TMP: temp,
      PATHEXT: ".COM;.EXE;.BAT;.CMD",
    });
    return result;
  }
  // PATH is fixed rather than inherited: commands invoked by the controlled
  // shell must not resolve through caller-controlled directories. The value is
  // part of the descriptor and therefore part of approval/fingerprint binding.
  result.PATH = "/usr/bin:/bin";
  for (const name of ["HOME", "TMPDIR", "LANG", "LC_ALL"]) {
    const value = source?.[name];
    if (value !== undefined && value !== "") result[name] = value;
  }
  // Never copy startup hooks, shell functions, credentials, or Pi metadata.
  for (const name of Object.keys(result)) if (/^(BASH_ENV|ENV|SHELLOPTS|BASHOPTS|CDPATH|PROMPT_COMMAND|PS4|BASH_FUNC_|PI_)/.test(name)) delete result[name];
  return result;
}
export function buildBashDescriptor(input: BashDescriptorInput): BashExecutionDescriptor {
  if (!input.sessionId || !input.toolCallId || input.toolName && input.toolName !== "bash") throw new Error("invalid bash identity");
  if (!path.isAbsolute(input.cwd) || typeof input.command !== "string") throw new Error("invalid bash descriptor");
  // Shell selection and invocation flags are security policy, not caller
  // parameters. Reject overrides rather than allowing an exported builder to
  // represent an arbitrary executable or startup mode.
  if (input.shellPath !== undefined || input.shellArgs !== undefined) throw new Error("custom shell configuration is not supported");
  const shell = defaultShell();
  if (!shell || !path.isAbsolute(shell.path) || !fs.existsSync(shell.path)) throw new Error("controlled shell unavailable");
  const args = [...shell.args];
  const timeoutSeconds = input.timeoutSeconds;
  if (timeoutSeconds !== undefined && (!Number.isFinite(timeoutSeconds) || timeoutSeconds <= 0)) throw new Error("invalid timeout");
  if (input.deadlineMs !== undefined && (!Number.isFinite(input.deadlineMs) || input.deadlineMs <= Date.now())) throw new Error("invalid deadline");
  if (input.cancellation !== undefined && input.cancellation !== "signal" && input.cancellation !== "none") throw new Error("invalid cancellation");
  const descriptor = {
    version: 1 as const, sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: "bash" as const,
    command: input.command, shellPath: shell.path, shellArgs: args, cwd: path.resolve(input.cwd),
    environment: safeEnvironment(input.environment, shell.root), commandPrefix: input.commandPrefix ?? "",
    ...(timeoutSeconds === undefined ? {} : { timeoutSeconds }), ...(input.deadlineMs === undefined ? {} : { deadlineMs: input.deadlineMs }),
    ...((timeoutSeconds !== undefined || input.deadlineMs !== undefined) ? { effectiveDeadlineMs: Math.min(...[input.deadlineMs, timeoutSeconds === undefined ? undefined : Date.now() + timeoutSeconds * 1000].filter((v): v is number => v !== undefined)) } : {}),
    cancellation: input.cancellation ?? "signal", processTree: shell.tree,
    ...(shell.processControlPath ? { processControlPath: shell.processControlPath } : {}),
  } as Omit<BashExecutionDescriptor, "fingerprint">;
  const fingerprint = createHash("sha256").update(canonical(descriptor)).digest("hex");
  return freezeDeep({ ...descriptor, fingerprint });
}
export function descriptorFingerprint(descriptor: BashExecutionDescriptor | Omit<BashExecutionDescriptor, "fingerprint">): string {
  const { fingerprint: _ignored, ...withoutFingerprint } = descriptor as BashExecutionDescriptor;
  return createHash("sha256").update(canonical(withoutFingerprint)).digest("hex");
}
function redact(text: string): string {
  let value = text;
  // Approval text is a display boundary, not a shell parser. Redact
  // conservatively before displaying common shell forms so credentials are
  // not exposed through inline assignments, env/export, or headers.
  value = value.replace(/((?:token|password|secret|api[_-]?key|authorization|credential|cookie)\s*=\s*)(["']?)([^\s;&"']+)\2/gi, "$1[REDACTED]");
  value = value.replace(/((?:^|[;&|\n]\s*)(?:env\s+|export\s+)?[A-Za-z_][A-Za-z0-9_]*(?:token|password|secret|key|credential|cookie|auth)[A-Za-z0-9_]*\s*=\s*)(["']?)([^\s;&"']+)\2/gi, "$1[REDACTED]");
  value = value.replace(/((?:--?)(?:token|password|secret|api[_-]?key|authorization|credential|cookie)(?:[=\s]+))(["']?)([^\s;&"']+)\2/gi, "$1[REDACTED]");
  value = value.replace(/((?:-H|--header)\s+["']?(?:Authorization|(?:X-)?Api[- ]?Key|Cookie)\s*:\s*)(?:Bearer\s+)?[^"'\s]+(["']?)/gi, "$1[REDACTED]$2");
  value = value.replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]");
  value = value.replace(/(https?:\/\/)([^\s/@:]+):([^\s/@]+)@/gi, "$1[REDACTED]:[REDACTED]@");
  return value;
}
export function bashApprovalDisplay(d: BashExecutionDescriptor): string {
  const env = Object.keys(d.environment).map(k => `${k}=[REDACTED]`).join(", ");
  return [`Tool: bash`, `Descriptor version: ${d.version}`, `Session: ${d.sessionId}`, `Call: ${d.toolCallId}`, `Working directory: ${d.cwd}`, `Executable: ${d.shellPath}`, `Arguments: ${JSON.stringify(d.shellArgs)}`, `Command: ${redact(d.commandPrefix ? `${d.commandPrefix}\n${d.command}` : d.command)}`, `Environment: names shown; values redacted: ${env || "[empty]"}`, `Timeout: ${d.timeoutSeconds ?? "none"}`, `Deadline: ${d.deadlineMs ?? "none"}`, `Effective deadline: ${d.effectiveDeadlineMs ?? "none"}`, `Cancellation: ${d.cancellation}`, `Process tree: ${d.processTree}`, `Process control path: ${d.processControlPath ?? "none"}`, `Descriptor fingerprint: ${d.fingerprint}`].join("\n");
}
export function descriptorAsJson(d: BashExecutionDescriptor): JsonValue { return JSON.parse(JSON.stringify(d)) as JsonValue; }
