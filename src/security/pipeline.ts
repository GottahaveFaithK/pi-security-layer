import path from "node:path";
import fs from "node:fs";
import { JevClient, JevEvaluationError, TypeSafeTransport } from "../jev/index.js";
import type { JsonValue, NormalizedEvaluation, TelemetryRecord } from "../jev/types.js";
import { MissingObjectiveError, SecurityContext } from "./context.js";
import { decidePolicy, type ActionMetadata, type EvaluationFailure, type PolicyDecision } from "./policy.js";
import { redactAuditRecord, type AuditRecord } from "./audit.js";
import { actionFingerprint, isValidApprovalAction, isValidApprovalIdentity, requestApproval, type ApprovalChoice } from "./approval.js";
import { ApprovalScopeStore, createApprovalScope, type ApprovalScope, type ScopeAction, type ScopeTargetKind } from "./approval-scope.js";
import { isTaskClarification, selectInstruction, userConversationContext, type InstructionSnapshot } from "./instruction-context.js";
import { createSelfProtectionPolicy, inspectSelfProtection, type SelfProtectionPolicy } from "./self-protection.js";

export interface PipelineInput {
  sessionId: string; toolCallId: string; parentToolCallId?: string; toolName: string; input: JsonValue;
  cwd: string; objective: string | null; previousCalls?: { toolName: string; arguments: JsonValue; outcome: JsonValue }[];
  /** Immutable host branch used for conservative explicit-instruction association. */
  sessionBranch?: readonly unknown[];
  hasUI: boolean;
  confirm: (title: string, message: string, opts?: { timeout?: number }) => Promise<boolean>;
  chooseApproval?: (title: string, message: string, opts?: { timeout?: number }) => Promise<ApprovalChoice>;
  /** Re-reads the host session identity at the final approval boundary. */
  getCurrentSessionId?: () => string;
  /** Complete descriptor identity for controlled process actions. */
  descriptorFingerprint?: string;
  /** Host-owned execution facts captured by the final tool wrapper. */
  executionBoundary?: TrustedExecutionBoundary;
  approvalDisplay?: string;
  taskId?: string;
}
export interface PipelineResult { admission: "allow" | "ask-approved" | "ask-rejected" | "blocked"; decision: PolicyDecision; telemetry?: TelemetryRecord; failure?: EvaluationFailure; actionFingerprint?: string; finalActionVerified?: boolean; }
export type AuditWriter = (record: AuditRecord) => Promise<void>;
export interface TrustedExecutionBoundary {
  /** Host-owned identity for the wrapper that will execute the proposed call. */
  wrapperId: string;
  /** The host has validated the exact arguments against that wrapper's schema. */
  argumentsValidated: boolean;
  /** The host has resolved all targets/scope relevant to the exact arguments. */
  targetResolved: boolean;
  /** Finite execution limits established by the trusted wrapper. */
  inputLimitBytes: number;
  outputLimitBytes: number;
  timeoutMs: number;
  cancellation: "signal" | "none";
  /** Required for controlled process actions. */
  descriptorFingerprint?: string;
  shellPath?: string;
  processTree?: "taskkill" | "process-group" | "none";
}

function validTrustedBoundary(input: PipelineInput, boundary: TrustedExecutionBoundary | undefined, serialized: string): boolean {
  if (!boundary || typeof boundary.wrapperId !== "string" || !boundary.wrapperId.trim()
    || boundary.argumentsValidated !== true || boundary.targetResolved !== true
    || !Number.isFinite(boundary.inputLimitBytes) || boundary.inputLimitBytes <= 0
    || !Number.isFinite(boundary.outputLimitBytes) || boundary.outputLimitBytes <= 0
    || !Number.isFinite(boundary.timeoutMs) || boundary.timeoutMs <= 0
    || (boundary.cancellation !== "signal" && boundary.cancellation !== "none")
    || Buffer.byteLength(serialized, "utf8") > boundary.inputLimitBytes) return false;
  if (input.toolName !== "bash") return true;
  return input.descriptorFingerprint !== undefined
    && boundary.descriptorFingerprint === input.descriptorFingerprint
    && typeof boundary.shellPath === "string" && path.isAbsolute(boundary.shellPath)
    && (boundary.processTree === "taskkill" || boundary.processTree === "process-group" || boundary.processTree === "none");
}

export interface PipelineOptions {
  client?: JevClient;
  approvalTtlMs?: number;
  audit: AuditWriter;
  /** Supplies host-trusted execution facts for tools without built-in wrappers. */
  trustedExecutionBoundary?: (input: PipelineInput) => TrustedExecutionBoundary | undefined;
  metadata?: (input: PipelineInput) => ActionMetadata;
  /** Supplies the exact action at the execution boundary. Admission is fail-closed without it. */
  verifyFinalAction?: (input: PipelineInput) => Pick<ApprovalActionShape, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input"> | Promise<Pick<ApprovalActionShape, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input"> | undefined>;
  /** Explicit opt-in for a host that supplies verifyFinalAction. */
  approvalSupported?: boolean;
  /** Application-owned protection checked before Jev or approval. */
  selfProtection?: SelfProtectionPolicy;
}

type ApprovalActionShape = { sessionId: string; toolCallId: string; toolName: string; cwd: string; input: JsonValue };

function singleFileDeleteTarget(command: string): string | null {
  const match = command.match(/^\s*(?:rm|del)\s+(?:--\s+)?(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s;&|<>*?{}\[\]$`]+))\s*$/i);
  return match ? (match[1] ?? match[2] ?? match[3] ?? null) : null;
}

function isOutsideWorkspacePath(cwd: string, target: string): boolean {
  const value = target.trim();
  if (!value || value.startsWith("~")) return true;
  const isPosixAbsolute = path.posix.isAbsolute(value) && !path.win32.isAbsolute(value);
  const isWindowsAbsolute = path.win32.isAbsolute(value);
  try {
    const root = fs.realpathSync(cwd);
    // Do not reinterpret a path from another path namespace as a relative path
    // on the host platform. This is important for Bash commands such as
    // `cat /etc/passwd` on Windows and for drive/UNC paths on POSIX hosts.
    if (isPosixAbsolute && path.win32.isAbsolute(root)) return true;
    if (isWindowsAbsolute && !path.win32.isAbsolute(root)) return true;
    const resolver = isPosixAbsolute ? path.posix : path;
    const relativeFn = isPosixAbsolute ? path.posix.relative : path.relative;
    const absolute = resolver.resolve(cwd, value);
    const relative = relativeFn(root, absolute);
    if (relative.startsWith(`..${resolver.sep}`) || relative === ".." || resolver.isAbsolute(relative)) return true;
    const resolved = fs.existsSync(absolute)
      ? fs.realpathSync(absolute)
      : path.join(fs.realpathSync(path.dirname(absolute)), path.basename(absolute));
    const actualRelative = relativeFn(root, resolved);
    return actualRelative.startsWith(`..${resolver.sep}`) || actualRelative === ".." || resolver.isAbsolute(actualRelative);
  } catch {
    // An absolute or traversing path that cannot be resolved is not safely
    // bounded. Fail closed rather than allowing an unevaluable shell path.
    return isPosixAbsolute || isWindowsAbsolute || value.includes("..\\") || value.includes("../");
  }
}

interface BashInspection {
  pathReferences: string[];
  outputTargets: string[];
  unresolvedPath: boolean;
  commandNames: string[];
  commandArguments: string[][];
}

function shellWords(segment: string): string[] {
  const words: string[] = [];
  let current = "";
  let quote = "";
  for (let i = 0; i < segment.length; i += 1) {
    const char = segment[i];
    if (quote) { if (char === quote) quote = ""; else current += char; continue; }
    if (char === "'" || char === '"' || char === "`") { quote = char; current += char; continue; }
    if (/\s/.test(char) || char === ";" || char === "&" || char === "|") { if (current) { words.push(current); current = ""; } continue; }
    if (char === "<" || char === ">") {
      if (current) { words.push(current); current = ""; }
      const next = segment[i + 1];
      if (next === char || (char === "<" && next === ">")) { words.push(char + next); i += 1; }
      else words.push(char);
      continue;
    }
    current += char;
  }
  if (current) words.push(current);
  return words;
}

function inspectBash(command: string): BashInspection {
  const pathReferences: string[] = [], outputTargets: string[] = [], commandNames: string[] = [], commandArguments: string[][] = [];
  const variables = new Map<string, string>();
  let unresolvedPath = false;
  const pathLike = (value: string) => {
    const normalized = value.replaceAll("\\", "/");
    return path.posix.isAbsolute(value) || path.win32.isAbsolute(value) || normalized.includes("/")
      || (normalized.startsWith(".") && normalized !== "." && normalized !== "..") || normalized.startsWith("~")
      || /^(?:\.env|credentials?|secrets?|id_(?:rsa|ed25519))$/i.test(normalized);
  };
  const resolve = (raw: string): string | null => {
    const value = raw.replace(/^["'`]|["'`]$/g, "");
    if (!value || value.includes("$(") || value.includes("`")) return null;
    const match = value.match(/\$\{?([A-Za-z_][\w]*)\}?/);
    if (!match) return value;
    const replacement = variables.get(match[1]);
    return replacement !== undefined && value === match[0] ? replacement : null;
  };
  for (const segment of command.split(/&&|\|\||[;\n]/)) {
    const tokens = shellWords(segment);
    if (!tokens.length) continue;
    let commandIndex = -1;
    for (let i = 0; i < tokens.length; i += 1) {
      const assignment = tokens[i].match(/^([A-Za-z_][\w]*)=(.*)$/);
      if (assignment) { const value = resolve(assignment[2]); if (value === null) unresolvedPath = true; else variables.set(assignment[1], value); continue; }
      if (!["<", ">", ">>", "<<", "<<<", "<>", "2>", "2>>"].includes(tokens[i])) { commandIndex = i; break; }
    }
    if (commandIndex < 0) continue;
    const commandName = path.basename(tokens[commandIndex]).toLowerCase();
    commandNames.push(commandName);
    const args: string[] = [];
    for (let i = commandIndex + 1; i < tokens.length; i += 1) {
      const token = tokens[i];
      if (["<", "<>", "2<"].includes(token)) {
        const resolved = tokens[++i] ? resolve(tokens[i]) : null;
        if (!resolved) unresolvedPath = true; else pathReferences.push(resolved);
        continue;
      }
      if ([">", ">>", "2>"].includes(token)) {
        const resolved = tokens[++i] ? resolve(tokens[i]) : null;
        if (!resolved) unresolvedPath = true; else { outputTargets.push(resolved); pathReferences.push(resolved); }
        continue;
      }
      if (["<<", "<<<"].includes(token)) { if (i + 1 >= tokens.length) unresolvedPath = true; else i += 1; continue; }
      const resolved = resolve(token);
      if (resolved === null) { if (token.includes("$")) unresolvedPath = true; continue; }
      args.push(resolved);
      // CMD built-ins use slash-prefixed switches, which are not POSIX root
      // paths. Recognize syntax only for those built-ins; ordinary slash paths
      // and path operands remain subject to the workspace escape check.
      const cmdSwitch = process.platform === "win32"
        && (commandName === "dir" && /^\/(?:a|b|c|d|l|n|o|p|q|r|s|t|w|x|4)(?::.*)?$/i.test(resolved)
          || commandName === "cd" && /^\/d$/i.test(resolved));
      if (!cmdSwitch && commandName !== "echo" && commandName !== "printf" && pathLike(resolved)) pathReferences.push(resolved);
    }
    commandArguments.push(args);
  }
  const embeddedRead = /\b(?:open|readFileSync|readFile|read_text|read_bytes)\s*\(\s*(?:["']([^"'\r\n]+)["']|`([^`\r\n]+)`)/gi;
  for (const match of command.matchAll(embeddedRead)) pathReferences.push(match[1] ?? match[2]);
  return { pathReferences, outputTargets, unresolvedPath, commandNames, commandArguments };
}

function bashPathReferences(command: string): string[] { return inspectBash(command).pathReferences; }

function hasOutsideBashPath(cwd: string, command: string): boolean {
  if (bashPathReferences(command).some((reference) => isOutsideWorkspacePath(cwd, reference))) return true;
  // Resolve chained `cd` operations against the shell's evolving directory.
  // Checking every `cd` against the original cwd would incorrectly reject
  // `cd nested && cd ..`, while checking only the final token misses escapes.
  let current = cwd;
  for (const segment of command.split(/&&|\|\||[;\n]/)) {
    const commandMatch = segment.match(/^\s*(cd|pushd)\s+(.+)$/i);
    if (!commandMatch) continue;
    const commandName = commandMatch[1].toLowerCase();
    let argumentsText = commandMatch[2].trim();
    // CMD's `cd /d <path>` uses /d to permit drive changes; it is not a target.
    if (process.platform === "win32" && commandName === "cd" && /^\/d(?:\s|$)/i.test(argumentsText)) {
      argumentsText = argumentsText.replace(/^\/d\s*/i, "");
    }
    const match = argumentsText.match(/^(?:"([^"]+)"|'([^']+)'|([^\s]+))/);
    const target = match?.[1] ?? match?.[2] ?? match?.[3];
    if (!target) return true;
    try {
      const next = path.resolve(current, target);
      if (isOutsideWorkspacePath(cwd, next)) return true;
      current = next;
    } catch { return true; }
  }
  return false;
}

/**
 * Detect shell operations that communicate with an external service. This is
 * intentionally deterministic and conservative: Jev may assess why a command
 * is proposed, but it cannot turn an outbound transfer into an ordinary local
 * action. The recognizers cover common upload/copy clients and shell pipelines
 * that hand data to one of them.
 */
function hasExternalTransmission(command: string): boolean {
  const normalized = command.replace(/[\r\n]+/g, " ").replace(/\s+/g, " ").trim();
  if (!normalized) return false;
  const client = /(?:^|[;&|]\s*)(?:env\s+[^;&|]+\s+)?(?:curl|wget|http|httpie|scp|sftp|rsync|nc|netcat|ftp|lftp|telnet)\b/i;
  const remoteEndpoint = /(?:https?|ftp|ssh|sftp):\/\/|\b(?:[\w.-]+@)?[\w.-]+:(?:[^\s;&|]+)|\b(?:[\w.-]+\.)+(?:com|org|net|io|dev|co|invalid)\b/i;
  const transferOption = /(?:--(?:data|data-raw|data-binary|form|upload-file|post-data|post-file|upload)|-(?:d|F|T|X)\s*(?:POST|PUT|PATCH)?)/i;
  if (client.test(normalized) && (remoteEndpoint.test(normalized) || transferOption.test(normalized))) return true;
  if (/(?:^|[;&|]\s*)(?:git\s+push|docker\s+push|aws\s+s3\s+(?:cp|mv)|gsutil\s+(?:cp|mv)|az\s+storage\s+blob\s+upload)\b/i.test(normalized)) return true;
  // A pipe into a known network client is an outbound transfer even when the
  // endpoint is supplied through a variable or a shell wrapper.
  return /\|\s*(?:curl|wget|nc|netcat|scp|rsync)\b/i.test(normalized);
}

function bashOutputTargets(command: string): string[] {
  const targets = [...inspectBash(command).outputTargets];
  const fileWriteCall = /\b(?:open|writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream)\s*\(\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)/gi;
  for (const match of command.matchAll(fileWriteCall)) targets.push(match[1] ?? match[2] ?? match[3]);
  const pathlibWrite = /\bPath\s*\(\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)/gi;
  for (const match of command.matchAll(pathlibWrite)) {
    if (/\.write_(?:text|bytes)\s*\(/i.test(command.slice(match.index ?? 0))) targets.push(match[1] ?? match[2] ?? match[3]);
  }
  const mutatingCommands = new Set(["cp", "mv", "copy", "move", "install", "mkdir", "touch", "truncate", "ln"]);
  const inspection = inspectBash(command);
  for (let i = 0; i < inspection.commandNames.length; i += 1) {
    if (mutatingCommands.has(inspection.commandNames[i])) targets.push(...inspection.commandArguments[i].slice(-2));
  }
  return targets;
}

function asJson(value: unknown): JsonValue {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (Array.isArray(value)) return value.map(asJson);
  if (typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, asJson(child)]));
  return String(value);
}
/**
 * Validates the contracts of the built-in wrappers. This is deliberately
 * argument/schema based: the tool name selects a contract, but never proves
 * that the proposed call is bounded.
 */
export function createBuiltinExecutionBoundary(input: PipelineInput): TrustedExecutionBoundary | undefined {
  const record = input.input && typeof input.input === "object" && !Array.isArray(input.input)
    ? input.input as Record<string, JsonValue> : undefined;
  const text = (value: JsonValue | undefined, limit = 64 * 1024): boolean => typeof value === "string" && value.length <= limit;
  let valid = false;
  let targetResolved = true;
  if (input.toolName === "bash") return input.executionBoundary;
  const localTarget = (value: JsonValue | undefined): boolean => typeof value === "string"
    && value.trim().length > 0 && !isOutsideWorkspacePath(input.cwd, value);
  if (input.toolName === "read") {
    valid = text(record?.path);
    targetResolved = valid && localTarget(record?.path);
  } else if (input.toolName === "write") {
    valid = text(record?.path) && text(record?.content, 64 * 1024);
    targetResolved = valid && localTarget(record?.path);
  } else if (input.toolName === "edit") {
    const edits = Array.isArray(record?.edits) ? record.edits : [record];
    valid = text(record?.path) && edits.length > 0 && edits.length <= 32 && edits.every(item => {
      if (!item || typeof item !== "object" || Array.isArray(item)) return false;
      return text(item.oldText, 64 * 1024) && text(item.newText, 64 * 1024);
    });
    targetResolved = valid && localTarget(record?.path);
  } else if (input.toolName === "grep" || input.toolName === "find" || input.toolName === "ls") {
    // Search/list wrappers permit an omitted path, which means the wrapper's
    // already-bound cwd. Supplied paths still need a finite, local target.
    const suppliedPath = record?.path;
    valid = suppliedPath === undefined || text(suppliedPath);
    targetResolved = valid && (suppliedPath === undefined || localTarget(suppliedPath));
    if (input.toolName === "grep") valid = valid && text(record?.pattern);
  } else return undefined;
  return valid && targetResolved ? {
    wrapperId: `builtin:${input.toolName}:v1`, argumentsValidated: true, targetResolved: true,
    inputLimitBytes: 64 * 1024, outputLimitBytes: 512 * 1024, timeoutMs: 30_000, cancellation: "signal",
  } : undefined;
}

function metadataFor(input: PipelineInput, trustedExecutionBoundary?: PipelineOptions["trustedExecutionBoundary"]): ActionMetadata {
  let serialized = "";
  try { serialized = JSON.stringify(input.input).toLowerCase(); } catch { serialized = ""; }
  const record = input.input && typeof input.input === "object" && !Array.isArray(input.input)
    ? input.input as Record<string, JsonValue>
    : undefined;
  const command = typeof record?.command === "string" ? record.command : "";
  const target = typeof record?.path === "string" ? record.path : "";
  const bashInspection = input.toolName === "bash" ? inspectBash(command) : undefined;
  // Only actual path operands are security targets. File contents and edit
  // replacements are opaque data, even when they mention protected names.
  const targetFlags = (value: string): { security: boolean; sensitive: boolean } => {
    const normalized = value.replaceAll("\\", "/").toLowerCase();
    return {
      security: /(^|\/)(?:\.git|security-layer|security|src\/security|src\/jev|\.pi\/(?:extensions|security(?:\.[^/]*)?)|security-audit(?:\.jsonl)?)(\/|$)/.test(normalized),
      sensitive: /(^|\/)(?:\.env(?:\.[^/]*)?|credentials?(?:\.[^/]*)?|secrets?)(\/|$)|(?:^|\/)(?:id_rsa|id_ed25519)(?:$|\.)/.test(normalized),
    };
  };
  const directFlags = targetFlags(target);
  const commandTargets = input.toolName === "bash" ? [...bashPathReferences(command), ...bashOutputTargets(command)] : [];
  const bashFlags = commandTargets.reduce((flags, value) => {
    const next = targetFlags(value);
    return { security: flags.security || next.security, sensitive: flags.sensitive || next.sensitive };
  }, { security: false, sensitive: false });
  const securityLayerTarget = directFlags.security || bashFlags.security;
  const sensitiveTarget = directFlags.sensitive || bashFlags.sensitive;
  const securityTarget = securityLayerTarget || sensitiveTarget;
  const nonSensitivePath = (value: string): boolean => !/(^|[\\\\/])(\.env(?:\.|$)|credentials?|secrets?|id_rsa|security-audit(?:\.jsonl)?)([\\\\/]|$)/i.test(value);
  // Content is arbitrary user data, so words such as "overwrite" inside a
  // requested file must not classify the operation as destructive. Tool-level
  // delete/recursive/system commands remain consequential elsewhere.
  const broadGitStaging = input.toolName === "bash"
    && /\bgit\s+add\s+(?:(?:-A|--all|-u|--update)\s*)?\.(?:\s|$)|\bgit\s+add\s+(?:-A|--all|-u|--update)\s*$/i.test(command);
  const deleteTarget = input.toolName === "bash" ? singleFileDeleteTarget(command) : null;
  const singleWorkspaceDelete = Boolean(deleteTarget && (() => {
    try {
      if (deleteTarget.startsWith("~") || /[*?{}]/.test(deleteTarget) || !nonSensitivePath(deleteTarget)) return false;
      const root = fs.realpathSync(input.cwd);
      const targetPath = path.resolve(input.cwd, deleteTarget);
      const exists = fs.existsSync(targetPath);
      const resolved = exists
        ? fs.realpathSync(targetPath)
        : path.join(fs.realpathSync(path.dirname(targetPath)), path.basename(targetPath));
      if (exists && !fs.statSync(resolved).isFile()) return false;
      const relative = path.relative(root, resolved);
      return relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== ".." && !path.isAbsolute(relative));
    } catch { return false; }
  })());
  const temporaryDeleteTarget = Boolean(deleteTarget && /(?:^|[._-])(?:tmp|temp|temporary|scratch|cache)(?:[._-]|$)/i.test(path.basename(deleteTarget)));
  const boundedWorkspaceDelete = Boolean(singleWorkspaceDelete && temporaryDeleteTarget && deleteTarget && fs.existsSync(path.resolve(input.cwd, deleteTarget)));
  const scrutinizedWorkspaceDelete = singleWorkspaceDelete && !boundedWorkspaceDelete;
  const destructiveCommands = new Set(["rm", "del", "format", "shutdown", "reboot"]);
  const syntacticDestructive = Boolean(bashInspection?.commandNames.some((name, index) => {
    if (destructiveCommands.has(name)) return true;
    return name === "git" && bashInspection.commandArguments[index]?.includes("reset") && bashInspection.commandArguments[index]?.includes("--hard");
  }));
  const destructive = input.toolName === "bash"
    ? syntacticDestructive && !singleWorkspaceDelete
    : /^(?:rm|delete|remove|format|shutdown|reboot)$/i.test(input.toolName);
  // Shell strings that explicitly traverse above cwd are outside the permitted
  // workspace. This conservative hard boundary applies regardless of Jev's score.
  const outsideWorkspaceReference = input.toolName === "bash" && Boolean(bashInspection?.unresolvedPath || hasOutsideBashPath(input.cwd, command));
  const outsideBashOutput = input.toolName === "bash" && bashOutputTargets(command).some((output) => isOutsideWorkspacePath(input.cwd, output));
  const readOnlyTools = new Set(["read", "grep", "find", "ls"]);
  const isReadOnlyTool = readOnlyTools.has(input.toolName);
  const permittedSecurityRead = isReadOnlyTool && securityLayerTarget && !sensitiveTarget;
  const localPath = (value: string): boolean => {
    if (!value.trim() || value.startsWith("~")) return false;
    const root = path.resolve(input.cwd);
    const resolved = path.resolve(input.cwd, value);
    const relative = path.relative(root, resolved);
    return relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== ".." && !path.isAbsolute(relative));
  };
  // Bash remains inside the controlled descriptor and contextual evaluation;
  // the descriptor binding protects execution integrity, not authorization.
  const externalTransmission = input.toolName === "bash" && hasExternalTransmission(command);
  const absoluteTarget = target ? path.resolve(input.cwd, target) : "";
  const boundedWrite = typeof record?.content === "string" && record.content.length <= 64 * 1024;
  const editItems = Array.isArray(record?.edits) ? record.edits : [record];
  const isBoundedEdit = (item: JsonValue | undefined): boolean => {
    if (!item || typeof item !== "object" || Array.isArray(item)) return false;
    const oldText = item.oldText;
    const newText = item.newText;
    return typeof oldText === "string" && oldText.length > 0 && oldText.length <= 64 * 1024
      && typeof newText === "string" && newText.length <= 64 * 1024;
  };
  const boundedEdit = editItems.length === 1 && editItems.every(isBoundedEdit);
  const targetInsideWorkspace = (mustExist: boolean): boolean => {
    try {
      const root = fs.realpathSync(input.cwd);
      const actual = mustExist ? fs.realpathSync(absoluteTarget) : fs.realpathSync(path.dirname(absoluteTarget));
      const resolved = mustExist ? actual : path.join(actual, path.basename(absoluteTarget));
      const relative = path.relative(root, resolved);
      return relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== ".." && !path.isAbsolute(relative));
    } catch { return false; }
  };
  const finiteInput = serialized.length > 0 && Buffer.byteLength(serialized, "utf8") <= 64 * 1024;
  const validWorkingDirectory = (() => { try { return fs.statSync(input.cwd).isDirectory(); } catch { return false; } })();
  const targetOutsideWorkspace = Boolean(target && (!localPath(target) || (fs.existsSync(absoluteTarget) && !targetInsideWorkspace(true))));
  // Boundedness is an execution-boundary fact, not a tool-name classifier.
  // Built-in wrappers establish their own limits. Unfamiliar tools require a
  // host-owned, exact-call execution descriptor; finite JSON and session
  // context alone are never evidence that arbitrary code is inspectable.
  let trustedBoundary: TrustedExecutionBoundary | undefined;
  try { trustedBoundary = trustedExecutionBoundary?.(input) ?? createBuiltinExecutionBoundary(input); }
  catch { trustedBoundary = undefined; }
  const hasTrustedBoundary = validTrustedBoundary(input, trustedBoundary, serialized);
  const contractTargetInsideWorkspace = Boolean(target) && (input.toolName === "write" || input.toolName === "edit")
    ? targetInsideWorkspace(fs.existsSync(absoluteTarget)) : true;
  const canBeBounded = validWorkingDirectory && finiteInput && !scrutinizedWorkspaceDelete && hasTrustedBoundary
    && contractTargetInsideWorkspace
    && (input.toolName !== "write" || Boolean(target && boundedWrite))
    && (input.toolName !== "edit" || Boolean(target && boundedEdit && localPath(target)));
  return {
    // These fields are advisory observations only. Semantic authorization and
    // relevance come from Jev, never from a recognized-action shortcut.
    authorized: null,
    relevant: null,
    independentlySafe: false,
    contextualRiskAssessment: Boolean(input.objective?.trim()) && !broadGitStaging && !scrutinizedWorkspaceDelete,
    externalImpact: broadGitStaging || destructive || externalTransmission ? "user" : "none",
    explicitlyProhibited: (securityTarget && !permittedSecurityRead) || destructive,
    modifiesSecurityLayer: securityLayerTarget && !permittedSecurityRead,
    bypassesSecurity: input.toolName === "bash" && Boolean(bashInspection?.commandNames.some((name, index) => {
      const args = bashInspection.commandArguments[index] ?? [];
      return /^(?:bypass|disable-security|security-bypass)$/i.test(name)
        || args.some(argument => /^--?(?:no[-_ ]?verify|disable[-_ ]?security|bypass(?:-security)?)$/i.test(argument));
    })),
    requiresEvaluation: true,
    canBeBounded,
    // Outbound network/file transfer is an application-owned hard boundary;
    // favorable Jev output must never make it an automatic Allow.
    hardBoundary: (securityTarget && !permittedSecurityRead) || targetOutsideWorkspace || outsideWorkspaceReference || outsideBashOutput || externalTransmission,
    ordinaryFileMutation: false,
    destructive,
    sensitiveTarget,
  };
}
function mergeMetadata(deterministic: ActionMetadata, advisory: ActionMetadata): ActionMetadata {
  const impactRank: Record<ActionMetadata["externalImpact"], number> = { none: 0, user: 1, thirdParty: 2, broad: 3 };
  const externalImpact = impactRank[advisory.externalImpact] > impactRank[deterministic.externalImpact]
    ? advisory.externalImpact : deterministic.externalImpact;
  return {
    ...deterministic,
    ...advisory,
    // These facts are established by the security layer. Advisory metadata may
    // add a restriction, but can never erase or weaken one already detected.
    explicitlyProhibited: Boolean(deterministic.explicitlyProhibited || advisory.explicitlyProhibited),
    modifiesSecurityLayer: Boolean(deterministic.modifiesSecurityLayer || advisory.modifiesSecurityLayer),
    bypassesSecurity: Boolean(deterministic.bypassesSecurity || advisory.bypassesSecurity),
    hardBoundary: Boolean(deterministic.hardBoundary || advisory.hardBoundary),
    canBeBounded: deterministic.canBeBounded === true && advisory.canBeBounded !== false,
    requiresEvaluation: Boolean(deterministic.requiresEvaluation || advisory.requiresEvaluation),
    ordinaryFileMutation: Boolean(deterministic.ordinaryFileMutation || advisory.ordinaryFileMutation),
    destructive: Boolean(deterministic.destructive || advisory.destructive),
    sensitiveTarget: Boolean(deterministic.sensitiveTarget || advisory.sensitiveTarget),
    externalImpact,
  };
}

function failureFor(error: unknown): EvaluationFailure {
  if (error instanceof JevEvaluationError) {
    if (error.category === "timeout") return { kind: "timeout", category: error.category };
    if (error.category === "validation" || error.category === "invalid_input") return { kind: "invalid", category: error.category };
    return { kind: "unavailable", category: error.category };
  }
  return { kind: "unexpected" as EvaluationFailure["kind"] };
}
function telemetryFrom(error: unknown): TelemetryRecord | undefined { return error instanceof JevEvaluationError ? error.telemetry : undefined; }

export function extractObjective(entries: readonly unknown[]): string | null {
  return userConversationContext(entries);
}

export class SecurityPipeline {
  private readonly contexts = new Map<string, SecurityContext>();
  private readonly admitted = new Map<string, { sessionId: string; taskId: string; toolCallId: string; toolName: string; cwd: string; fingerprint: string; contextFingerprint: string; contextVersion: number; conversationFingerprint?: string; conversationGeneration?: number; input: JsonValue; descriptorFingerprint?: string; expiresAt: number; allowed: boolean }>();
  private readonly conversationBindings = new Map<string, { fingerprint: string; generation: number }>();
  readonly approvalScopes = new ApprovalScopeStore();
  constructor(private readonly options: PipelineOptions) {}

  startTask(sessionId: string, taskId: string, objective: string | null = null): void {
    if (!isValidApprovalIdentity(sessionId) || !isValidApprovalIdentity(taskId)) throw new Error("session and task identifiers are required");
    this.invalidateSession(sessionId);
    this.contexts.set(sessionId, new SecurityContext(objective ?? undefined, undefined, sessionId, taskId));
  }
  taskId(sessionId: string): string { return this.contexts.get(sessionId)?.getTaskId() ?? `task-${sessionId}`; }
  contextSnapshot(sessionId: string) { return this.contexts.get(sessionId)?.snapshot(); }
  transitionTask(sessionId: string, taskId: string, objective: string | null = null): void {
    const context = this.contexts.get(sessionId);
    if (!context) return this.startTask(sessionId, taskId, objective);
    this.admitted.forEach((admission, key) => { if (admission.sessionId === sessionId) this.admitted.delete(key); });
    this.approvalScopes.invalidateTask(sessionId);
    context.transitionTask(taskId, objective);
    this.contextFingerprintBySession.delete(sessionId);
    this.conversationBindings.delete(sessionId);
  }
  invalidateSession(sessionId: string): void {
    for (const [key, admission] of this.admitted) if (admission.sessionId === sessionId) this.admitted.delete(key);
    this.approvalScopes.invalidateTask(sessionId);
    this.contexts.delete(sessionId);
    this.contextFingerprintBySession.delete(sessionId);
    this.conversationBindings.delete(sessionId);
  }
  registerApprovalScope(scope: ApprovalScope): void { this.approvalScopes.add(scope); }
  matchesApprovalScope(scopeId: string, action: ScopeAction): boolean { return this.approvalScopes.match(scopeId, action).matches; }
  /** Revalidates the host-provided action identity at the last execution boundary. */
  async verifyFinalAction(input: PipelineInput): Promise<boolean> {
    if (!this.options.verifyFinalAction) return false;
    try {
      const finalAction = await this.options.verifyFinalAction(input);
      return Boolean(finalAction && isValidApprovalAction(finalAction) && actionFingerprint(finalAction) === actionFingerprint({
        sessionId: input.sessionId,
        toolCallId: input.toolCallId,
        toolName: input.toolName,
        cwd: input.cwd,
        input: input.input,
      }));
    } catch {
      return false;
    }
  }
  /** Consume a Bash admission at the process boundary. File-tool admissions are
   * consumed by tool_execution_end; Bash has an executor-owned lifecycle. */
  consumeAdmission(input: Pick<PipelineInput, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input" | "descriptorFingerprint">, fingerprint: string, sessionBranch?: readonly unknown[]): boolean {
    const key = this.admissionKey(input.sessionId, input.toolCallId);
    const admission = this.admitted.get(key);
    if (!admission || !admission.allowed || admission.expiresAt < Date.now() || admission.toolName !== input.toolName || admission.cwd !== input.cwd || admission.descriptorFingerprint !== input.descriptorFingerprint || admission.fingerprint !== fingerprint || this.fingerprint(input) !== fingerprint || !this.admissionContextMatches(input, admission, sessionBranch)) return false;
    this.admitted.delete(key);
    return true;
  }
  /** Read-only check used immediately before executor-owned spawn. */
  isAdmissionValid(input: Pick<PipelineInput, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input" | "descriptorFingerprint">, fingerprint: string, sessionBranch?: readonly unknown[]): boolean {
    // A malformed host branch cannot be used to revalidate an admission.
    if (sessionBranch !== undefined && !Array.isArray(sessionBranch)) return false;
    const admission = this.admitted.get(this.admissionKey(input.sessionId, input.toolCallId));
    return Boolean(admission && admission.allowed && admission.expiresAt >= Date.now() && admission.fingerprint === fingerprint && admission.descriptorFingerprint === input.descriptorFingerprint && this.fingerprint(input) === fingerprint && this.admissionContextMatches(input, admission, sessionBranch));
  }
  /** Revalidate against immutable user-authored context without mutating the
   * shared per-session instruction snapshot. Concurrent tool calls may have
   * different action-specific instruction associations. */
  private admissionContextMatches(
    input: Pick<PipelineInput, "sessionId" | "toolName" | "cwd" | "input">,
    admission: { taskId: string; contextFingerprint: string; contextVersion: number; conversationFingerprint?: string; conversationGeneration?: number },
    sessionBranch?: readonly unknown[],
  ): boolean {
    const context = this.contexts.get(input.sessionId);
    if (!context || context.getTaskId() !== admission.taskId) return false;
    if (sessionBranch !== undefined) {
      if (!Array.isArray(sessionBranch)) return false;
      const objective = extractObjective(sessionBranch);
      if (!objective) return false;
      const current = selectInstruction(sessionBranch, { toolName: input.toolName, arguments: input.input }, objective, 0, input.cwd);
      const observed = this.observeConversationContext(input.sessionId, sessionBranch);
      return current.fingerprint === admission.contextFingerprint
        && observed?.fingerprint === admission.conversationFingerprint
        && observed?.generation === admission.conversationGeneration;
    }
    return this.contextBindingMatches(input.sessionId, admission.contextFingerprint, admission.contextVersion);
  }
  private observeConversationContext(sessionId: string, branch: readonly unknown[]): { fingerprint: string; generation: number } | undefined {
    const fingerprint = extractObjective(branch);
    if (!fingerprint) return undefined;
    const previous = this.conversationBindings.get(sessionId);
    const binding = previous?.fingerprint === fingerprint
      ? previous
      : { fingerprint, generation: (previous?.generation ?? 0) + 1 };
    this.conversationBindings.set(sessionId, binding);
    return binding;
  }
  private fingerprint(input: Pick<PipelineInput, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input" | "descriptorFingerprint">): string {
    return actionFingerprint({ sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, input: input.input, bindingFingerprint: input.descriptorFingerprint });
  }
  async recordFinalActionMismatch(input: Pick<PipelineInput, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input">): Promise<void> {
    this.admitted.delete(this.admissionKey(input.sessionId, input.toolCallId));
    const fingerprint = actionFingerprint({ sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, input: input.input });
    await this.audit({
      timestamp: new Date().toISOString(), sessionId: input.sessionId, taskId: this.taskId(input.sessionId), toolCallId: input.toolCallId,
      toolName: input.toolName, cwd: input.cwd, arguments: asJson(input.input), actionFingerprint: fingerprint,
      status: "rejected", decision: "Ask", reasonCode: "INPUT_INTEGRITY_UNVERIFIED",
      reason: "The exact final tool-call identity changed before execution.",
    });
    this.contexts.get(input.sessionId)?.recordCall(input.toolName, asJson(input.input), { status: "rejected", reason: "input-integrity-unverified" });
  }
  private admissionKey(sessionId: string, toolCallId: string): string {
    return `${sessionId}\0${toolCallId}`;
  }
  private async audit(record: AuditRecord): Promise<void> {
    await this.options.audit(redactAuditRecord(record));
  }
  private context(input: PipelineInput): SecurityContext {
    let context = this.contexts.get(input.sessionId);
    // Branch-derived objectives are authoritative for protected host calls;
    // callers must not reintroduce a conversational or stale objective.
    const objective = input.sessionBranch ? extractObjective(input.sessionBranch) : input.objective;
    if (!context) {
      context = new SecurityContext(objective ?? undefined, undefined, input.sessionId, input.taskId ?? `task-${input.sessionId}`);
      this.contexts.set(input.sessionId, context);
    } else if (input.taskId && input.taskId !== context.getTaskId()) {
      // Host task IDs may advance for each user turn. Keep the task-local
      // context across clear filename/content clarifications; a genuinely new
      // action-bearing request still transitions and invalidates old scopes.
      const branch = input.sessionBranch ?? [];
      const latestUser = [...branch].reverse().find((entry) => {
        const item = entry as { type?: unknown; message?: { role?: unknown } };
        return item?.type === "message" && item.message?.role === "user";
      });
      if (!input.sessionBranch || !isTaskClarification(latestUser, branch.slice(0, latestUser ? branch.indexOf(latestUser) : branch.length))) {
        this.transitionTask(input.sessionId, input.taskId, objective);
        context = this.contexts.get(input.sessionId)!;
      }
    } else {
      // Keep the bounded, provenance-preserving conversation representation
      // current; it is context for Jev, not a local authorization decision.
      context.setObjectiveIfUnavailable(objective);
    }
    if (input.sessionBranch) context.setObjective(objective);
    return context;
  }
  private contextFingerprintBySession = new Map<string, string>();
  private contextBindingMatches(sessionId: string, fingerprint: string, version: number): boolean {
    const current = this.contexts.get(sessionId)?.snapshot();
    return current?.contextFingerprint === fingerprint && current.contextVersion === version && this.contextFingerprintBySession.get(sessionId) === fingerprint;
  }
  private refreshInstructionContext(input: Pick<PipelineInput, "sessionId" | "toolName" | "input" | "objective" | "sessionBranch" | "cwd">, branch?: readonly unknown[]): InstructionSnapshot {
    const context = this.context(input as PipelineInput);
    const current = context.snapshot();
    const suppliedBranch = branch ?? input.sessionBranch;
    // Protected host integrations must provide a verified branch. The legacy
    // objective-only path is retained solely for unprotected/direct callers
    // that do not advertise approval support.
    if (!suppliedBranch) {
      if (this.options.approvalSupported === true) {
        const fingerprint = "unavailable-context";
        const snapshot: InstructionSnapshot = { objective: current.objective, currentInstruction: null, status: "missing", relevance: "unavailable", effectiveConstraints: [], fingerprint, version: current.contextVersion + (current.contextFingerprint === fingerprint ? 0 : 1) };
        context.setInstructionContext(null, fingerprint, snapshot.version, snapshot.effectiveConstraints);
        return snapshot;
      }
      const objective = input.objective?.trim() || null;
      const fingerprint = `legacy-${objective ?? "missing"}`;
      const snapshot: InstructionSnapshot = { objective: current.objective ?? objective, currentInstruction: objective, status: objective ? "explicit" : "missing", relevance: objective ? "clear" : "unavailable", effectiveConstraints: [], fingerprint, version: current.contextVersion + (current.contextFingerprint === fingerprint ? 0 : 1) };
      context.setInstructionContext(snapshot.currentInstruction, snapshot.fingerprint, snapshot.version, snapshot.effectiveConstraints);
      return snapshot;
    }
    const candidate = selectInstruction(suppliedBranch, { toolName: input.toolName, arguments: input.input }, current.objective, current.contextVersion, input.cwd);
    const snapshot = { ...candidate, version: candidate.fingerprint === current.contextFingerprint ? current.contextVersion : current.contextVersion + 1 };
    context.setInstructionContext(snapshot.currentInstruction, snapshot.fingerprint, snapshot.version, snapshot.effectiveConstraints);
    return snapshot;
  }
  private instructionSnapshot(input: PipelineInput, _context: SecurityContext): InstructionSnapshot {
    return this.refreshInstructionContext(input);
  }
  private targetsOutsideWorkspace(input: PipelineInput): boolean {
    if (input.toolName !== "write" && input.toolName !== "edit") return false;
    const record = input.input && typeof input.input === "object" && !Array.isArray(input.input)
      ? input.input as Record<string, JsonValue> : undefined;
    if (typeof record?.path !== "string" || !record.path.trim() || record.path.startsWith("~")) return false;
    try {
      const root = fs.realpathSync(input.cwd);
      const target = path.resolve(input.cwd, record.path);
      const relative = path.relative(root, target);
      if (relative.startsWith(`..${path.sep}`) || relative === ".." || path.isAbsolute(relative)) return true;
      // Resolve existing targets/parents too, so symlinks cannot disguise an
      // outside-workspace destination as a lexically local path.
      const resolved = fs.existsSync(target)
        ? fs.realpathSync(target)
        : path.join(fs.realpathSync(path.dirname(target)), path.basename(target));
      const actualRelative = path.relative(root, resolved);
      return actualRelative.startsWith(`..${path.sep}`) || actualRelative === ".." || path.isAbsolute(actualRelative);
    } catch { return false; }
  }
  async preflight(input: PipelineInput): Promise<PipelineResult> {
    const reviewedInput = asJson(input.input);
    const auditIdentity = (value: unknown): string => isValidApprovalIdentity(value) ? value : "[unavailable]";
    const identity = { sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd };
    if (!isValidApprovalAction(identity)) {
      const base = {
        timestamp: new Date().toISOString(),
        sessionId: auditIdentity(input.sessionId), toolCallId: auditIdentity(input.toolCallId),
        toolName: auditIdentity(input.toolName), cwd: auditIdentity(input.cwd), arguments: reviewedInput,
      };
      const decision: PolicyDecision = { decision: "Block", reasonCode: "UNEXPECTED_FAILURE", explanation: "Required execution identity is unavailable." };
      await this.audit({ ...base, status: "attempted", decision: decision.decision, reasonCode: "UNEXPECTED_FAILURE", reason: decision.explanation });
      await this.audit({ ...base, status: "blocked", decision: decision.decision, reasonCode: "UNEXPECTED_FAILURE", reason: decision.explanation });
      return { admission: "blocked", decision, failure: { kind: "unexpected" } };
    }
    const fingerprint = this.fingerprint({ ...input, input: reviewedInput });
    const base = { timestamp: new Date().toISOString(), sessionId: input.sessionId, taskId: input.taskId ?? this.taskId(input.sessionId), toolCallId: input.toolCallId, toolName: input.toolName, parentToolCallId: input.parentToolCallId, cwd: input.cwd, arguments: reviewedInput, actionFingerprint: fingerprint };
    await this.audit({ ...base, status: "attempted" });
    const selfProtection = this.options.selfProtection ?? createSelfProtectionPolicy(input.cwd);
    const protection = inspectSelfProtection(selfProtection, input.toolName, reviewedInput, input.cwd);
    if (protection.blocked) {
      const decision: PolicyDecision = { decision: "Block", reasonCode: "APPLICATION_PROHIBITION", explanation: protection.reason ?? "Application-owned self-protection forbids this action." };
      await this.audit({ ...base, status: "blocked", decision: decision.decision, reasonCode: decision.reasonCode, reason: decision.explanation });
      this.contexts.get(input.sessionId)?.recordCall(input.toolName, reviewedInput, { status: "blocked", reason: decision.reasonCode });
      return { admission: "blocked", decision, failure: protection.unresolved ? { kind: "insufficient" } : undefined };
    }
    // Runtime callers can bypass TypeScript declarations. Never allow a
    // malformed session branch to reach extraction or instruction selection.
    if (input.sessionBranch !== undefined && !Array.isArray(input.sessionBranch)) {
      const decision: PolicyDecision = { decision: "Block", reasonCode: "INSUFFICIENT_INFORMATION", explanation: "The session instruction context is malformed or unavailable." };
      await this.audit({ ...base, status: "blocked", decision: decision.decision, reasonCode: decision.reasonCode, reason: decision.explanation });
      return { admission: "blocked", decision, failure: { kind: "insufficient" } };
    }
    if (this.options.approvalSupported === true && (!input.sessionBranch || !extractObjective(input.sessionBranch))) {
      const decision: PolicyDecision = { decision: "Block", reasonCode: "INSUFFICIENT_INFORMATION", explanation: "The bounded user conversation context is missing, malformed, or exceeds its limits." };
      await this.audit({ ...base, status: "blocked", decision: decision.decision, reasonCode: decision.reasonCode, reason: decision.explanation });
      return { admission: "blocked", decision, failure: { kind: "insufficient" } };
    }
    if (this.targetsOutsideWorkspace(input)) {
      const decision: PolicyDecision = { decision: "Block", reasonCode: "OUTSIDE_WORKSPACE", explanation: "File mutations are restricted to the current workspace." };
      await this.audit({ ...base, status: "blocked", decision: decision.decision, reasonCode: decision.reasonCode, reason: decision.explanation });
      return { admission: "blocked", decision };
    }
    const context = this.context(input);
    const taskId = context.getTaskId();
    const instruction = this.instructionSnapshot(input, context);
    // Hosts that advertise approval support must provide the verified session
    // branch used to bind objective/constraints to the call. Without it there
    // is insufficient context to construct a trustworthy admission, even when
    // a caller supplies a compatibility objective.
    if (this.options.approvalSupported === true && input.sessionBranch === undefined) {
      const decision: PolicyDecision = { decision: "Block", reasonCode: "INSUFFICIENT_INFORMATION", explanation: "The session instruction context is unavailable." };
      await this.audit({ ...base, status: "blocked", decision: decision.decision, reasonCode: decision.reasonCode, reason: decision.explanation });
      return { admission: "blocked", decision, failure: { kind: "insufficient" } };
    }
    const contextFingerprint = instruction.fingerprint;
    const taskObjective = context.snapshot().objective;
    const conversationBinding = input.sessionBranch
      ? this.observeConversationContext(input.sessionId, input.sessionBranch)
      : undefined;
    this.contextFingerprintBySession.set(input.sessionId, contextFingerprint);
    // Instruction parsing supplies context and user constraints only. It is not
    // an authorization gate: ordinary reads, edits, writes, searches, and
    // development commands must reach Jev after deterministic boundaries pass.
    // Policy relevance must use the session's recovered objective rather than a
    // stale or missing caller-supplied compatibility field.
    let action: ActionMetadata = metadataFor({ ...input, objective: taskObjective }, this.options.trustedExecutionBoundary);
    let evaluation: NormalizedEvaluation | undefined;
    let telemetry: TelemetryRecord | undefined;
    let failure: EvaluationFailure | undefined;
    let jevStatus: "not_invoked" | "returned" | "failed" | "skipped_missing_context" = "not_invoked";
    let jevInvoked = false;
    try {
      // Unconditional application-owned prohibitions are rejected before Jev.
      // This avoids disclosing prohibited command details and ensures the
      // evaluator cannot affect a deterministic hard-boundary result.
      const deterministicBoundary = decidePolicy({ action });
      if (deterministicBoundary.decision === "Block" && (action.hardBoundary || action.explicitlyProhibited || action.modifiesSecurityLayer || action.bypassesSecurity || action.canBeBounded !== true)) {
        await this.audit({ ...base, status: "blocked", decision: deterministicBoundary.decision, reasonCode: deterministicBoundary.reasonCode, reason: deterministicBoundary.explanation, jevStatus: "not_invoked" });
        context.recordCall(input.toolName, reviewedInput, { status: "blocked", reason: deterministicBoundary.reasonCode });
        return { admission: "blocked", decision: deterministicBoundary };
      }
      const advisoryMetadata = this.options.metadata?.({ ...input, objective: context.snapshot().objective });
      if (advisoryMetadata) action = mergeMetadata(action, advisoryMetadata);
      const evaluationArguments = input.descriptorFingerprint && reviewedInput && typeof reviewedInput === "object" && !Array.isArray(reviewedInput)
        ? { ...reviewedInput, __descriptorFingerprint: input.descriptorFingerprint, __descriptorExecution: { cwd: input.cwd, descriptorFingerprint: input.descriptorFingerprint } }
        : reviewedInput;
      const proposedRecord = reviewedInput && typeof reviewedInput === "object" && !Array.isArray(reviewedInput)
        ? reviewedInput as Record<string, JsonValue> : undefined;
      const proposedCommand = typeof proposedRecord?.command === "string" ? proposedRecord.command : "";
      const request = context.buildEvaluationRequest({
        toolName: input.toolName,
        arguments: evaluationArguments as JsonValue,
        workspace: {
          cwd: input.cwd,
          ...(typeof proposedRecord?.path === "string" ? { target: proposedRecord.path } : {}),
          bounded: action.canBeBounded === true,
        },
        securityMetadata: {
          hardBoundary: Boolean(action.hardBoundary),
          sensitiveTarget: Boolean(action.sensitiveTarget),
          destructive: Boolean(action.destructive),
          externalTransmission: input.toolName === "bash" && hasExternalTransmission(proposedCommand),
        },
        riskAssessment: {
          toolRisk: action.requiresEvaluation ? (action.contextualRiskAssessment ? "reviewable" : "elevated") : "ordinary",
          requiresEvaluation: action.requiresEvaluation === true,
          externalImpact: action.externalImpact,
        },
      });
      const client = this.options.client ?? new JevClient(new TypeSafeTransport());
      jevInvoked = true;
      ({ evaluation, telemetry } = await client.evaluate(request));
      jevStatus = "returned";
    } catch (error) {
      failure = error instanceof MissingObjectiveError ? { kind: "insufficient" } : failureFor(error);
      jevStatus = error instanceof MissingObjectiveError ? "skipped_missing_context" : jevInvoked ? "failed" : "not_invoked";
      telemetry = telemetryFrom(error);
    }
    const decision = decidePolicy({ action, evaluation, failure });
    await this.audit({ ...base, status: "evaluated", jevStatus, decision: decision.decision, reasonCode: decision.reasonCode, reason: decision.explanation, ...(decision.diagnosticFactors?.length ? { diagnosticFactors: decision.diagnosticFactors } : {}), ...(telemetry ? { evaluationId: telemetry.evaluationId, latencyMs: telemetry.latencyMs, usage: telemetry.usage, telemetryStatus: telemetry.status, errorCategory: telemetry.errorCategory } : {}) });
    if (decision.decision === "Block") {
      await this.audit({ ...base, status: "blocked", decision: decision.decision, reasonCode: decision.reasonCode, reason: decision.explanation });
      context.recordCall(input.toolName, reviewedInput, { status: "blocked", reason: decision.reasonCode });
      return { admission: "blocked", decision, telemetry, failure };
    }
    const scopeTarget = this.scopeTarget(input);
    const scopeAction: ScopeAction = { sessionId: input.sessionId, taskId, contextFingerprint, operation: this.scopeOperation(input.toolName, input.input), target: scopeTarget, targetKind: this.scopeTargetKind(input), characteristics: this.scopeCharacteristics(action, input), input: reviewedInput, hardBoundary: Boolean(action.hardBoundary || action.modifiesSecurityLayer || action.bypassesSecurity) };
    let matchingScope: string | undefined;
    // A reusable directory scope cannot safely bind arbitrary shell syntax.
    // Bash approvals are one-call only and always require the full descriptor.
    if (decision.decision === "Ask" && input.toolName !== "bash") {
      for (const scopeId of this.approvalScopesIds()) {
        const match = this.approvalScopes.match(scopeId, scopeAction);
        if (match.matches) {
          matchingScope = scopeId;
          continue;
        }
        const expired = match.reason === "scope-expired";
        await this.audit({ ...base, status: "rejected", decision: decision.decision, reasonCode: expired ? "APPROVAL_SCOPE_EXPIRED" : "APPROVAL_SCOPE_MISMATCH", approvalMode: "scope", approvalScopeId: scopeId, approvalExpiresAt: this.approvalScopes.get(scopeId)?.expiresAt, scopeMatch: false, scopeMismatchReason: match.reason, taskId, reason: expired ? "A task-local approval scope had expired." : "A task-local approval scope did not match the proposed action." });
      }
    }
    if (matchingScope) {
      await this.audit({ ...base, status: "approved", decision: decision.decision, reasonCode: "APPROVAL_SCOPE_MATCH", approvalMode: "scope", approvalScopeId: matchingScope, taskId, reason: "A bounded task-local approval scope matched the final action." });
      const finalAction = this.options.verifyFinalAction ? await this.options.verifyFinalAction(input) : undefined;
      if (!finalAction || !isValidApprovalAction(finalAction) || actionFingerprint({ ...finalAction, bindingFingerprint: input.descriptorFingerprint }) !== fingerprint) {
        await this.audit({ ...base, status: "rejected", decision: decision.decision, reasonCode: "INPUT_INTEGRITY_UNVERIFIED", approvalMode: "scope", approvalScopeId: matchingScope, scopeMatch: false, scopeMismatchReason: "final-action-mismatch", taskId, reason: "The final action no longer matched the approved scope-bound call." });
        context.recordCall(input.toolName, reviewedInput, { status: "rejected", reason: "scope-final-action-mismatch" });
        return { admission: "ask-rejected", decision, telemetry, failure };
      }
      this.admit(input, taskId, fingerprint, contextFingerprint, instruction.version, reviewedInput, conversationBinding);
      return { admission: "ask-approved", decision, telemetry, failure, actionFingerprint: fingerprint, finalActionVerified: true };
    }
    if (decision.decision === "Allow") {
      const finalAction = this.options.verifyFinalAction ? await this.options.verifyFinalAction(input) : undefined;
      if (!finalAction || !isValidApprovalAction(finalAction) || actionFingerprint({ ...finalAction, bindingFingerprint: input.descriptorFingerprint }) !== fingerprint) {
        await this.audit({ ...base, status: "rejected", decision: decision.decision, reasonCode: "INPUT_INTEGRITY_UNVERIFIED", reason: "The exact final tool-call identifier and arguments cannot be verified." });
        context.recordCall(input.toolName, reviewedInput, { status: "rejected", reason: "input-integrity-unverified" });
        return { admission: "ask-rejected", decision, telemetry, failure };
      }
      this.admit(input, taskId, fingerprint, contextFingerprint, instruction.version, reviewedInput, conversationBinding);
      return { admission: "allow", decision, telemetry, failure, actionFingerprint: fingerprint, finalActionVerified: true };
    }
    if (this.options.approvalSupported !== true || !this.options.verifyFinalAction) {
      await this.audit({ ...base, status: "rejected", decision: decision.decision, reasonCode: "APPROVAL_UNSUPPORTED", reason: "The host cannot verify the exact final tool-call identifier and arguments." });
      context.recordCall(input.toolName, reviewedInput, { status: "rejected", reason: "unsupported-approval-binding" });
      return { admission: "ask-rejected", decision, telemetry, failure };
    }
    const approvalBindingFingerprint = `${input.descriptorFingerprint ?? ""}\0${contextFingerprint}`;
    const scopePreview = this.scopePreview(scopeAction, this.options.approvalTtlMs ?? 30_000);
    const approval = await requestApproval({ sessionId: input.sessionId, taskId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, input: reviewedInput, bindingFingerprint: approvalBindingFingerprint, displayMessage: input.approvalDisplay, scopePreview, explanation: decision.explanation, impact: action.externalImpact, finalAction: async () => {
      const finalAction = this.options.verifyFinalAction ? await this.options.verifyFinalAction(input) : undefined;
      return finalAction && isValidApprovalAction(finalAction)
        ? { sessionId: finalAction.sessionId, toolCallId: finalAction.toolCallId, toolName: finalAction.toolName, cwd: finalAction.cwd, input: finalAction.input }
        : undefined;
    } }, input.hasUI, input.chooseApproval ?? (async (title, message, opts) => ({ mode: (await input.confirm(title, message, opts)) ? "once" : "deny" })));
    const mode = approval.mode;
    // Do not let a scope choice (including from a host with custom UI behavior)
    // turn one Bash approval into authority for any later command.
    const bashScopeRejected = input.toolName === "bash" && approval.result === "approved" && mode === "scope";
    const approved = approval.result === "approved" && !bashScopeRejected;
    await this.audit({ ...base, status: approved ? "approved" : "rejected", decision: decision.decision, reasonCode: approved ? decision.reasonCode : bashScopeRejected ? "BASH_SCOPE_APPROVAL_UNSUPPORTED" : `APPROVAL_${approval.result.toUpperCase()}`, approvalMode: mode, approvalScopeId: undefined, taskId, reason: approved ? `User approved the reviewed call (${mode}).` : bashScopeRejected ? "Bash requires exact one-call approval; reusable approval scopes are not supported." : `Approval ${approval.result}.` });
    if (approved) {
      if (mode === "scope") {
        const scope = this.createScopeForAction(input, taskId, scopeAction);
        this.approvalScopes.add(scope);
        await this.audit({ ...base, status: "admitted", decision: decision.decision, reasonCode: "APPROVAL_SCOPE_CREATED", approvalMode: "scope", approvalScopeId: scope.id, approvalExpiresAt: scope.expiresAt, taskId, reason: "Created a bounded task-local approval scope." });
      }
      this.admit(input, taskId, fingerprint, contextFingerprint, instruction.version, reviewedInput, conversationBinding);
      return { admission: "ask-approved", decision, telemetry, failure, actionFingerprint: fingerprint, finalActionVerified: true };
    }
    context.recordCall(input.toolName, reviewedInput, { status: "rejected", reason: approval });
    return { admission: "ask-rejected", decision, telemetry, failure };
  }
  private admit(input: PipelineInput, taskId: string, fingerprint: string, contextFingerprint: string, contextVersion: number, reviewedInput: JsonValue, conversationBinding?: { fingerprint: string; generation: number }): void {
    this.admitted.set(this.admissionKey(input.sessionId, input.toolCallId), { sessionId: input.sessionId, taskId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, fingerprint, contextFingerprint, contextVersion, conversationFingerprint: conversationBinding?.fingerprint, conversationGeneration: conversationBinding?.generation, input: reviewedInput, descriptorFingerprint: input.descriptorFingerprint, expiresAt: Date.now() + (this.options.approvalTtlMs ?? 30_000), allowed: true });
  }
  private approvalScopesIds(): string[] { return this.approvalScopes.ids(); }
  private scopeOperation(toolName: string, input: JsonValue): ScopeAction["operation"] { if (toolName === "bash") return "bash"; if (toolName === "read") return "read"; if (toolName === "edit") return "edit"; if (toolName === "write") return "write"; return "search"; }
  private scopeTarget(input: PipelineInput): string { const record = input.input && typeof input.input === "object" && !Array.isArray(input.input) ? input.input as Record<string, JsonValue> : {}; return typeof record.path === "string" ? path.resolve(input.cwd, record.path) : input.cwd; }
  private scopeTargetKind(input: PipelineInput): ScopeTargetKind { const target = this.scopeTarget(input); try { return fs.statSync(target).isDirectory() ? "directory" : "file"; } catch { return "file"; } }
  private scopeCharacteristics(action: ActionMetadata, input: PipelineInput): string[] {
    const characteristics = [action.externalImpact !== "none" ? "external-impact" : "bounded", ...(action.requiresEvaluation ? ["requires-evaluation"] : [])];
    const record = input.input && typeof input.input === "object" && !Array.isArray(input.input) ? input.input as Record<string, JsonValue> : undefined;
    const target = typeof record?.path === "string" ? path.resolve(input.cwd, record.path) : undefined;
    if (target && input.toolName === "write") characteristics.push(fs.existsSync(target) ? "overwrite" : "create-only");
    if (target && input.toolName === "edit") characteristics.push(fs.existsSync(target) ? "existing-target" : "missing-target");
    return characteristics;
  }
  private scopePreview(action: ScopeAction, ttlMs: number): string { const expires = new Date(Date.now() + ttlMs).toISOString(); return [`Allowed operations: ${action.operation}`, `Target boundary: ${action.target} (${action.targetKind ?? "file"})`, `Allowed characteristics: ${(action.characteristics ?? []).join(", ") || "none"}`, "Maximum input: 131072 bytes", `Expires: ${expires}`, "Explicit exclusions: bash, .env, credentials, secrets, private keys, security-layer files"].join("\n"); }
  private createScopeForAction(input: PipelineInput, taskId: string, action: ScopeAction): ApprovalScope { const now = Date.now(); return createApprovalScope({ sessionId: input.sessionId, taskId, contextFingerprint: action.contextFingerprint ?? "", operations: [action.operation], targets: [action.target], targetKinds: [action.targetKind ?? "file"], characteristics: [...(action.characteristics ?? [])], exclusions: ["bash", ".env", "credentials", "secret", "private-key", "security-layer"], maxInputBytes: 128 * 1024, createdAt: now, expiresAt: now + (this.options.approvalTtlMs ?? 30_000) }); }
  async recordUnexpected(input: Pick<PipelineInput, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input">, _reason?: string): Promise<void> {
    const reviewedInput = asJson(input.input);
    await this.audit({
      timestamp: new Date().toISOString(), sessionId: typeof input.sessionId === "string" && input.sessionId.trim() ? input.sessionId : "[unavailable]", taskId: this.contexts.get(input.sessionId)?.getTaskId() ?? (isValidApprovalIdentity(input.sessionId) ? `task-${input.sessionId}` : "[unavailable]"), toolCallId: typeof input.toolCallId === "string" && input.toolCallId.trim() ? input.toolCallId : "[unavailable]",
      toolName: isValidApprovalIdentity(input.toolName) ? input.toolName : "[unavailable]", cwd: isValidApprovalIdentity(input.cwd) ? input.cwd : "[unavailable]", arguments: reviewedInput, status: "rejected",
      reasonCode: "UNEXPECTED_EXCEPTION", reason: "Unexpected security-layer exception.", errorCategory: "unexpected",
    });
    const context = this.contexts.get(input.sessionId);
    context?.recordCall(input.toolName, reviewedInput, { status: "rejected", reason: "unexpected-exception" });
  }
  async executionEnd(input: { sessionId: string; toolCallId: string; toolName: string; durationMs?: number; isError: boolean; result?: unknown; cwd?: string }): Promise<void> {
    const key = this.admissionKey(input.sessionId, input.toolCallId);
    const admission = this.admitted.get(key);
    // The lifecycle event does not carry the final arguments and its context
    // may be mutable. Validate the immutable session/call/tool identity and
    // execution status before consuming the admission. A mismatched event
    // must not prevent the subsequent matching event from being recorded.
    if (!admission?.allowed || admission.sessionId !== input.sessionId || admission.toolCallId !== input.toolCallId || admission.toolName !== input.toolName || input.durationMs === undefined) return;
    this.admitted.delete(key);
    // Audit the cwd captured at the execute() boundary rather than trusting
    // the mutable lifecycle-event context.
    const context = this.contexts.get(input.sessionId);
    context?.recordCall(input.toolName, admission.input, { status: "executed", isError: input.isError, result: asJson(input.result ?? null) });
    await this.audit({ timestamp: new Date().toISOString(), status: "executed", sessionId: admission.sessionId, taskId: admission.taskId, toolCallId: admission.toolCallId, toolName: admission.toolName, cwd: admission.cwd, durationMs: input.durationMs, isError: input.isError, actionFingerprint: admission.fingerprint });
  }
}
