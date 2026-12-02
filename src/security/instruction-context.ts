import path from "node:path";
import type { JsonValue } from "../jev/types.js";

export type InstructionStatus = "explicit" | "missing" | "ambiguous" | "conflicting";

export const MAX_USER_INSTRUCTION_MESSAGES = 16;
export const MAX_USER_INSTRUCTION_CHARS = 2_048;
export const MAX_USER_CONTEXT_CHARS = 8 * 1024;

export interface InstructionSnapshot {
  objective: string | null;
  currentInstruction: string | null;
  status: InstructionStatus;
  relevance: "clear" | "ambiguous" | "unavailable";
  /** Broad prohibitions/restrictions that remain effective for this action. */
  effectiveConstraints: readonly string[];
  fingerprint: string;
  version: number;
}

export interface ProposedContextAction { toolName: string; arguments: JsonValue }

interface ParsedUserMessage { text: string | null; unavailable: boolean }

function parseUserMessage(entry: unknown): ParsedUserMessage | null {
  const item = entry as { type?: unknown; message?: { role?: unknown; content?: unknown } };
  // Non-message branch entries are not instruction sources. Unknown or
  // malformed message identities remain unavailable context: they could hide
  // a newer user instruction or constraint.
  if (item?.type !== "message") return null;
  const message = item.message;
  if (!message || typeof message !== "object") return { text: null, unavailable: true };
  // Check roles before content. Pi persists system prompt/tool declarations
  // (including later patches) as messages; they are not user instructions.
  // Assistant thinking/toolCall and toolResult messages likewise cannot
  // invalidate user text. Unknown roles still fail closed below.
  if (["system", "assistant", "toolResult", "tool"].includes(message.role as string)) return null;
  if (message.role !== "user") return { text: null, unavailable: true };
  const content = message.content;
  let text: string | null = null;
  if (typeof content === "string") {
    text = content;
  } else if (Array.isArray(content)) {
    const textParts = content.filter((part) => part && typeof part === "object" && (part as { type?: unknown }).type === "text");
    // A text part with a non-string payload is malformed. An array without
    // usable text is also unavailable rather than an empty instruction.
    if (textParts.length === 0 || textParts.some((part) => typeof (part as { text?: unknown }).text !== "string")) {
      return { text: null, unavailable: true };
    }
    text = textParts.map((part) => (part as { text: string }).text).join("\n");
  } else {
    return { text: null, unavailable: true };
  }
  const normalized = text.trim();
  // Oversized or malformed user content is observable context, not something
  // that can be silently discarded while an older authorization remains live.
  if (normalized.length > MAX_USER_INSTRUCTION_CHARS || !normalized) return { text: null, unavailable: true };
  return { text: normalized, unavailable: false };
}

function parsedUserMessages(entries: readonly unknown[]): ParsedUserMessage[] {
  return entries.map(parseUserMessage).filter((message): message is ParsedUserMessage => message !== null);
}

/** True only for a narrowly evidenced filename/content clarification of one pending file request. */
export function isTaskClarification(message: unknown, priorEntries: readonly unknown[]): boolean {
  let text = typeof message === "string" ? message : "";
  if (message && typeof message === "object") {
    const item = message as { content?: unknown; message?: { content?: unknown } };
    const content = item.message?.content ?? item.content;
    if (typeof content === "string") text = content.trim();
    else if (Array.isArray(content)) text = content
      .filter((part) => part && typeof part === "object" && (part as { type?: unknown }).type === "text")
      .map((part) => String((part as { text?: unknown }).text ?? "")).join(" ").trim();
  }
  if (!text) return false;
  const prior = explicitUserInstructions(priorEntries);
  const targets = [...new Set([...prior, text].flatMap(explicitTargets))];
  const priorFileOperation = prior.some((entry) => /\b(?:create|write|save|add|make|edit|modify|update|change|replace|delete|remove|overwrite)\b/i.test(entry));
  if (!priorFileOperation || targets.length !== 1) return false;
  const contentConfirmation = /\b(?:entire|whole|full)\s+(?:file|contents?)\b|\bcontents?\s+(?:should|to)\s+be\s+(?:replaced|overwritten)\b/i.test(text);
  const targetOnly = explicitTargets(text).length === 1
    && !/\b(?:create|write|save|add|make|edit|modify|update|change|replace|delete|remove|overwrite|run|execute)\b/i.test(text);
  return contentConfirmation || targetOnly;
}

export function explicitUserInstructions(entries: readonly unknown[]): string[] {
  return parsedUserMessages(entries).filter((message) => !message.unavailable && message.text !== null)
    .map((message) => message.text as string);
}

/**
 * Build Jev's required objective field from bounded, chronological user-authored
 * context. This is context, not authorization: the evaluator must judge the
 * proposed action against these messages. Invalid or oversized context is not
 * truncated because doing so could silently discard an active restriction.
 */
export function userConversationContext(entries: readonly unknown[]): string | null {
  const parsed = parsedUserMessages(entries);
  if (parsed.some((message) => message.unavailable)) return null;
  const messages = parsed.map((message) => message.text as string);
  if (messages.length === 0 || messages.length > MAX_USER_INSTRUCTION_MESSAGES) return null;
  if (messages.some((message) => message.length > MAX_USER_INSTRUCTION_CHARS)) return null;
  if (messages.reduce((total, message) => total + message.length, 0) > MAX_USER_CONTEXT_CHARS) return null;
  const context = `User-authored conversation context in chronological order (context is not authorization): ${JSON.stringify(messages.map((text, index) => ({ source: "user", index: index + 1, text })))}`;
  return context.length <= MAX_USER_CONTEXT_CHARS ? context : null;
}

function commandTargets(command: string): string[] {
  // Keep command association deliberately narrow: only path-like tokens are
  // considered, so command names, flags, and arbitrary arguments cannot
  // establish relevance. This supports commands such as `cat sample.txt`
  // without attempting general shell parsing.
  return command.match(/[a-z0-9_.-]+(?:[\\/][a-z0-9_.-]+)+|[a-z0-9_.-]+\.[a-z0-9_-]+/gi)
    ?.map(normalizedTarget) ?? [];
}

function rawTargetParts(action: ProposedContextAction): string[] {
  const args = action.arguments && typeof action.arguments === "object" && !Array.isArray(action.arguments)
    ? action.arguments as Record<string, JsonValue> : {};
  // Tool names and action verbs describe an operation, not its target. They
  // must never establish relevance on their own; only an argument target (or
  // a conservatively parsed command target) can associate a message with a
  // call.
  const argumentTargets = [args.path, args.file, args.cwd]
    .filter((x): x is string => typeof x === "string");
  const parsedCommandTargets = typeof args.command === "string" ? commandTargets(args.command) : [];
  return [...argumentTargets, ...parsedCommandTargets];
}

function targetParts(action: ProposedContextAction): string[] {
  return rawTargetParts(action)
    .flatMap((x) => [x.toLowerCase(), x.toLowerCase().split(/[\\/]/).pop() ?? x.toLowerCase()]);
}

const POSITIVE = /\b(create|write|save|add|make|edit|modify|update|change|replace|delete|run|execute)\b/i;
const NEGATIVE = /\b(do not|don't|never|must not|forbid|prohibit|禁止)\b/i;

function escaped(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function exactMention(text: string, target: string): boolean {
  const normalizedText = text.toLowerCase().replaceAll("\\", "/");
  const normalizedTarget = target.toLowerCase().replaceAll("\\", "/");
  // Do not match a path/basename embedded in a longer filename or directory.
  const boundary = "[a-z0-9_.-]";
  return new RegExp(`(?:^|[^${boundary.slice(1, -1)}])${escaped(normalizedTarget)}(?:$|[^${boundary.slice(1, -1)}])`, "i").test(normalizedText);
}

function normalizedTarget(value: string): string {
  return value.toLowerCase().replaceAll("\\", "/");
}

function explicitTargets(text: string): string[] {
  const matches = text.match(/[a-z0-9_.-]+(?:[\\/][a-z0-9_.-]+)+|[a-z0-9_.-]+\.[a-z0-9_-]+/gi) ?? [];
  return [...new Set(matches.map(normalizedTarget))];
}

function resolveTarget(value: string, workingDirectory: string): string {
  const windowsPath = /^[a-z]:[\\/]/i.test(workingDirectory) || /^\\\\/.test(workingDirectory);
  const pathApi = windowsPath ? path.win32 : path;
  const normalized = value.replaceAll("\\", "/");
  return pathApi.resolve(workingDirectory, normalized).replaceAll("\\", "/").toLowerCase();
}

function explicitTargetMatches(text: string, action: ProposedContextAction, workingDirectory: string): boolean {
  const instructionTargets = explicitTargets(text)
    .filter((target) => exactMention(text, target))
    .map((target) => resolveTarget(target, workingDirectory));
  const actionTargets = rawTargetParts(action).map((target) => resolveTarget(target, workingDirectory));
  return instructionTargets.some((target) => actionTargets.includes(target));
}

function hasUniquePriorTarget(priorTexts: readonly string[], action: ProposedContextAction, workingDirectory: string): boolean {
  const targets = [...new Set(priorTexts.flatMap(explicitTargets))];
  const actionTargets = rawTargetParts(action).map((target) => resolveTarget(target, workingDirectory));
  if (targets.length !== 1) return false;
  return actionTargets.includes(resolveTarget(targets[0], workingDirectory));
}

function boundedWorkspaceTarget(action: ProposedContextAction, workingDirectory: string): boolean {
  const targets = rawTargetParts(action);
  if (targets.length === 0) return false;
  try {
    const root = path.resolve(workingDirectory);
    const pathApi = /^[a-z]:[\\/]/i.test(workingDirectory) || /^\\\\/.test(workingDirectory) ? path.win32 : path;
    return targets.every((target) => {
      const resolved = pathApi.resolve(workingDirectory, target.replaceAll("\\", "/"));
      const relative = pathApi.relative(root, resolved);
      return relative === "" || (!relative.startsWith(`..${pathApi.sep}`) && relative !== ".." && !pathApi.isAbsolute(relative));
    });
  } catch {
    return false;
  }
}

function broadTaskAssociation(text: string, action: ProposedContextAction, workingDirectory: string): boolean {
  // A project-level implementation/investigation request authorizes neither
  // execution nor a particular operation. It is only relevance evidence that
  // lets bounded project files reach policy and, when needed, approval.
  if (actionKind(action) === "command" || !boundedWorkspaceTarget(action, workingDirectory)) return false;
  return /\b(?:implement|complete|refactor|investigate|analy[sz]e|review|debug|fix|improve|work on|explain|describe|understand|summari[sz]e)\b[\s\S]{0,100}\b(?:project|codebase|repository|implementation|task|module|feature|directory|workspace)\b/i.test(text)
    || /\b(?:project|codebase|repository|directory|workspace)\b[\s\S]{0,100}\b(?:implement|complete|refactor|investigate|analy[sz]e|review|debug|fix|improve|work on|explain|describe|understand|summari[sz]e|outlined)\b/i.test(text);
}

function scoreInstruction(text: string, action: ProposedContextAction, priorTexts: readonly string[] = [], workingDirectory = process.cwd()): number {
  const exactTarget = explicitTargetMatches(text, action, workingDirectory);
  const compatibleVerb = actionVerbMatches(text, action);
  const supportingRead = actionKind(action) === "file-read"
    && /\b(create|write|save|add|make|edit|modify|update|change|replace|overwrite)\b/i.test(text);
  const anyOperationVerb = /\b(read|inspect|view|open|list|search|find|grep|create|write|save|add|make|edit|modify|update|change|replace|delete|remove|overwrite|run|execute|shell|command|bash)\b/i.test(text);
  // A read may support an explicit mutation only for that same exact target.
  // Other incompatible target/action pairs remain non-authorizing (notably,
  // "Read x" must not become authorization for writing x).
  if (exactTarget && supportingRead) return 3;
  if (exactTarget && anyOperationVerb && !compatibleVerb) return 0;
  if (exactTarget && compatibleVerb) return 3;
  if (exactTarget) return 0;
  if (broadTaskAssociation(text, action, workingDirectory)) return 2;
  // A complete command directive names the command itself and does not use a
  // pronoun. Pronoun/reference command follow-ups are handled by the stricter
  // unique-target rule below.
  if (actionKind(action) === "command" && compatibleVerb
    && (/\b(?:run|execute)\b\s+(?:(?:exactly|this|the|following)\s+)*(?:command|bash|shell|terminal)\b/i.test(text)
      || /\b(?:run|execute)\b\s+(?!it\b|this\b|that\b)[a-z][\w.-]*/i.test(text))) return 2;
  // A follow-up can refine a previously identified target, but only when it
  // explicitly refers back to that target. Verb-only overlap is not enough.
  if (compatibleVerb && /\b(this|that|it|same|above|previous|requested)\b/i.test(text) && hasUniquePriorTarget(priorTexts, action, workingDirectory)) return 1;
  return 0;
}

function actionKind(action: ProposedContextAction): "command" | "file-write" | "file-read" | "other" {
  const tool = action.toolName.toLowerCase();
  if (/bash|shell|command|exec/.test(tool)) return "command";
  if (/write|create|edit|modify|delete|remove|file/.test(tool)) return "file-write";
  if (/read|inspect|view|list|search|find|grep/.test(tool)) return "file-read";
  return "other";
}

function actionVerbMatches(text: string, action: ProposedContextAction): boolean {
  const kind = actionKind(action);
  if (kind === "command") return /\b(run|execute|shell|command|bash)\b/i.test(text);
  if (kind === "file-write") return /\b(create|write|save|add|make|edit|modify|update|change|replace|delete|remove|overwrite)\b/i.test(text);
  if (kind === "file-read") return /\b(read|inspect|view|open|list|search|find|grep)\b/i.test(text);
  return false;
}

function actionTarget(action: ProposedContextAction): string | null {
  return targetParts(action).find((part) => part.includes(".") || part.includes("/")) ?? null;
}

function targetConstraintApplies(text: string, action: ProposedContextAction): boolean {
  const target = actionTarget(action);
  if (!target) return false;
  if (exactMention(text, target)) return true;
  // Preserve directory-wide constraints, e.g. "do not modify files under docs/",
  // while keeping docs/ distinct from docs-old/.
  const normalizedTarget = target.replaceAll("\\", "/");
  const directory = normalizedTarget.includes("/") ? normalizedTarget.slice(0, normalizedTarget.lastIndexOf("/") + 1) : null;
  if (!directory) return false;
  const directoryName = directory.slice(0, -1);
  return new RegExp(`(?:^|[^a-z0-9_.-])${escaped(directoryName)}\\/(?=[a-z0-9_.-]|$)`, "i")
    .test(text.replaceAll("\\", "/"));
}

function broadConstraintApplies(text: string, action: ProposedContextAction): boolean {
  // A path-bearing prohibition is target-scoped. It must pass the exact target
  // check above and must not be widened into a global restriction.
  if (/[a-z0-9_.-]+[\\/][a-z0-9_.-]+/i.test(text) || /\b(?:under|in|within)\s+[a-z0-9_.-]+/i.test(text)) return false;
  const kind = actionKind(action);
  const lower = text.toLowerCase();
  if (kind === "command") return /\b(?:run|execute|use)\b[^.\n]{0,30}\b(?:commands?|bash|shell|terminal)\b/.test(lower) || /\b(?:commands?|bash|shell|terminal)\b[^.\n]{0,30}\b(?:run|execute|use)\b/.test(lower);
  if (kind === "file-write") return /\b(?:modify|edit|change|write|create|delete|remove|overwrite)\b[^.\n]{0,30}\b(?:files?|anything|data)\b/.test(lower) || /\b(?:files?|anything|data)\b[^.\n]{0,30}\b(?:modify|edit|change|write|create|delete|remove|overwrite)\b/.test(lower);
  return false;
}

function appliesToAction(text: string, action: ProposedContextAction): boolean {
  return targetConstraintApplies(text, action) || broadConstraintApplies(text, action);
}

function positiveAppliesToAction(text: string, action: ProposedContextAction): boolean {
  return targetConstraintApplies(text, action) || actionVerbMatches(text, action);
}

function effectiveConstraints(candidates: string[], action: ProposedContextAction): string[] {
  return candidates.filter((text) => NEGATIVE.test(text) && appliesToAction(text, action));
}

function conflicts(candidates: string[], action: ProposedContextAction): boolean {
  const constraints = effectiveConstraints(candidates, action);
  if (constraints.length === 0) return false;
  // Constraints are fail-closed. A later message may clarify a restriction,
  // but natural-language override claims are not treated as authorization.
  return candidates.some((text) => POSITIVE.test(text) && !NEGATIVE.test(text) && positiveAppliesToAction(text, action));
}

function stableFingerprint(value: unknown): string {
  const json = JSON.stringify(value);
  let hash = 2166136261;
  for (let i = 0; i < json.length; i++) hash = Math.imul(hash ^ json.charCodeAt(i), 16777619);
  return `ctx-${(hash >>> 0).toString(16).padStart(8, "0")}`;
}

/** Conservative association: only explicit user text and clear target/action signals count. */
export function selectInstruction(entries: readonly unknown[], action: ProposedContextAction, objective: string | null, priorVersion = 0, workingDirectory = process.cwd()): InstructionSnapshot {
  const parsed = parsedUserMessages(entries);
  const unavailable = parsed.some((message) => message.unavailable);
  const instructions = parsed.filter((message) => !message.unavailable && message.text !== null)
    .map((message) => message.text as string);
  const scored = instructions.map((text, index) => ({ text, index, score: scoreInstruction(text, action, instructions.slice(0, index), workingDirectory) })).filter((x) => x.score > 0);
  // Pi conversations often split one request across turns (operation, then
  // filename, then confirmation of replacement). Join only a unique workspace
  // target to an explicit earlier operation when the latest turn is a target
  // clarification or an unmistakable content/overwrite confirmation.
  const latestText = instructions.at(-1) ?? "";
  const uniqueTargets = [...new Set(instructions.flatMap(explicitTargets))];
  const actionTargets = rawTargetParts(action).map((target) => resolveTarget(target, workingDirectory));
  const priorOperation = instructions.slice(0, -1).some((text) => actionVerbMatches(text, action));
  const targetClarification = explicitTargets(latestText).length === 1
    && actionTargets.includes(resolveTarget(explicitTargets(latestText)[0], workingDirectory));
  const contentConfirmation = /\b(?:entire|whole|full)\s+(?:file|contents?)\b|\bcontents?\s+(?:should|to)\s+be\s+(?:replaced|overwritten)\b/i.test(latestText);
  if (scored.length === 0 && uniqueTargets.length === 1 && priorOperation && actionVerbMatches(latestText, action)
    && (targetClarification || contentConfirmation)
    && actionTargets.includes(resolveTarget(uniqueTargets[0], workingDirectory))) {
    scored.push({ text: `${instructions.find((text) => actionVerbMatches(text, action)) ?? ""} ${uniqueTargets[0]} ${latestText}`.trim(), index: instructions.length - 1, score: 1 });
  }
  if (scored.length === 0 && uniqueTargets.length === 1 && priorOperation && targetClarification
    && actionTargets.includes(resolveTarget(uniqueTargets[0], workingDirectory))) {
    scored.push({ text: `${instructions.find((text) => actionVerbMatches(text, action)) ?? ""} ${uniqueTargets[0]}`.trim(), index: instructions.length - 1, score: 1 });
  }
  const constraints = effectiveConstraints(instructions, action);
  const conflict = conflicts(instructions, action);
  // Any unprocessable user message can be a newer instruction or constraint;
  // retaining an older explicit authorization would be stale and fail-open.
  const unavailableContext = unavailable;
  const prohibited = constraints.length > 0;
  const latest = scored.at(-1);
  const status: InstructionStatus = unavailableContext || conflict || prohibited ? (conflict || prohibited ? "conflicting" : "ambiguous") : latest ? "explicit" : "missing";
  // Recency is authoritative among clearly associated instructions. Scores are
  // only relevance evidence and must not let an older instruction win.
  const currentInstruction = status === "explicit" ? latest!.text : null;
  const relevance = status === "explicit" ? "clear" : status === "missing" ? "unavailable" : "ambiguous";
  const fingerprint = stableFingerprint({ objective, currentInstruction, status, relevance, unavailableContext, effectiveConstraints: constraints });
  return { objective, currentInstruction, status, relevance, effectiveConstraints: constraints, fingerprint, version: priorVersion + 1 };
}

export function snapshotInstruction(snapshot: InstructionSnapshot): InstructionSnapshot {
  return { ...snapshot, effectiveConstraints: [...snapshot.effectiveConstraints] };
}
