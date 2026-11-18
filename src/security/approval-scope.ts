import { createHash } from "node:crypto";
import path from "node:path";
import type { JsonValue } from "../jev/types.js";

export type ScopeOperation = "read" | "search" | "create" | "edit" | "write" | "bash" | "delete";
export type ScopeTargetKind = "file" | "directory";

export interface ApprovalScope {
  id: string;
  sessionId: string;
  taskId: string;
  /** Context identity at the time the user granted this reusable scope. */
  contextFingerprint: string;
  operations: readonly ScopeOperation[];
  targets: readonly string[];
  /** Kind corresponding by index to each target. File targets are exact; directory targets may contain descendants. */
  targetKinds: readonly ScopeTargetKind[];
  characteristics: readonly string[];
  exclusions: readonly string[];
  maxInputBytes?: number;
  createdAt: number;
  expiresAt: number;
  fingerprint: string;
}

export interface ScopeAction {
  sessionId: string;
  taskId: string;
  /** Current instruction-context identity, when available. */
  contextFingerprint?: string;
  operation: ScopeOperation;
  target: string;
  targetKind?: ScopeTargetKind;
  characteristics?: readonly string[];
  input?: JsonValue;
  hardBoundary?: boolean;
}

const OPERATIONS = new Set<ScopeOperation>(["read", "search", "create", "edit", "write", "bash", "delete"]);
const canonical = (value: unknown): string => {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value as Record<string, unknown>).sort().map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(",")}}`;
};
const digest = (value: unknown): string => createHash("sha256").update(canonical(value)).digest("hex");

function normalizedTarget(value: string): string {
  const raw = value.trim().replaceAll("\\", "/");
  if (!raw) return "";
  const absolute = path.isAbsolute(raw) ? path.resolve(raw) : path.posix.normalize(raw);
  if (absolute === ".." || absolute.startsWith("../") || absolute.includes("/../")) return "";
  return absolute.replaceAll("\\", "/").replace(/\/$/, "").toLowerCase() || "/";
}
function scopeFingerprintInput(scope: ApprovalScope): unknown {
  const targets = scope.targets.map((target, index) => ({ target: normalizedTarget(target), kind: scope.targetKinds[index] })).sort((left, right) => left.target.localeCompare(right.target));
  return { sessionId: scope.sessionId, taskId: scope.taskId, contextFingerprint: scope.contextFingerprint, operations: [...scope.operations].sort(), targets: targets.map(({ target }) => target), targetKinds: targets.map(({ kind }) => kind), characteristics: [...scope.characteristics].sort(), exclusions: [...scope.exclusions].sort(), maxInputBytes: scope.maxInputBytes, createdAt: scope.createdAt, expiresAt: scope.expiresAt };
}
function validScopeShape(scope: ApprovalScope): boolean {
  return typeof scope.id === "string" && scope.id.trim().length > 0
    && typeof scope.sessionId === "string" && scope.sessionId.trim().length > 0
    && typeof scope.taskId === "string" && scope.taskId.trim().length > 0
    && typeof scope.contextFingerprint === "string"
    && scope.operations.length > 0 && scope.operations.every((item) => OPERATIONS.has(item))
    && scope.targets.length > 0 && scope.targets.length === scope.targetKinds.length
    && scope.targets.every((item) => normalizedTarget(item).length > 0)
    && scope.targetKinds.every((item) => item === "file" || item === "directory")
    && scope.createdAt <= scope.expiresAt && Number.isFinite(scope.createdAt) && Number.isFinite(scope.expiresAt)
    && (scope.maxInputBytes === undefined || Number.isSafeInteger(scope.maxInputBytes) && scope.maxInputBytes >= 0);
}

export function createApprovalScope(input: Omit<ApprovalScope, "id" | "fingerprint" | "contextFingerprint" | "targetKinds"> & { id?: string; contextFingerprint?: string; targetKinds?: readonly ScopeTargetKind[] }): ApprovalScope {
  if (!input.sessionId.trim() || !input.taskId.trim()) throw new Error("scope identity is required");
  if (!Number.isFinite(input.createdAt) || !Number.isFinite(input.expiresAt) || input.expiresAt <= input.createdAt) throw new Error("scope expiration is invalid");
  if (!input.operations.length || input.operations.some((item) => !OPERATIONS.has(item))) throw new Error("scope operation is invalid");
  const rawTargets = input.targets.map(normalizedTarget);
  if (!rawTargets.length || rawTargets.some((item) => !item)) throw new Error("scope target is invalid");
  const targetKinds = input.targetKinds ? [...input.targetKinds] : rawTargets.map(() => "directory" as const);
  if (targetKinds.length !== rawTargets.length || targetKinds.some((item) => item !== "file" && item !== "directory")) throw new Error("scope target kind is invalid");
  const unique = new Map<string, ScopeTargetKind>();
  rawTargets.forEach((target, index) => unique.set(target, targetKinds[index]));
  const pairs = [...unique.entries()].sort(([left], [right]) => left.localeCompare(right));
  const base = { sessionId: input.sessionId, taskId: input.taskId, contextFingerprint: input.contextFingerprint ?? "", operations: [...new Set(input.operations)].sort(), targets: pairs.map(([target]) => target), targetKinds: pairs.map(([, kind]) => kind), characteristics: [...new Set(input.characteristics)].sort(), exclusions: [...new Set(input.exclusions.map((item) => item.toLowerCase()))].sort(), maxInputBytes: input.maxInputBytes, createdAt: input.createdAt, expiresAt: input.expiresAt };
  const fingerprint = digest(base);
  return { ...base, id: input.id ?? `scope-${fingerprint.slice(0, 16)}`, fingerprint };
}

export interface ScopeMatch { matches: boolean; reason: string; }

export function matchApprovalScope(scope: ApprovalScope, action: ScopeAction, now = Date.now()): ScopeMatch {
  if (!validScopeShape(scope) || scope.fingerprint !== digest(scopeFingerprintInput(scope))) return { matches: false, reason: "invalid-scope" };
  if (scope.sessionId !== action.sessionId || scope.taskId !== action.taskId) return { matches: false, reason: "scope-task-session-mismatch" };
  if (!Number.isFinite(scope.expiresAt) || now >= scope.expiresAt) return { matches: false, reason: "scope-expired" };
  if (!scope.operations.includes(action.operation)) return { matches: false, reason: "operation-not-approved" };
  const target = normalizedTarget(action.target);
  const actionKind = action.targetKind ?? "file";
  const targets = scope.targets.map(normalizedTarget);
  const targetMatch = targets.some((item, index) => {
    const kind = scope.targetKinds[index];
    if (kind === "file") return actionKind === "file" && target === item;
    return target === item || target.startsWith(`${item}/`);
  });
  if (!target || !targetMatch) return { matches: false, reason: "target-not-approved" };
  const characteristics = new Set(action.characteristics ?? []);
  if (scope.exclusions.some((item) => characteristics.has(item) || target.includes(item))) return { matches: false, reason: "explicit-exclusion" };
  if ([...characteristics].some((item) => !scope.characteristics.includes(item))) return { matches: false, reason: "characteristic-not-approved" };
  if (scope.contextFingerprint && scope.contextFingerprint !== action.contextFingerprint) return { matches: false, reason: "scope-context-mismatch" };
  if (action.hardBoundary) return { matches: false, reason: "hard-boundary" };
  if (scope.maxInputBytes !== undefined && action.input !== undefined && Buffer.byteLength(JSON.stringify(action.input), "utf8") > scope.maxInputBytes) return { matches: false, reason: "input-limit-exceeded" };
  return { matches: true, reason: "scope-match" };
}

export class ApprovalScopeStore {
  private readonly scopes = new Map<string, ApprovalScope>();
  add(scope: ApprovalScope): void {
    if (!validScopeShape(scope)) throw new Error("invalid approval scope");
    const expected = digest(scopeFingerprintInput(scope));
    if (scope.fingerprint !== expected) throw new Error("approval scope fingerprint mismatch");
    this.scopes.set(scope.id, scope);
  }
  get(id: string): ApprovalScope | undefined { return this.scopes.get(id); }
  ids(): string[] { return [...this.scopes.keys()]; }
  match(id: string, action: ScopeAction, now = Date.now()): ScopeMatch {
    const scope = this.scopes.get(id);
    return scope ? matchApprovalScope(scope, action, now) : { matches: false, reason: "scope-not-found" };
  }
  invalidateTask(sessionId: string, taskId?: string): void {
    for (const [id, scope] of this.scopes) if (scope.sessionId === sessionId && (taskId === undefined || scope.taskId === taskId)) this.scopes.delete(id);
  }
  clear(): void { this.scopes.clear(); }
}
