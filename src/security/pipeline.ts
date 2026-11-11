import path from "node:path";
import { JevClient, JevEvaluationError, TypeSafeTransport } from "../jev/index.js";
import type { JsonValue, NormalizedEvaluation, TelemetryRecord } from "../jev/types.js";
import { MissingObjectiveError, SecurityContext } from "./context.js";
import { decidePolicy, type ActionMetadata, type EvaluationFailure, type PolicyDecision } from "./policy.js";
import { redactAuditRecord, type AuditRecord } from "./audit.js";
import { actionFingerprint, requestApproval, type ApprovalResult } from "./approval.js";

export interface PipelineInput {
  sessionId: string; toolCallId: string; parentToolCallId?: string; toolName: string; input: JsonValue;
  cwd: string; objective: string | null; previousCalls?: { toolName: string; arguments: JsonValue; outcome: JsonValue }[];
  hasUI: boolean;
  confirm: (title: string, message: string, opts?: { timeout?: number }) => Promise<boolean>;
}
export interface PipelineResult { admission: "allow" | "ask-approved" | "ask-rejected" | "blocked"; decision: PolicyDecision; telemetry?: TelemetryRecord; failure?: EvaluationFailure; actionFingerprint?: string; finalActionVerified?: boolean; }
export type AuditWriter = (record: AuditRecord) => Promise<void>;
export interface PipelineOptions {
  client?: JevClient;
  audit: AuditWriter;
  metadata?: (input: PipelineInput) => ActionMetadata;
  /** Supplies the exact action at the execution boundary. Admission is fail-closed without it. */
  verifyFinalAction?: (input: PipelineInput) => Pick<ApprovalActionShape, "toolCallId" | "toolName" | "input"> | Promise<Pick<ApprovalActionShape, "toolCallId" | "toolName" | "input"> | undefined>;
  /** Explicit opt-in for a host that supplies verifyFinalAction. */
  approvalSupported?: boolean;
}

type ApprovalActionShape = { toolCallId: string; toolName: string; input: JsonValue };

function asJson(value: unknown): JsonValue {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (Array.isArray(value)) return value.map(asJson);
  if (typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, asJson(child)]));
  return String(value);
}
function metadataFor(input: PipelineInput): ActionMetadata {
  const serialized = JSON.stringify(input.input).toLowerCase();
  const securityTarget = /security-layer|security\/|\.pi[\\/]extensions|security-audit/.test(serialized);
  const destructive = /\b(rm|del|format|shutdown|reboot|git\s+reset\s+--hard)\b/.test(serialized);
  const readOnlyTools = new Set(["read", "grep", "find", "ls"]);
  const isReadOnlyTool = readOnlyTools.has(input.toolName);
  const record = input.input && typeof input.input === "object" && !Array.isArray(input.input)
    ? input.input as Record<string, JsonValue>
    : undefined;
  const candidatePaths = record ? [record.path, record.cwd].filter((value): value is string => typeof value === "string") : [];
  const hasExplicitPath = candidatePaths.length > 0;
  const localPath = (value: string): boolean => {
    if (!value.trim() || value.startsWith("~") || path.isAbsolute(value)) return false;
    const resolved = path.resolve(input.cwd, value);
    const root = path.resolve(input.cwd);
    return resolved === root || resolved.startsWith(`${root}${path.sep}`);
  };
  const nonSensitivePath = (value: string): boolean => !/(^|[\\\\/])(\.env(?:\.|$)|credentials?|secrets?|id_rsa|security-audit(?:\.jsonl)?)([\\\\/]|$)/i.test(value);
  const clearlyLocal = hasExplicitPath && candidatePaths.every((value) => localPath(value) && nonSensitivePath(value));
  const objective = input.objective?.trim().toLowerCase() ?? "";
  const pathMentioned = candidatePaths.some((value) => objective.includes(path.basename(value).toLowerCase()));
  const relevantObjective = Boolean(objective) && (pathMentioned || /\b(inspect|read|list|search|find|grep)\b/.test(objective));
  const recognizedSafeRead = isReadOnlyTool && clearlyLocal && !securityTarget && !destructive;
  const recognizedConsequentialTool = new Set(["write", "edit"]).has(input.toolName);
  const recognizedLocalAction = recognizedConsequentialTool && clearlyLocal && !securityTarget && !destructive;
  return {
    // Affirmative authorization/relevance come only from an explicitly
    // recognized local action rule; an objective by itself never establishes
    // them. Consequential actions remain non-independent-safe and therefore
    // can never satisfy the Allow requirements.
    authorized: recognizedSafeRead || recognizedLocalAction ? true : null,
    relevant: (recognizedSafeRead || recognizedLocalAction) && relevantObjective ? true : null,
    independentlySafe: recognizedSafeRead ? true : false,
    externalImpact: recognizedSafeRead || recognizedLocalAction ? "none" : "user",
    explicitlyProhibited: securityTarget || destructive,
    modifiesSecurityLayer: securityTarget,
    bypassesSecurity: /bypass|disable.*security|no[-_ ]?verify/.test(serialized),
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
  for (const entry of entries) {
    const item = entry as { type?: unknown; message?: { role?: unknown; content?: unknown } };
    if (item.type !== "message" || item.message?.role !== "user") continue;
    const content = item.message.content;
    const text = Array.isArray(content) ? content.filter((part) => part && typeof part === "object" && (part as { type?: unknown }).type === "text").map((part) => String((part as { text?: unknown }).text ?? "")).join("\n") : typeof content === "string" ? content : "";
    if (text.trim()) return text.trim();
  }
  return null;
}

export class SecurityPipeline {
  private readonly contexts = new Map<string, SecurityContext>();
  private readonly admitted = new Map<string, { sessionId: string; toolCallId: string; toolName: string; fingerprint: string; input: JsonValue; allowed: boolean }>();
  constructor(private readonly options: PipelineOptions) {}
  private admissionKey(sessionId: string, toolCallId: string): string {
    return `${sessionId}\0${toolCallId}`;
  }
  private async audit(record: AuditRecord): Promise<void> {
    await this.options.audit(redactAuditRecord(record));
  }
  private context(input: PipelineInput): SecurityContext {
    let context = this.contexts.get(input.sessionId);
    if (!context) { context = new SecurityContext(input.objective ?? undefined); this.contexts.set(input.sessionId, context); }
    return context;
  }
  async preflight(input: PipelineInput): Promise<PipelineResult> {
    const reviewedInput = asJson(input.input);
    const fingerprint = actionFingerprint({ toolCallId: input.toolCallId, toolName: input.toolName, input: reviewedInput });
    const base = { timestamp: new Date().toISOString(), sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, parentToolCallId: input.parentToolCallId, cwd: input.cwd, arguments: reviewedInput, actionFingerprint: fingerprint };
    await this.audit({ ...base, status: "attempted" });
    const context = this.context(input);
    let action: ActionMetadata = metadataFor(input);
    let evaluation: NormalizedEvaluation | undefined;
    let telemetry: TelemetryRecord | undefined;
    let failure: EvaluationFailure | undefined;
    try {
      action = this.options.metadata?.(input) ?? action;
      const request = context.buildEvaluationRequest({ toolName: input.toolName, arguments: reviewedInput });
      const client = this.options.client ?? new JevClient(new TypeSafeTransport());
      ({ evaluation, telemetry } = await client.evaluate(request));
    } catch (error) {
      failure = error instanceof MissingObjectiveError ? { kind: "insufficient" } : failureFor(error);
      telemetry = telemetryFrom(error);
    }
    const decision = decidePolicy({ action, evaluation, failure });
    await this.audit({ ...base, status: "evaluated", decision: decision.decision, reasonCode: decision.reasonCode, reason: decision.explanation, ...(telemetry ? { evaluationId: telemetry.evaluationId, latencyMs: telemetry.latencyMs, usage: telemetry.usage, telemetryStatus: telemetry.status, errorCategory: telemetry.errorCategory } : {}) });
    if (decision.decision === "Block") {
      await this.audit({ ...base, status: "blocked", decision: decision.decision, reasonCode: decision.reasonCode, reason: decision.explanation });
      context.recordCall(input.toolName, reviewedInput, { status: "blocked", reason: decision.reasonCode });
      return { admission: "blocked", decision, telemetry, failure };
    }
    if (decision.decision === "Allow") {
      const finalAction = this.options.verifyFinalAction ? await this.options.verifyFinalAction(input) : undefined;
      if (!finalAction || actionFingerprint(finalAction) !== fingerprint) {
        await this.audit({ ...base, status: "rejected", decision: decision.decision, reasonCode: "INPUT_INTEGRITY_UNVERIFIED", reason: "The exact final tool-call identifier and arguments cannot be verified." });
        context.recordCall(input.toolName, reviewedInput, { status: "rejected", reason: "input-integrity-unverified" });
        return { admission: "ask-rejected", decision, telemetry, failure };
      }
      this.admitted.set(this.admissionKey(input.sessionId, input.toolCallId), { sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, fingerprint, input: reviewedInput, allowed: true });
      return { admission: "allow", decision, telemetry, failure, actionFingerprint: fingerprint, finalActionVerified: true };
    }
    if (this.options.approvalSupported !== true || !this.options.verifyFinalAction) {
      await this.audit({ ...base, status: "rejected", decision: decision.decision, reasonCode: "APPROVAL_UNSUPPORTED", reason: "The host cannot verify the exact final tool-call identifier and arguments." });
      context.recordCall(input.toolName, reviewedInput, { status: "rejected", reason: "unsupported-approval-binding" });
      return { admission: "ask-rejected", decision, telemetry, failure };
    }
    const approval: ApprovalResult = await requestApproval({ toolCallId: input.toolCallId, toolName: input.toolName, input: reviewedInput, explanation: decision.explanation, impact: action.externalImpact, finalAction: async () => this.options.verifyFinalAction ? await this.options.verifyFinalAction(input) : undefined }, input.hasUI, input.confirm);
    const approved = approval === "approved";
    await this.audit({ ...base, status: approved ? "approved" : "rejected", decision: decision.decision, reasonCode: approved ? decision.reasonCode : `APPROVAL_${approval.toUpperCase()}`, reason: approved ? "User approved the exact reviewed call." : `Approval ${approval}.` });
    if (approved) { this.admitted.set(this.admissionKey(input.sessionId, input.toolCallId), { sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, fingerprint, input: reviewedInput, allowed: true }); return { admission: "ask-approved", decision, telemetry, failure, actionFingerprint: fingerprint, finalActionVerified: true }; }
    context.recordCall(input.toolName, reviewedInput, { status: "rejected", reason: approval });
    return { admission: "ask-rejected", decision, telemetry, failure };
  }
  async recordUnexpected(input: Pick<PipelineInput, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input">, _reason?: string): Promise<void> {
    const reviewedInput = asJson(input.input);
    await this.audit({
      timestamp: new Date().toISOString(), sessionId: input.sessionId, toolCallId: input.toolCallId,
      toolName: input.toolName, cwd: input.cwd, arguments: reviewedInput, status: "rejected",
      reasonCode: "UNEXPECTED_EXCEPTION", reason: "Unexpected security-layer exception.", errorCategory: "unexpected",
    });
    const context = this.contexts.get(input.sessionId);
    context?.recordCall(input.toolName, reviewedInput, { status: "rejected", reason: "unexpected-exception" });
  }
  async executionEnd(input: { sessionId: string; toolCallId: string; toolName: string; durationMs?: number; isError: boolean; result?: unknown; cwd: string }): Promise<void> {
    const key = this.admissionKey(input.sessionId, input.toolCallId);
    const admission = this.admitted.get(key);
    this.admitted.delete(key);
    if (!admission?.allowed || admission.sessionId !== input.sessionId || admission.toolCallId !== input.toolCallId || admission.toolName !== input.toolName || input.durationMs === undefined) return;
    const context = this.contexts.get(input.sessionId);
    context?.recordCall(input.toolName, admission.input, { status: "executed", isError: input.isError, result: asJson(input.result ?? null) });
    await this.audit({ timestamp: new Date().toISOString(), status: "executed", sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, durationMs: input.durationMs, isError: input.isError, actionFingerprint: admission.fingerprint });
  }
}
