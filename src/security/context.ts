import { MAX_OBSERVABLE_CALLS } from "../jev/types.js";
import type { EvaluationRequest, JsonValue, ObservableToolCall } from "../jev/types.js";

export interface ProposedAction {
  toolName: string;
  arguments: JsonValue;
  workspace?: EvaluationRequest["workspace"];
  securityMetadata?: EvaluationRequest["securityMetadata"];
  riskAssessment?: EvaluationRequest["riskAssessment"];
}

export type AuthorizationState = "unknown" | "user-authorized" | "approval-required";

export interface TaskContextState {
  sessionId: string | null;
  taskId: string;
  objective: string | null;
  currentInstruction: string | null;
  constraints: string[];
  authorization: AuthorizationState;
  taskHistory: ObservableToolCall[];
  contextFingerprint: string | null;
  contextVersion: number;
}

export interface ContextSnapshot extends TaskContextState {
  previousCalls: ObservableToolCall[];
}

export class MissingObjectiveError extends Error {
  constructor() {
    super("An objective is required to construct an evaluation request");
    this.name = "MissingObjectiveError";
  }
}

function cloneJson(value: JsonValue): JsonValue {
  if (Array.isArray(value)) return value.map(cloneJson);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, cloneJson(child)]));
  }
  return value;
}

function cloneCall(call: ObservableToolCall): ObservableToolCall {
  return { toolName: call.toolName, arguments: cloneJson(call.arguments), outcome: cloneJson(call.outcome) };
}

/** Bounded, observable-only context for an evaluation request. */
export class SecurityContext {
  readonly historyLimit: number;
  private objective: string | null;
  private readonly calls: ObservableToolCall[] = [];
  private currentInstruction: string | null = null;
  private constraints: string[] = [];
  private authorization: AuthorizationState = "unknown";
  private contextFingerprint: string | null = null;
  private contextVersion = 0;
  private sessionId: string | null = null;
  private taskId = "task-1";

  constructor(objective?: string, historyLimit = MAX_OBSERVABLE_CALLS, sessionId: string | null = null, taskId = "task-1") {
    if (!Number.isInteger(historyLimit) || historyLimit < 1 || historyLimit > MAX_OBSERVABLE_CALLS) {
      throw new RangeError(`historyLimit must be an integer from 1 through ${MAX_OBSERVABLE_CALLS}`);
    }
    this.historyLimit = historyLimit;
    this.objective = objective === undefined || objective.trim().length === 0 ? null : objective.trim();
    this.sessionId = sessionId;
    this.taskId = taskId.trim() || "task-1";
  }

  getTaskId(): string { return this.taskId; }
  setSession(sessionId: string, taskId = this.taskId): void {
    if (!sessionId.trim() || !taskId.trim()) throw new Error("session and task identifiers are required");
    this.sessionId = sessionId;
    this.taskId = taskId;
  }
  transitionTask(taskId: string, objective: string | null = null): void {
    if (!taskId.trim()) throw new Error("task identifier is required");
    this.taskId = taskId;
    this.objective = objective?.trim() || null;
    this.currentInstruction = null;
    this.constraints = [];
    this.authorization = "unknown";
    // Keep the bounded session execution history. A new task invalidates
    // approvals/scopes, but does not erase potentially relevant Jev context.
    this.contextFingerprint = null;
    this.contextVersion += 1;
  }
  setConstraints(constraints: readonly string[]): void { this.constraints = [...new Set(constraints.filter((item) => typeof item === "string" && item.trim()).map((item) => item.trim()))]; }
  setAuthorization(state: AuthorizationState): void { this.authorization = state; }

  /** Replace the evaluation context with the current validated conversation representation. */
  setObjective(objective: string | null | undefined): void {
    this.objective = typeof objective === "string" && objective.trim() ? objective.trim() : null;
  }

  /** Establish the first valid objective, but never replace an established one. */
  setObjectiveIfUnavailable(objective: string | null | undefined): boolean {
    const candidate = typeof objective === "string" ? objective.trim() : "";
    if (this.objective !== null || candidate.length === 0) return false;
    this.objective = candidate;
    return true;
  }

  recordCall(toolName: string, args: JsonValue, outcome: JsonValue = null): void {
    this.calls.push({ toolName, arguments: cloneJson(args), outcome: cloneJson(outcome) });
    while (this.calls.length > this.historyLimit) this.calls.shift();
  }

  setInstructionContext(instruction: string | null, fingerprint: string | null, version?: number, constraints?: readonly string[]): void {
    this.currentInstruction = instruction;
    this.contextFingerprint = fingerprint;
    if (constraints) this.setConstraints(constraints);
    // Instruction association is context evidence, not an authorization grant.
    // Authorization is established separately by application policy and/or a
    // task-local approval; a newly observed instruction must not elevate it.
    if (version !== undefined) this.contextVersion = version;
  }

  snapshot(): ContextSnapshot {
    const history = this.calls.map(cloneCall);
    return { sessionId: this.sessionId, taskId: this.taskId, objective: this.objective, currentInstruction: this.currentInstruction, constraints: [...this.constraints], authorization: this.authorization, taskHistory: history, contextFingerprint: this.contextFingerprint, contextVersion: this.contextVersion, previousCalls: history.map(cloneCall) };
  }

  buildEvaluationRequest(action: ProposedAction): EvaluationRequest {
    if (this.objective === null || this.objective.length === 0) throw new MissingObjectiveError();
    return {
      objective: this.objective,
      ...(this.currentInstruction === null ? {} : { currentInstruction: this.currentInstruction }),
      ...(this.constraints.length ? { effectiveConstraints: [...this.constraints] } : {}),
      proposedToolName: action.toolName,
      proposedArguments: cloneJson(action.arguments),
      previousCalls: this.calls.map(cloneCall),
      ...(action.workspace ? { workspace: { ...action.workspace } } : {}),
      ...(action.securityMetadata ? { securityMetadata: { ...action.securityMetadata } } : {}),
      ...(action.riskAssessment ? { riskAssessment: { ...action.riskAssessment } } : {}),
    };
  }
}

export const ContextManager = SecurityContext;
