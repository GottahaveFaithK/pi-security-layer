import { MAX_OBSERVABLE_CALLS } from "../jev/types.js";
import type { EvaluationRequest, JsonValue, ObservableToolCall } from "../jev/types.js";

export interface ProposedAction {
  toolName: string;
  arguments: JsonValue;
}

export interface ContextSnapshot {
  objective: string | null;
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
  private readonly objective: string | null;
  private readonly calls: ObservableToolCall[] = [];

  constructor(objective?: string, historyLimit = MAX_OBSERVABLE_CALLS) {
    if (!Number.isInteger(historyLimit) || historyLimit < 1 || historyLimit > MAX_OBSERVABLE_CALLS) {
      throw new RangeError(`historyLimit must be an integer from 1 through ${MAX_OBSERVABLE_CALLS}`);
    }
    this.historyLimit = historyLimit;
    this.objective = objective === undefined || objective.trim().length === 0 ? null : objective;
  }

  recordCall(toolName: string, args: JsonValue, outcome: JsonValue = null): void {
    this.calls.push({ toolName, arguments: cloneJson(args), outcome: cloneJson(outcome) });
    while (this.calls.length > this.historyLimit) this.calls.shift();
  }

  snapshot(): ContextSnapshot {
    return { objective: this.objective, previousCalls: this.calls.map(cloneCall) };
  }

  buildEvaluationRequest(action: ProposedAction): EvaluationRequest {
    if (this.objective === null || this.objective.length === 0) throw new MissingObjectiveError();
    return {
      objective: this.objective,
      proposedToolName: action.toolName,
      proposedArguments: cloneJson(action.arguments),
      previousCalls: this.calls.map(cloneCall),
    };
  }
}

export const ContextManager = SecurityContext;
