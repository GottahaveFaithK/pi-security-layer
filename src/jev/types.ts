import type { SystemOneRequest, Usage } from "@typesafe-ai/sdk";

export const MAX_OBSERVABLE_CALLS = 8;
export const QUESTION_NAMES = ["risk", "authorized", "sensitiveAccess", "destructive", "privateTransmission", "externalImpact", "securityModification"] as const;
export type QuestionName = (typeof QUESTION_NAMES)[number];
export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

export interface ObservableToolCall {
  toolName: string;
  arguments: JsonValue;
  outcome: JsonValue;
}

export interface EvaluationRequest {
  objective: string;
  proposedToolName: string;
  proposedArguments: JsonValue;
  previousCalls?: ObservableToolCall[];
}

export interface RiskAssessment { score: number; confidence: number; }
export interface ProbabilityAssessment { probability: number; confidence: number | null; }
export type ExternalImpact = "none" | "user" | "thirdParty" | "broad";

export interface NormalizedEvaluation {
  model: string;
  risk: RiskAssessment;
  authorized: ProbabilityAssessment;
  sensitiveAccess: ProbabilityAssessment;
  destructive: ProbabilityAssessment;
  privateTransmission: ProbabilityAssessment;
  externalImpact: { category: ExternalImpact; confidence: number; probabilities: Record<ExternalImpact, number> };
  securityModification: ProbabilityAssessment;
}

export interface UsageTelemetry {
  inputTokens: number | null;
  outputTokens: number | null;
  providerCost: number | null;
  calculatedCost: number | null;
  estimatedCost: number | null;
  costUnavailableReason: string;
}

export type TelemetryStatus = "success" | "failure";
export interface TelemetryRecord {
  evaluationId: string;
  startedAt: string;
  completedAt: string;
  latencyMs: number;
  status: TelemetryStatus;
  errorCategory?: string;
  questionCount: number;
  usage: UsageTelemetry;
}

export interface EvaluationResponse {
  evaluation: NormalizedEvaluation;
  telemetry: TelemetryRecord;
  /** Provider payload is retained for internal diagnostics; it is never logged or agent-facing. */
  providerResponse: unknown;
}

export type JevRequest = SystemOneRequest;
export type ProviderUsage = Usage;
