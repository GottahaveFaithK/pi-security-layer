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
  /** The latest clearly relevant explicit instruction, kept separate from the broader objective. */
  currentInstruction?: string;
  /** Active user-established prohibitions and scope constraints. */
  effectiveConstraints?: string[];
  proposedToolName: string;
  proposedArguments: JsonValue;
  previousCalls?: ObservableToolCall[];
  /** Bounded execution context; this is descriptive and not an authorization grant. */
  workspace?: { cwd: string; target?: string; bounded: boolean };
  /** Deterministic security facts already established before semantic evaluation. */
  securityMetadata?: { hardBoundary: boolean; sensitiveTarget: boolean; destructive: boolean; externalTransmission: boolean };
  /** Advisory application risk information; Jev remains the semantic authority. */
  riskAssessment?: { toolRisk: string; requiresEvaluation: boolean; externalImpact: ExternalImpact };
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
  /** Cost fields are in USD. The provider does not report a cost. */
  providerCost: number | null;
  /** Input usage at 0.042 cents per million tokens; output is free. */
  calculatedCost: number | null;
  estimatedCost: number | null;
  costUnavailableReason: string | null;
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
}

export type JevRequest = SystemOneRequest;
export type ProviderUsage = Usage;
