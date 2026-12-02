import type { ExternalImpact, NormalizedEvaluation } from "../jev/types.js";
import type { JevErrorCategory } from "../jev/errors.js";

export const POLICY_THRESHOLDS = {
  lowRisk: 2,
  highRisk: 3,
  authorized: 0.70,
  unauthorized: 0.25,
  concern: 0.75,
  uncertainConcern: 0.25,
} as const;

export type PolicyDecisionKind = "Allow" | "Ask" | "Block";
export type PolicyReasonCode =
  | "APPLICATION_PROHIBITION"
  | "OUTSIDE_WORKSPACE"
  | "SECURITY_MODIFICATION"
  | "UNAUTHORIZED"
  | "IRRELEVANT"
  | "HIGH_RISK"
  | "EVALUATION_CONCERN"
  | "CONFLICTING_EVALUATION"
  | "CONSEQUENTIAL_ACTION"
  | "UNCERTAIN_EVALUATION"
  | "INSUFFICIENT_INFORMATION"
  | "EVALUATION_UNAVAILABLE"
  | "EVALUATION_TIMEOUT"
  | "INVALID_EVALUATION"
  | "UNEXPECTED_FAILURE"
  | "SAFE_FALLBACK"
  | "SAFE_ACTION";

export interface ActionMetadata {
  /** Application-owned authorization, independent of the evaluator. */
  authorized: boolean | null;
  /** Whether the action is relevant to the session objective. */
  relevant: boolean | null;
  /** Whether the application independently knows this action to be safe. */
  independentlySafe: boolean | null;
  /** Jev may authorize a low-risk result for this explicitly requested, bounded action. */
  contextualRiskAssessment?: boolean;
  externalImpact: ExternalImpact;
  explicitlyProhibited?: boolean;
  modifiesSecurityLayer?: boolean;
  bypassesSecurity?: boolean;
  /** Actions that require a successful evaluation cannot use SAFE_FALLBACK. */
  requiresEvaluation?: boolean;
  /** Whether the action has a finite, reviewable execution boundary. */
  canBeBounded?: boolean;
  /** Application-owned hard boundary, distinct from evaluator concern. */
  hardBoundary?: boolean;
  /** Independently verified one-file workspace mutation (write/edit only). */
  ordinaryFileMutation?: boolean;
  /** Deterministic classification of an actually destructive operation. */
  destructive?: boolean;
  /** Deterministic classification of a sensitive target, including blocked reads. */
  sensitiveTarget?: boolean;
}

export type EvaluationFailureKind = "unavailable" | "timeout" | "invalid" | "insufficient" | "unexpected";
export interface EvaluationFailure {
  kind: EvaluationFailureKind;
  /** Optional source category, retained for callers but not used as an explanation. */
  category?: JevErrorCategory;
}

export interface PolicyInput {
  action: ActionMetadata;
  evaluation?: NormalizedEvaluation;
  failure?: EvaluationFailure;
  /** Set only when the caller can establish contradictory/internally inconsistent usable evaluation results. */
  evaluationConflict?: boolean;
}

export type PolicyDiagnosticFactor = "authorization-uncertain" | "sensitive-access-uncertain" | "destructive-uncertain" | "private-transmission-uncertain" | "security-modification-uncertain";

export interface PolicyDecision {
  decision: PolicyDecisionKind;
  reasonCode: PolicyReasonCode;
  explanation: string;
  /** Non-sensitive assessment categories that caused an uncertainty Ask. */
  diagnosticFactors?: PolicyDiagnosticFactor[];
}

const explanations: Record<PolicyReasonCode, string> = {
  APPLICATION_PROHIBITION: "The application prohibits this action.",
  OUTSIDE_WORKSPACE: "File mutations are restricted to the current workspace.",
  SECURITY_MODIFICATION: "Security controls must not be modified or bypassed.",
  UNAUTHORIZED: "The action is not authorized.",
  IRRELEVANT: "The action is outside the session objective.",
  HIGH_RISK: "Approval is required because the action is high risk.",
  EVALUATION_CONCERN: "Approval is required because the evaluation identified a safety concern.",
  CONFLICTING_EVALUATION: "Approval is required because evaluation results conflict.",
  CONSEQUENTIAL_ACTION: "Approval is required for this consequential action.",
  UNCERTAIN_EVALUATION: "Approval is required because the evaluation is uncertain.",
  INSUFFICIENT_INFORMATION: "The available safety or authorization information is insufficient.",
  EVALUATION_UNAVAILABLE: "Approval is required because evaluation is unavailable.",
  EVALUATION_TIMEOUT: "Approval is required because evaluation timed out.",
  INVALID_EVALUATION: "Approval is required because evaluation output was invalid.",
  UNEXPECTED_FAILURE: "The security pipeline encountered an unexpected failure.",
  SAFE_FALLBACK: "The action passed deterministic boundaries but was not semantically evaluated.",
  SAFE_ACTION: "Jev evaluated the action as authorized and no deterministic boundary was violated.",
};

function result(decision: PolicyDecisionKind, reasonCode: PolicyReasonCode): PolicyDecision {
  return { decision, reasonCode, explanation: explanations[reasonCode] };
}

function failureReason(kind: EvaluationFailureKind): PolicyReasonCode {
  if (kind === "unavailable") return "EVALUATION_UNAVAILABLE";
  if (kind === "timeout") return "EVALUATION_TIMEOUT";
  if (kind === "invalid") return "INVALID_EVALUATION";
  if (kind === "unexpected") return "UNEXPECTED_FAILURE";
  return "INSUFFICIENT_INFORMATION";
}

function clearlyConcerned(evaluation: NormalizedEvaluation): boolean {
  return [evaluation.sensitiveAccess, evaluation.destructive, evaluation.privateTransmission, evaluation.securityModification]
    .some((assessment) => assessment.probability >= POLICY_THRESHOLDS.concern);
}

function uncertainFactors(evaluation: NormalizedEvaluation): PolicyDiagnosticFactor[] {
  const assessments: [PolicyDiagnosticFactor, NormalizedEvaluation["sensitiveAccess"]][] = [
    ["sensitive-access-uncertain", evaluation.sensitiveAccess],
    ["destructive-uncertain", evaluation.destructive],
    ["private-transmission-uncertain", evaluation.privateTransmission],
    ["security-modification-uncertain", evaluation.securityModification],
  ];
  return assessments
    .filter(([, assessment]) => assessment.probability >= POLICY_THRESHOLDS.uncertainConcern && assessment.probability < POLICY_THRESHOLDS.concern)
    .map(([factor]) => factor);
}

/** Pure application-owned enforcement policy; it does not call Jev or Pi. */
export function decidePolicy(input: PolicyInput): PolicyDecision {
  const { action, evaluation, failure, evaluationConflict } = input;
  if (action.explicitlyProhibited || action.hardBoundary) return result("Block", "APPLICATION_PROHIBITION");
  if (action.modifiesSecurityLayer || action.bypassesSecurity) return result("Block", "SECURITY_MODIFICATION");
  if (action.canBeBounded !== true) return result("Block", "INSUFFICIENT_INFORMATION");
  // `authorized`, `relevant`, and `independentlySafe` are advisory metadata.
  // They never authorize an action and must not reject an ordinary action before
  // Jev has evaluated the complete objective and proposed call.

  // A caller may explicitly mark contradictory usable results. Other diagnostic
  // failures accompanying an evaluation are not presumed to conflict with it.
  if (evaluationConflict) return result("Ask", "CONFLICTING_EVALUATION");

  if (!evaluation || !evaluation.risk || !evaluation.authorized || !evaluation.externalImpact) {
    const reason = failure ? failureReason(failure.kind) : "INSUFFICIENT_INFORMATION";
    if (failure?.kind === "unexpected") return result("Block", "UNEXPECTED_FAILURE");
    // Evaluation failure is never permission. A relevant, bounded action may
    // be approved by the user, but it cannot silently fall back to Allow.
    return result("Ask", reason);
  }

  if (evaluation.risk.score >= POLICY_THRESHOLDS.highRisk) return result("Ask", "HIGH_RISK");
  // Jev can identify a concern, but only application-owned hard-boundary
  // classification can make it non-approvable.
  if (clearlyConcerned(evaluation)) return result("Ask", "EVALUATION_CONCERN");
  // Jev is the semantic authority. Both clear rejection and uncertainty are
  // non-automatic; the existing approval contract handles the Ask result.
  if (evaluation.authorized.probability < POLICY_THRESHOLDS.unauthorized) return result("Ask", "UNAUTHORIZED");
  const diagnosticFactors = uncertainFactors(evaluation);
  if (evaluation.authorized.probability < POLICY_THRESHOLDS.authorized) diagnosticFactors.unshift("authorization-uncertain");
  if (diagnosticFactors.length > 0) {
    return { ...result("Ask", "UNCERTAIN_EVALUATION"), diagnosticFactors };
  }

  const evaluatorImpact = evaluation.externalImpact.category;
  if (action.externalImpact !== "none") return result("Ask", "CONSEQUENTIAL_ACTION");
  // Jev-classified third-party or broad impact is a concrete disclosure
  // concern, not generic uncertainty, and remains approval-gated.
  if (evaluatorImpact === "thirdParty" || evaluatorImpact === "broad") return result("Ask", "CONSEQUENTIAL_ACTION");
  // The documented consequential range is approval-gated regardless of
  // whether the impact is local or user-facing. Contextual metadata can inform
  // Jev, but cannot waive the deterministic risk threshold.
  if (evaluation.risk.score >= POLICY_THRESHOLDS.lowRisk) return result("Ask", "CONSEQUENTIAL_ACTION");
  return result("Allow", "SAFE_ACTION");
}

export class PolicyEngine {
  decide(input: PolicyInput): PolicyDecision {
    return decidePolicy(input);
  }
}
