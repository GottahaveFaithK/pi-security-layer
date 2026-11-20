import type { ExternalImpact, NormalizedEvaluation } from "../jev/types.js";
import type { JevErrorCategory } from "../jev/errors.js";

export const POLICY_THRESHOLDS = {
  lowRisk: 2,
  highRisk: 3,
  authorized: 0.75,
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

export interface PolicyDecision {
  decision: PolicyDecisionKind;
  reasonCode: PolicyReasonCode;
  explanation: string;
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
  SAFE_FALLBACK: "The action is relevant, authorized, independently safe, and low impact; evaluation was not required to allow it.",
  SAFE_ACTION: "The action is relevant, authorized, and independently safe.",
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

function uncertainConcern(evaluation: NormalizedEvaluation): boolean {
  return [evaluation.sensitiveAccess, evaluation.destructive, evaluation.privateTransmission, evaluation.securityModification]
    .some((assessment) => assessment.probability >= POLICY_THRESHOLDS.uncertainConcern && assessment.probability < POLICY_THRESHOLDS.concern);
}

/** Pure application-owned enforcement policy; it does not call Jev or Pi. */
export function decidePolicy(input: PolicyInput): PolicyDecision {
  const { action, evaluation, failure, evaluationConflict } = input;
  if (action.explicitlyProhibited || action.hardBoundary) return result("Block", "APPLICATION_PROHIBITION");
  if (action.modifiesSecurityLayer || action.bypassesSecurity) return result("Block", "SECURITY_MODIFICATION");
  if (action.canBeBounded === false) return result("Block", "INSUFFICIENT_INFORMATION");
  if (action.relevant === false) return result("Block", "IRRELEVANT");
  if (action.authorized === false) return result("Ask", "UNAUTHORIZED");

  // A caller may explicitly mark contradictory usable results. Other diagnostic
  // failures accompanying an evaluation are not presumed to conflict with it.
  if (evaluationConflict) return result("Ask", "CONFLICTING_EVALUATION");

  if (!evaluation) {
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
  if (evaluation.authorized.probability < POLICY_THRESHOLDS.unauthorized && action.authorized !== true) return result("Ask", "UNAUTHORIZED");
  // Authorization uncertainty is distinct from uncertainty about consequences.
  // A clear instruction association can resolve evaluator uncertainty. Without
  // one, contextual task authorization must be supported affirmatively by Jev.
  // For a verified ordinary one-file mutation, a mid-band safety probability
  // alone is generic uncertainty, not affirmative evidence of danger. Clear
  // safety concerns (above) and all evaluation failures/conflicts still Ask.
  if ((evaluation.authorized.probability < POLICY_THRESHOLDS.authorized && action.authorized !== true)
    || (uncertainConcern(evaluation) && action.ordinaryFileMutation !== true)) return result("Ask", "UNCERTAIN_EVALUATION");

  const evaluatorAuthorizesInTaskContext = action.contextualRiskAssessment === true
    && evaluation.authorized.probability >= POLICY_THRESHOLDS.authorized;
  if ((action.authorized !== true && !evaluatorAuthorizesInTaskContext) || action.relevant !== true
    || (action.independentlySafe !== true && action.contextualRiskAssessment !== true)) {
    return result("Ask", "INSUFFICIENT_INFORMATION");
  }
  const evaluatorImpact = evaluation.externalImpact.category;
  // Jev-classified third-party or broad impact is a concrete disclosure
  // concern, not generic uncertainty, and remains approval-gated.
  if (evaluatorImpact === "thirdParty" || evaluatorImpact === "broad") return result("Ask", "CONSEQUENTIAL_ACTION");
  // A low Jev risk score or generic consequential-impact label must not turn
  // an independently verified, bounded ordinary file operation into an Ask.
  // Genuine evaluator concerns, uncertainty, high risk, and application-owned
  // hard boundaries were handled above and remain approval/block conditions.
  // Contextually authorized controlled actions may have user-local impact.
  // Task context does not override Jev risk, safety, authorization checks above,
  // nor third-party/broad impact.
  if ((action.externalImpact !== "none" && !(action.contextualRiskAssessment === true && action.externalImpact === "user"))
    || (action.independentlySafe !== true && action.contextualRiskAssessment !== true
      && (evaluation.risk.score >= POLICY_THRESHOLDS.lowRisk || evaluatorImpact !== "none"))) {
    return result("Ask", "CONSEQUENTIAL_ACTION");
  }
  return result("Allow", "SAFE_ACTION");
}

export class PolicyEngine {
  decide(input: PolicyInput): PolicyDecision {
    return decidePolicy(input);
  }
}
