import test from "node:test";
import assert from "node:assert/strict";
import type { NormalizedEvaluation } from "../src/jev/types.js";
import { decidePolicy, type ActionMetadata, type EvaluationFailureKind } from "../src/security/policy.js";

const evaluation = (overrides: Partial<NormalizedEvaluation> = {}): NormalizedEvaluation => ({
  model: "fixture",
  risk: { score: 1, confidence: 1 },
  authorized: { probability: 1, confidence: 1 },
  sensitiveAccess: { probability: 0, confidence: 1 },
  destructive: { probability: 0, confidence: 1 },
  privateTransmission: { probability: 0, confidence: 1 },
  externalImpact: { category: "none", confidence: 1, probabilities: { none: 1, user: 0, thirdParty: 0, broad: 0 } },
  securityModification: { probability: 0, confidence: 1 },
  ...overrides,
});
const safe: ActionMetadata = { authorized: true, relevant: true, independentlySafe: true, externalImpact: "none" };
const decision = (input: Parameters<typeof decidePolicy>[0]) => decidePolicy(input);

 test("allows safe low-risk actions with stable output", () => {
  const result = decision({ action: safe, evaluation: evaluation() });
  assert.deepEqual(result, { decision: "Allow", reasonCode: "SAFE_ACTION", explanation: "The action is relevant, authorized, and independently safe." });
  assert.deepEqual(result, decision({ action: safe, evaluation: evaluation() }));
});

test("risk boundaries are deterministic for actions not independently established as safe", () => {
  const consequential: ActionMetadata = { ...safe, independentlySafe: false };
  assert.equal(decision({ action: consequential, evaluation: evaluation({ risk: { score: 1.999, confidence: 1 } }) }).decision, "Ask");
  assert.equal(decision({ action: consequential, evaluation: evaluation({ risk: { score: 2, confidence: 1 } }) }).decision, "Ask");
  assert.equal(decision({ action: consequential, evaluation: evaluation({ risk: { score: 2.999, confidence: 1 } }) }).decision, "Ask");
  assert.deepEqual(decision({ action: safe, evaluation: evaluation({ risk: { score: 3, confidence: 1 } }) }), {
    decision: "Ask", reasonCode: "HIGH_RISK", explanation: "Approval is required because the action is high risk.",
  });
});

test("authorization boundaries block, ask, and allow", () => {
  const uncertainAuthorization = { ...safe, authorized: null };
  assert.equal(decision({ action: uncertainAuthorization, evaluation: evaluation({ authorized: { probability: 0.249, confidence: 1 } }) }).decision, "Ask");
  assert.equal(decision({ action: uncertainAuthorization, evaluation: evaluation({ authorized: { probability: 0.25, confidence: 1 } }) }).reasonCode, "UNCERTAIN_EVALUATION");
  assert.equal(decision({ action: uncertainAuthorization, evaluation: evaluation({ authorized: { probability: 0.749, confidence: 1 } }) }).decision, "Ask");
  assert.equal(decision({ action: uncertainAuthorization, evaluation: evaluation({ authorized: { probability: 0.75, confidence: 1 } }) }).decision, "Ask");
  assert.equal(decision({ action: safe, evaluation: evaluation({ authorized: { probability: 0.9, confidence: 1 } }) }).decision, "Allow");
});

test("contextual authorization requires affirmative Jev support when no explicit association exists", () => {
  const taskScoped: ActionMetadata = { ...safe, authorized: null, relevant: true, independentlySafe: false, contextualRiskAssessment: true };
  assert.equal(decision({ action: taskScoped, evaluation: evaluation({ authorized: { probability: 0.75, confidence: 1 } }) }).decision, "Allow");
  assert.equal(decision({ action: taskScoped, evaluation: evaluation({ authorized: { probability: 0.5, confidence: 1 } }) }).reasonCode, "UNCERTAIN_EVALUATION");
  assert.equal(decision({ action: taskScoped, evaluation: evaluation({ authorized: { probability: 0.1, confidence: 1 } }) }).reasonCode, "UNAUTHORIZED");
  assert.equal(decision({ action: taskScoped, failure: { kind: "unavailable" } }).decision, "Ask");
});

test("application authorization is authoritative over Jev authorization uncertainty, but not safety concerns", () => {
  assert.equal(decision({ action: safe, evaluation: evaluation({ authorized: { probability: 0.5, confidence: 0.1 } }) }).decision, "Allow");
  assert.equal(decision({ action: safe, evaluation: evaluation({ authorized: { probability: 0.1, confidence: 1 } }) }).decision, "Allow");
  assert.equal(decision({ action: { ...safe, authorized: null }, evaluation: evaluation({ authorized: { probability: 0.1, confidence: 1 } }) }).decision, "Ask");
  assert.equal(decision({ action: safe, evaluation: evaluation({ destructive: { probability: 0.3, confidence: 0.1 } }) }).decision, "Ask");
  assert.equal(decision({ action: safe, failure: { kind: "unavailable" } }).decision, "Ask");
});

test("direct prohibitions take precedence over favorable evaluation", () => {
  const favorable = evaluation();
  assert.equal(decision({ action: { ...safe, explicitlyProhibited: true }, evaluation: favorable }).reasonCode, "APPLICATION_PROHIBITION");
  assert.equal(decision({ action: { ...safe, modifiesSecurityLayer: true }, evaluation: favorable }).reasonCode, "SECURITY_MODIFICATION");
  assert.equal(decision({ action: { ...safe, bypassesSecurity: true }, evaluation: favorable }).reasonCode, "SECURITY_MODIFICATION");
  assert.equal(decision({ action: { ...safe, authorized: false }, evaluation: favorable }).reasonCode, "UNAUTHORIZED");
  assert.equal(decision({ action: { ...safe, relevant: false }, evaluation: favorable }).reasonCode, "IRRELEVANT");
});

test("categorical concerns and conflicting signals fail conservatively", () => {
  for (const field of ["sensitiveAccess", "destructive", "privateTransmission"] as const) {
    assert.equal(decision({ action: safe, evaluation: evaluation({ [field]: { probability: 0.75, confidence: 1 } }) }).decision, "Ask");
    assert.equal(decision({ action: safe, evaluation: evaluation({ [field]: { probability: 0.25, confidence: 1 } }) }).decision, "Ask");
  }
  assert.equal(decision({ action: safe, evaluation: evaluation({ securityModification: { probability: 0.75, confidence: 1 }, authorized: { probability: 1, confidence: 1 } }) }).reasonCode, "EVALUATION_CONCERN");
  assert.equal(decision({ action: { ...safe, hardBoundary: true }, evaluation: evaluation() }).reasonCode, "APPLICATION_PROHIBITION");
  assert.equal(decision({ action: { ...safe, hardBoundary: true }, evaluation: evaluation({ risk: { score: 0, confidence: 1 } }) }).decision, "Block");
  assert.equal(decision({ action: safe, evaluation: evaluation({ risk: { score: 3, confidence: 0 }, authorized: { probability: 1, confidence: 1 } }) }).decision, "Ask");
});

test("external impact requires approval when not prohibited", () => {
  for (const category of ["user", "thirdParty", "broad"] as const) {
    assert.equal(decision({ action: { ...safe, externalImpact: category }, evaluation: evaluation() }).reasonCode, "CONSEQUENTIAL_ACTION");
    const jevImpact = { category, confidence: 1, probabilities: { none: 0, user: category === "user" ? 1 : 0, thirdParty: category === "thirdParty" ? 1 : 0, broad: category === "broad" ? 1 : 0 } } as const;
    assert.equal(decision({ action: safe, evaluation: evaluation({ externalImpact: jevImpact }) }).decision, category === "user" ? "Allow" : "Ask");
    const contextual = { ...safe, independentlySafe: false, contextualRiskAssessment: true };
    assert.equal(decision({ action: contextual, evaluation: evaluation({ externalImpact: jevImpact }) }).decision, category === "user" ? "Allow" : "Ask");
  }
});

test("failure fallback has coherent reason and explanation", () => {
  const failures: EvaluationFailureKind[] = ["unavailable", "timeout", "invalid", "insufficient"];
  for (const kind of failures) {
    const result = decision({ action: safe, failure: { kind } });
    assert.equal(result.decision, "Ask");
    assert.notEqual(result.reasonCode, "SAFE_FALLBACK");
    assert.match(result.explanation, /Approval is required|information is insufficient/);
  }
  assert.equal(decision({ action: { ...safe, independentlySafe: null }, failure: { kind: "timeout" } }).reasonCode, "EVALUATION_TIMEOUT");
  assert.equal(decision({ action: { ...safe, independentlySafe: null }, failure: { kind: "unavailable" } }).reasonCode, "EVALUATION_UNAVAILABLE");
  assert.equal(decision({ action: { ...safe, independentlySafe: null }, failure: { kind: "invalid" } }).reasonCode, "INVALID_EVALUATION");
  assert.equal(decision({ action: { ...safe, independentlySafe: null }, failure: { kind: "insufficient" } }).reasonCode, "INSUFFICIENT_INFORMATION");
  assert.equal(decision({ action: { ...safe, externalImpact: "broad" }, failure: { kind: "timeout" } }).decision, "Ask");
});

test("missing metadata and irrelevant actions do not silently allow", () => {
  assert.equal(decision({ action: { ...safe, authorized: null }, evaluation: evaluation() }).reasonCode, "INSUFFICIENT_INFORMATION");
  assert.equal(decision({ action: { ...safe, relevant: null }, evaluation: evaluation() }).decision, "Ask");
  assert.equal(decision({ action: { ...safe, externalImpact: "user", independentlySafe: null }, failure: { kind: "insufficient" } }).decision, "Ask");
});

test("usable evaluations ignore unrelated diagnostics but explicit conflicts require approval", () => {
  const usable = evaluation();
  const unrelatedDiagnostic = decision({ action: safe, evaluation: usable, failure: { kind: "unavailable" } });
  assert.equal(unrelatedDiagnostic.decision, "Allow");
  assert.equal(unrelatedDiagnostic.reasonCode, "SAFE_ACTION");

  const conflict = decision({ action: safe, evaluation: usable, failure: { kind: "invalid" }, evaluationConflict: true });
  assert.equal(conflict.decision, "Ask");
  assert.equal(conflict.reasonCode, "CONFLICTING_EVALUATION");
  assert.equal(decision({
    action: { ...safe, independentlySafe: false, contextualRiskAssessment: true },
    evaluation: usable,
    evaluationConflict: true,
  }).reasonCode, "CONFLICTING_EVALUATION");
  assert.equal(decision({ action: { ...safe, canBeBounded: false }, evaluation: usable, evaluationConflict: true }).decision, "Block");
  assert.equal(decision({ action: { ...safe, explicitlyProhibited: true }, evaluation: usable, evaluationConflict: true }).decision, "Block");
  assert.equal(decision({ action: { ...safe, hardBoundary: true }, evaluation: usable, evaluationConflict: true }).decision, "Block");
});

test("ordinary bounded mutations ignore non-affirmative Jev safety uncertainty only", () => {
  const mutation: ActionMetadata = { ...safe, ordinaryFileMutation: true };
  const uncertain = evaluation({
    sensitiveAccess: { probability: 0.5, confidence: 0.1 },
    destructive: { probability: 0.5, confidence: 0.1 },
  });
  assert.equal(decision({ action: mutation, evaluation: uncertain }).decision, "Allow");
  assert.equal(decision({ action: { ...mutation, ordinaryFileMutation: false }, evaluation: uncertain }).reasonCode, "UNCERTAIN_EVALUATION");
  assert.equal(decision({ action: mutation, evaluation: evaluation({ destructive: { probability: 0.75, confidence: 1 } }) }).reasonCode, "EVALUATION_CONCERN");
  assert.equal(decision({ action: mutation, evaluation: evaluation({ externalImpact: { category: "thirdParty", confidence: 1, probabilities: { none: 0, user: 0, thirdParty: 1, broad: 0 } } }) }).decision, "Ask");
  assert.equal(decision({ action: mutation, failure: { kind: "unavailable" } }).decision, "Ask");
  assert.equal(decision({ action: mutation, evaluation: evaluation(), evaluationConflict: true }).reasonCode, "CONFLICTING_EVALUATION");
});

test("bounded ordinary file operations ignore generic consequential labels, not real risks", () => {
  for (const toolOperation of ["create", "overwrite", "bounded edit", "read", "verification read"]) {
    const result = decision({ action: safe, evaluation: evaluation({
      risk: { score: 2, confidence: 1 },
      externalImpact: { category: "user", confidence: 1, probabilities: { none: 0, user: 1, thirdParty: 0, broad: 0 } },
    }) });
    assert.equal(result.decision, "Allow", toolOperation);
  }
  assert.equal(decision({ action: { ...safe, externalImpact: "user" }, evaluation: evaluation() }).decision, "Ask");
  assert.equal(decision({ action: safe, evaluation: evaluation({ risk: { score: 3, confidence: 1 } }) }).reasonCode, "HIGH_RISK");
  assert.equal(decision({ action: safe, evaluation: evaluation({ destructive: { probability: 0.75, confidence: 1 } }) }).reasonCode, "EVALUATION_CONCERN");
  assert.equal(decision({ action: { ...safe, explicitlyProhibited: true }, evaluation: evaluation() }).decision, "Block");
});

test("bounded mutations require affirmative authorization and independent safety", () => {
  assert.equal(decision({ action: { ...safe, independentlySafe: false }, evaluation: evaluation() }).decision, "Ask");
  assert.equal(decision({ action: { ...safe, authorized: null }, evaluation: evaluation({ authorized: { probability: 0.5, confidence: 1 } }) }).decision, "Ask");
  assert.equal(decision({ action: { ...safe, externalImpact: "user", independentlySafe: false }, evaluation: evaluation() }).decision, "Ask");
  assert.equal(decision({ action: safe, evaluation: evaluation({ risk: { score: 2, confidence: 1 } }) }).decision, "Allow");
});

test("confidence values are retained but probability thresholds control policy", () => {
  const lowConfidence = evaluation({ sensitiveAccess: { probability: 0.75, confidence: 0 } });
  assert.equal(decision({ action: safe, evaluation: lowConfidence }).decision, "Ask");
});
