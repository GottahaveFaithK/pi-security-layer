import test from "node:test";
import assert from "node:assert/strict";
import type { NormalizedEvaluation } from "../src/jev/types.js";
import { decidePolicy, type ActionMetadata } from "../src/security/policy.js";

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
const safe: ActionMetadata = {
  authorized: null, relevant: null, independentlySafe: false,
  externalImpact: "none", canBeBounded: true, requiresEvaluation: true,
};
const decide = (action: ActionMetadata = safe, result = evaluation()) => decidePolicy({ action, evaluation: result });

test("allows a bounded action only after affirmative Jev evaluation", () => {
  assert.equal(decide().decision, "Allow");
  assert.equal(decide({ ...safe, independentlySafe: true }).decision, "Allow");
});

test("application advisory metadata cannot authorize or reject semantic decisions", () => {
  assert.equal(decide({ ...safe, authorized: false, relevant: false, independentlySafe: true }).decision, "Allow");
  assert.equal(decide({ ...safe, authorized: true, relevant: true }, evaluation({ authorized: { probability: 0.1, confidence: 1 } })).reasonCode, "UNAUTHORIZED");
  assert.equal(decide({ ...safe, authorized: true, relevant: true }, evaluation({ authorized: { probability: 0.5, confidence: 1 } })).reasonCode, "UNCERTAIN_EVALUATION");
});

test("authorization scores at 0.70 can pass only when safety assessments are clear", () => {
  assert.equal(decide(safe, evaluation({ authorized: { probability: 0.69, confidence: 1 } })).reasonCode, "UNCERTAIN_EVALUATION");
  assert.equal(decide(safe, evaluation({ authorized: { probability: 0.70, confidence: 1 } })).decision, "Allow");
  assert.equal(decide(safe, evaluation({
    authorized: { probability: 0.70, confidence: 1 },
    privateTransmission: { probability: 0.4, confidence: 1 },
  })).reasonCode, "UNCERTAIN_EVALUATION");
  assert.equal(decide(safe, evaluation({ authorized: { probability: 0.24, confidence: 1 } })).reasonCode, "UNAUTHORIZED");
});

test("uncertain decisions identify only the assessment categories that triggered Ask", () => {
  const authorization = decide(safe, evaluation({ authorized: { probability: 0.5, confidence: 1 } }));
  assert.deepEqual(authorization.diagnosticFactors, ["authorization-uncertain"]);
  const mixed = decide(safe, evaluation({
    authorized: { probability: 0.6, confidence: 1 },
    privateTransmission: { probability: 0.4, confidence: 1 },
    securityModification: { probability: 0.3, confidence: 1 },
  }));
  assert.deepEqual(mixed.diagnosticFactors, ["authorization-uncertain", "private-transmission-uncertain", "security-modification-uncertain"]);
  assert.equal(decide(safe, evaluation({ authorized: { probability: 0.1, confidence: 1 } })).diagnosticFactors, undefined);
});

test("hard boundaries take precedence over favorable Jev results", () => {
  for (const action of [
    { ...safe, explicitlyProhibited: true },
    { ...safe, hardBoundary: true },
    { ...safe, modifiesSecurityLayer: true },
    { ...safe, bypassesSecurity: true },
  ]) assert.equal(decide(action).decision, "Block");
});

test("risk, concern, and external impact remain approval gated", () => {
  assert.equal(decide(safe, evaluation({ risk: { score: 3, confidence: 1 } })).reasonCode, "HIGH_RISK");
  assert.equal(decide(safe, evaluation({ destructive: { probability: 0.75, confidence: 1 } })).reasonCode, "EVALUATION_CONCERN");
  assert.equal(decide({ ...safe, externalImpact: "user", contextualRiskAssessment: false }).reasonCode, "CONSEQUENTIAL_ACTION");
  assert.equal(decide(safe, evaluation({ externalImpact: { category: "thirdParty", confidence: 1, probabilities: { none: 0, user: 0, thirdParty: 1, broad: 0 } } })).reasonCode, "CONSEQUENTIAL_ACTION");
});

test("the consequential risk boundary requires approval for local and user-impacting actions", () => {
  for (const externalImpact of ["none", "user"] as const) {
    assert.equal(decide({ ...safe, contextualRiskAssessment: true }, evaluation({ risk: { score: 2, confidence: 1 }, externalImpact: { category: externalImpact, confidence: 1, probabilities: { none: externalImpact === "none" ? 1 : 0, user: externalImpact === "user" ? 1 : 0, thirdParty: 0, broad: 0 } } })).reasonCode, "CONSEQUENTIAL_ACTION");
  }
  assert.equal(decide(safe, evaluation({ risk: { score: 1.99, confidence: 1 } })).decision, "Allow");
  assert.equal(decide(safe, evaluation({ risk: { score: 3, confidence: 1 } })).reasonCode, "HIGH_RISK");
});

test("missing, malformed, uncertain, and failed evaluations never allow", () => {
  assert.equal(decidePolicy({ action: safe }).decision, "Ask");
  for (const kind of ["unavailable", "timeout", "invalid", "insufficient"] as const) {
    assert.equal(decidePolicy({ action: safe, failure: { kind } }).decision, "Ask");
  }
  assert.equal(decidePolicy({ action: safe, failure: { kind: "unexpected" } }).decision, "Block");
  assert.equal(decide(safe, evaluation({ authorized: { probability: 0.5, confidence: 1 } })).decision, "Ask");
});

test("unbounded actions are blocked before Jev can grant permission", () => {
  assert.equal(decide({ ...safe, canBeBounded: false }).decision, "Block");
});

test("explicit evaluation conflicts require approval", () => {
  assert.equal(decidePolicy({ action: safe, evaluation: evaluation(), evaluationConflict: true }).reasonCode, "CONFLICTING_EVALUATION");
});
