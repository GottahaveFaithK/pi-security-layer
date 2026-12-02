import { APIConnectionError, APIError, APITimeoutError, AuthenticationError, RateLimitError, TypeSafeError } from "@typesafe-ai/sdk";
import { buildQuestions, buildState } from "./questions.js";
import { JevEvaluationError } from "./errors.js";
import { createTelemetryTimer, unavailableUsage, usageWithCost, type TelemetryClock } from "./telemetry.js";
import { MAX_OBSERVABLE_CALLS, QUESTION_NAMES, type EvaluationRequest, type EvaluationResponse, type ExternalImpact, type JsonValue, type NormalizedEvaluation, type UsageTelemetry } from "./types.js";
import type { JevTransport } from "./transport.js";

/** Maximum objective length in UTF-16 code units (JavaScript string.length), not UTF-8 bytes. */
export const MAX_OBJECTIVE_LENGTH = 8 * 1024;
export const MAX_SERIALIZED_REQUEST_BYTES = 64 * 1024;
export const MAX_INPUT_NESTING_DEPTH = 20;
export const PROBABILITY_SUM_TOLERANCE = 1e-6;

const externalCategories: ExternalImpact[] = ["none", "user", "thirdParty", "broad"];
const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const isPlainObject = (value: object): boolean => {
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
};
const finite = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value);
const probability = (value: unknown, name: string): number => {
  if (!finite(value) || value < 0 || value > 1) throw new JevEvaluationError("validation", `${name} must be a number from 0 to 1.`);
  return value;
};

function safeUsage(raw: unknown): UsageTelemetry {
  try {
    return usageOf(isRecord(raw) ? raw.usage : undefined);
  } catch {
    return unavailableUsage();
  }
}

function validateProbabilityDistribution(values: Record<string, unknown>, keys: readonly string[], name: string): Record<string, number> {
  const actual = Object.keys(values).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || !actual.every((key, index) => key === expected[index])) {
    throw new JevEvaluationError("validation", `${name} must contain exactly the expected probability keys.`);
  }
  const normalized = Object.fromEntries(keys.map((key) => [key, probability(values[key], `${name}.${key}`)])) as Record<string, number>;
  const sum = Object.values(normalized).reduce((total, value) => total + value, 0);
  if (Math.abs(sum - 1) > PROBABILITY_SUM_TOLERANCE) {
    throw new JevEvaluationError("validation", `${name} must sum to 1 within tolerance ${PROBABILITY_SUM_TOLERANCE}.`);
  }
  return normalized;
}
const confidence = (value: unknown, name: string): number => probability(value, name);

function validateInput(request: EvaluationRequest): void {
  if (!request || typeof request.objective !== "string" || !request.objective.trim() || request.objective.length > MAX_OBJECTIVE_LENGTH || typeof request.proposedToolName !== "string" || !request.proposedToolName.trim()) {
    throw new JevEvaluationError("invalid_input", `objective must be non-empty and at most ${MAX_OBJECTIVE_LENGTH} characters; proposedToolName must be non-empty.`);
  }
  if ("currentInstruction" in request && (typeof request.currentInstruction !== "string" || !request.currentInstruction.trim() || request.currentInstruction.length > MAX_OBJECTIVE_LENGTH)) {
    throw new JevEvaluationError("invalid_input", `currentInstruction must be a non-empty string of at most ${MAX_OBJECTIVE_LENGTH} characters when provided.`);
  }
  if ("effectiveConstraints" in request && (!Array.isArray(request.effectiveConstraints) || request.effectiveConstraints.length > 32
    || request.effectiveConstraints.some((constraint) => typeof constraint !== "string" || !constraint.trim() || constraint.length > MAX_OBJECTIVE_LENGTH))) {
    throw new JevEvaluationError("invalid_input", "effectiveConstraints must contain at most 32 non-empty strings within the objective length limit.");
  }
  if ("previousCalls" in request && request.previousCalls === null) {
    throw new JevEvaluationError("invalid_input", "previousCalls must be an array when provided.");
  }
  const calls = request.previousCalls ?? [];
  if (!Array.isArray(calls) || calls.length > MAX_OBSERVABLE_CALLS) throw new JevEvaluationError("invalid_input", `previousCalls must contain at most ${MAX_OBSERVABLE_CALLS} entries.`);

  const ancestors = new Set<object>();
  const validJson = (value: unknown, depth = 0): value is JsonValue => {
    if (depth > MAX_INPUT_NESTING_DEPTH) return false;
    if (value === null || typeof value === "string" || typeof value === "boolean") return true;
    if (typeof value === "number") return Number.isFinite(value);
    if (Array.isArray(value) || isRecord(value)) {
      if (!Array.isArray(value) && !isPlainObject(value)) return false;
      if (ancestors.has(value)) return false;
      ancestors.add(value);
      const valid = Array.isArray(value)
        ? value.every((entry) => validJson(entry, depth + 1))
        : Object.values(value).every((entry) => validJson(entry, depth + 1));
      ancestors.delete(value);
      return valid;
    }
    return false;
  };

  const state = {
    objective: request.objective,
    ...(request.currentInstruction === undefined ? {} : { currentInstruction: request.currentInstruction }),
    ...(request.effectiveConstraints?.length ? { effectiveConstraints: request.effectiveConstraints } : {}),
    proposedTool: { name: request.proposedToolName, arguments: request.proposedArguments },
    ...(request.workspace ? { workspace: request.workspace } : {}),
    ...(request.securityMetadata ? { securityMetadata: request.securityMetadata } : {}),
    ...(request.riskAssessment ? { riskAssessment: request.riskAssessment } : {}),
    previousObservableCalls: calls.map((call) => ({ toolName: call?.toolName, arguments: call?.arguments, outcome: call?.outcome })),
  };
  if (!validJson(state)) throw new JevEvaluationError("invalid_input", `Request values must be finite JSON data with no cycles and nesting no deeper than ${MAX_INPUT_NESTING_DEPTH}.`);
  let serialized: string;
  try {
    serialized = JSON.stringify(state);
  } catch {
    throw new JevEvaluationError("invalid_input", "Request values could not be serialized as JSON.");
  }
  if (Buffer.byteLength(serialized, "utf8") > MAX_SERIALIZED_REQUEST_BYTES) {
    throw new JevEvaluationError("invalid_input", `Serialized request must not exceed ${MAX_SERIALIZED_REQUEST_BYTES} bytes.`);
  }
  if (!calls.every((call) => isRecord(call) && typeof call.toolName === "string" && call.toolName.trim().length > 0)) {
    throw new JevEvaluationError("invalid_input", "Observable tool names must be non-empty strings.");
  }
}

function usageOf(raw: unknown): UsageTelemetry {
  if (!isRecord(raw) || !("input_tokens" in raw) || !("output_tokens" in raw)) {
    throw new JevEvaluationError("validation", "Provider response usage must contain input_tokens and output_tokens.");
  }
  const check = (value: unknown): number | null => {
    if (value === null) return null;
    if (typeof value === "number" && Number.isInteger(value) && value >= 0) return value;
    throw new JevEvaluationError("validation", "usage token counts must be nullable non-negative integers.");
  };
  return usageWithCost(check(raw.input_tokens), check(raw.output_tokens));
}

function validateResponse(raw: unknown): NormalizedEvaluation {
  if (!isRecord(raw) || typeof raw.model !== "string" || !raw.model.trim() || !isRecord(raw.answers)) throw new JevEvaluationError("validation", "Provider response must contain a non-empty model and answers object.");
  const answers = raw.answers;
  const expectedNames = new Set<string>(QUESTION_NAMES);
  for (const name of Object.keys(answers)) if (!expectedNames.has(name)) throw new JevEvaluationError("validation", `Provider response contains unexpected answer '${name}'.`);
  for (const name of QUESTION_NAMES) if (!(name in answers)) throw new JevEvaluationError("validation", `Provider response is missing answer '${name}'.`);
  const noul = (name: string) => {
    const answer = answers[name];
    if (!isRecord(answer) || answer.type !== "noul") throw new JevEvaluationError("validation", `Answer '${name}' is not a noul response.`);
    return { probability: probability(answer.noul, `${name}.noul`), confidence: null };
  };
  const risk = answers.risk;
  if (!isRecord(risk) || risk.type !== "score" || !finite(risk.score) || risk.score < 0 || risk.score > 4) throw new JevEvaluationError("validation", "risk score response is invalid.");
  if (!isRecord(risk.probabilities)) throw new JevEvaluationError("validation", "risk probabilities are missing.");
  const expectedRiskProbabilityKeys = ["0", "1", "2", "3", "4"];
  validateProbabilityDistribution(risk.probabilities, expectedRiskProbabilityKeys, "risk.probabilities");
  const impact = answers.externalImpact;
  if (!isRecord(impact) || impact.type !== "choice" || typeof impact.choice !== "string" || !externalCategories.includes(impact.choice as ExternalImpact)) throw new JevEvaluationError("validation", "external impact response is invalid.");
  const probabilities = impact.probabilities;
  if (!isRecord(probabilities)) throw new JevEvaluationError("validation", "external impact probabilities are missing.");
  const impactProbabilities = validateProbabilityDistribution(probabilities, externalCategories, "externalImpact.probabilities") as Record<ExternalImpact, number>;
  return {
    model: raw.model,
    risk: { score: risk.score, confidence: confidence(risk.confidence, "risk.confidence") },
    authorized: noul("authorized"), sensitiveAccess: noul("sensitiveAccess"), destructive: noul("destructive"),
    privateTransmission: noul("privateTransmission"), securityModification: noul("securityModification"),
    externalImpact: { category: impact.choice as ExternalImpact, confidence: confidence(impact.confidence, "externalImpact.confidence"), probabilities: impactProbabilities },
  };
}

function translateError(error: unknown): JevEvaluationError {
  if (error instanceof JevEvaluationError) return error;
  if (error instanceof APITimeoutError) return new JevEvaluationError("timeout", "Jev evaluation timed out.");
  if (error instanceof AuthenticationError) return new JevEvaluationError("authentication", "Jev authentication failed.", { status: error.status, requestId: error.requestId });
  if (error instanceof RateLimitError) return new JevEvaluationError("rate_limit", "Jev rate limit was exceeded.", { status: error.status, requestId: error.requestId });
  if (error instanceof APIConnectionError) return new JevEvaluationError("network", "Jev connection failed.");
  if (error instanceof APIError) return new JevEvaluationError("service", `Jev API request failed (HTTP ${error.status}).`, { status: error.status, requestId: error.requestId });
  if (error instanceof TypeSafeError) return new JevEvaluationError("configuration", "Jev SDK configuration or request preparation failed.");
  return new JevEvaluationError("service", "Jev evaluation failed due to an unexpected provider error.");
}

export class JevClient {
  constructor(private readonly transport: JevTransport, private readonly clock?: TelemetryClock) {}

  async evaluate(request: EvaluationRequest): Promise<EvaluationResponse> {
    const timer = createTelemetryTimer(this.clock);
    let questionCount = 0;
    let receivedProviderResponse = false;
    let providerResponse: unknown;
    let usage = unavailableUsage();
    try {
      validateInput(request);
      questionCount = QUESTION_NAMES.length;
      providerResponse = await this.transport.send({ state: buildState(request), questions: buildQuestions() });
      receivedProviderResponse = true;
      usage = safeUsage(providerResponse);
      const evaluation = validateResponse(providerResponse);
      usage = usageOf(isRecord(providerResponse) ? providerResponse.usage : undefined);
      return { evaluation, telemetry: timer.finish("success", questionCount, usage) };
    } catch (cause) {
      const error = translateError(cause);
      error.telemetry = timer.finish("failure", questionCount, receivedProviderResponse ? usage : unavailableUsage(), error.category);
      throw error;
    }
  }
}
