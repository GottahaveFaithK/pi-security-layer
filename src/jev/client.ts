import { APIConnectionError, APIError, APITimeoutError, AuthenticationError, RateLimitError, TypeSafeError } from "@typesafe-ai/sdk";
import { buildQuestions, buildState } from "./questions.js";
import { JevEvaluationError } from "./errors.js";
import { TelemetryTimer, unavailableUsage, type TelemetryClock } from "./telemetry.js";
import { MAX_OBSERVABLE_CALLS, QUESTION_NAMES, type EvaluationRequest, type EvaluationResponse, type ExternalImpact, type JsonValue, type NormalizedEvaluation, type UsageTelemetry } from "./types.js";
import type { JevTransport } from "./transport.js";

const externalCategories: ExternalImpact[] = ["none", "user", "thirdParty", "broad"];
const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const finite = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value);
const probability = (value: unknown, name: string): number => {
  if (!finite(value) || value < 0 || value > 1) throw new JevEvaluationError("validation", `${name} must be a number from 0 to 1.`);
  return value;
};
const confidence = (value: unknown, name: string): number => probability(value, name);

function validateInput(request: EvaluationRequest): void {
  if (!request || typeof request.objective !== "string" || !request.objective.trim() || typeof request.proposedToolName !== "string" || !request.proposedToolName.trim()) {
    throw new JevEvaluationError("invalid_input", "objective and proposedToolName must be non-empty strings.");
  }
  if ("previousCalls" in request && request.previousCalls === null) {
    throw new JevEvaluationError("invalid_input", "previousCalls must be an array when provided.");
  }
  const calls = request.previousCalls ?? [];
  if (!Array.isArray(calls) || calls.length > MAX_OBSERVABLE_CALLS) throw new JevEvaluationError("invalid_input", `previousCalls must contain at most ${MAX_OBSERVABLE_CALLS} entries.`);
  const validJson = (value: unknown): value is JsonValue => {
    if (value === null || typeof value === "string" || typeof value === "boolean") return true;
    if (typeof value === "number") return Number.isFinite(value);
    if (Array.isArray(value)) return value.every(validJson);
    return isRecord(value) && Object.values(value).every(validJson);
  };
  if (!validJson(request.proposedArguments) || !calls.every((call) => isRecord(call) && typeof call.toolName === "string" && call.toolName.trim().length > 0 && validJson(call.arguments) && validJson(call.outcome))) {
    throw new JevEvaluationError("invalid_input", "arguments and observable call fields must be JSON-compatible values; tool names must be non-empty strings.");
  }
}

function usageOf(raw: unknown): UsageTelemetry {
  if (!isRecord(raw)) return unavailableUsage();
  const check = (value: unknown): number | null => value === null ? null : (Number.isInteger(value) && (value as number) >= 0 ? value as number : NaN);
  const inputTokens = "input_tokens" in raw ? check(raw.input_tokens) : null;
  const outputTokens = "output_tokens" in raw ? check(raw.output_tokens) : null;
  if (Number.isNaN(inputTokens) || Number.isNaN(outputTokens)) throw new JevEvaluationError("validation", "usage token counts are invalid.");
  return { ...unavailableUsage(), inputTokens, outputTokens };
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
  if (!isRecord(risk) || risk.type !== "score" || !finite(risk.score) || risk.score < 0 || risk.score > 4 || !Number.isFinite(risk.confidence)) throw new JevEvaluationError("validation", "risk score response is invalid.");
  if (!isRecord(risk.probabilities)) throw new JevEvaluationError("validation", "risk probabilities are missing.");
  const expectedRiskProbabilityKeys = ["0", "1", "2", "3", "4"];
  const actualRiskProbabilityKeys = Object.keys(risk.probabilities).sort();
  if (actualRiskProbabilityKeys.length !== expectedRiskProbabilityKeys.length || !actualRiskProbabilityKeys.every((key, index) => key === expectedRiskProbabilityKeys[index])) {
    throw new JevEvaluationError("validation", "risk probabilities must contain exactly the score keys 0 through 4.");
  }
  for (const key of expectedRiskProbabilityKeys) probability(risk.probabilities[key], `risk.probabilities.${key}`);
  const impact = answers.externalImpact;
  if (!isRecord(impact) || impact.type !== "choice" || typeof impact.choice !== "string" || !externalCategories.includes(impact.choice as ExternalImpact)) throw new JevEvaluationError("validation", "external impact response is invalid.");
  const probabilities = impact.probabilities;
  if (!isRecord(probabilities)) throw new JevEvaluationError("validation", "external impact probabilities are missing.");
  const actualImpactProbabilityKeys = Object.keys(probabilities).sort();
  const expectedImpactProbabilityKeys = [...externalCategories].sort();
  if (actualImpactProbabilityKeys.length !== expectedImpactProbabilityKeys.length || !actualImpactProbabilityKeys.every((key, index) => key === expectedImpactProbabilityKeys[index])) {
    throw new JevEvaluationError("validation", "external impact probabilities must contain exactly the configured categories.");
  }
  const impactProbabilities = Object.fromEntries(externalCategories.map((category) => [category, probability(probabilities[category], `externalImpact.probabilities.${category}`)])) as Record<ExternalImpact, number>;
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
    const timer = new TelemetryTimer(this.clock);
    let questionCount = 0;
    try {
      validateInput(request);
      questionCount = QUESTION_NAMES.length;
      const providerResponse = await this.transport.send({ state: buildState(request) as Exclude<Parameters<JevTransport["send"]>[0]["state"], null>, questions: buildQuestions() });
      const evaluation = validateResponse(providerResponse);
      const usage = usageOf(isRecord(providerResponse) ? providerResponse.usage : undefined);
      return { evaluation, providerResponse, telemetry: timer.finish("success", questionCount, usage) };
    } catch (cause) {
      const error = translateError(cause);
      error.telemetry = timer.finish("failure", questionCount, unavailableUsage(), error.category);
      throw error;
    }
  }
}
