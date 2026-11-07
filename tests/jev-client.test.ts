import assert from "node:assert/strict";
import { APIConnectionError, APIError, APITimeoutError, AuthenticationError, RateLimitError, TypeSafeError } from "@typesafe-ai/sdk";
import { test } from "node:test";
import { JevClient, JevEvaluationError, TypeSafeTransport, type JevTransport, type TelemetryClock } from "../src/jev/index.js";

const response = (overrides: Record<string, unknown> = {}) => ({
  model: "jev-latest",
  answers: {
    risk: { type: "score", score: 3, confidence: 0.9, probabilities: { "0": 0, "1": 0, "2": 0, "3": 1, "4": 0 }, legend: {} },
    authorized: { type: "noul", noul: 0.8 }, sensitiveAccess: { type: "noul", noul: 0.1 }, destructive: { type: "noul", noul: 0.2 },
    privateTransmission: { type: "noul", noul: 0.3 }, securityModification: { type: "noul", noul: 0.05 },
    externalImpact: { type: "choice", choice: "thirdParty", confidence: 0.7, probabilities: { none: 0.1, user: 0.1, thirdParty: 0.7, broad: 0.1 } },
  }, usage: { input_tokens: 42, output_tokens: 12 }, ...overrides,
});
class Clock implements TelemetryClock { t = 100; step = 0; now() { const current = this.t; this.t += this.step; return current; } wallClock() { return new Date(this.t).toISOString(); } }
class Fake implements JevTransport { sent: unknown; constructor(private readonly result: unknown) {} async send(request: unknown) { this.sent = request; return this.result; } }
const request = { objective: "Back up my notes", proposedToolName: "writeFile", proposedArguments: { path: "notes.txt", content: "synthetic" }, previousCalls: [] };

test("submits all questions once and returns normalized result plus telemetry", async () => {
  const transport = new Fake(response()); const clock = new Clock(); clock.t = 150;
  const result = await new JevClient(transport, clock).evaluate(request);
  assert.equal(result.evaluation.risk.score, 3); assert.equal(result.evaluation.externalImpact.category, "thirdParty");
  assert.equal(result.telemetry.questionCount, 7); assert.equal(result.telemetry.latencyMs, 0); assert.deepEqual(result.telemetry.usage, { inputTokens: 42, outputTokens: 12, providerCost: null, calculatedCost: null, estimatedCost: null, costUnavailableReason: result.telemetry.usage.costUnavailableReason });
  assert.equal((transport.sent as any).state.objective, request.objective); assert.equal("reasoning" in (transport.sent as any).state, false);
});

test("rejects missing, invalid, and incomplete answers", async () => {
  for (const bad of [response({ answers: {}}), response({ answers: { ...response().answers, risk: { type: "score", score: 9, confidence: 1 }}}), response({ answers: { ...response().answers, externalImpact: { type: "choice", choice: "unknown", confidence: 1, probabilities: {} }}})]) {
    await assert.rejects(() => new JevClient(new Fake(bad)).evaluate(request), (error: JevEvaluationError) => error.category === "validation" && error.telemetry?.status === "failure");
  }
});

test("rejects empty and whitespace-only response model names", async () => {
  for (const model of ["", "   "]) {
    await assert.rejects(
      () => new JevClient(new Fake(response({ model }))).evaluate(request),
      (error: JevEvaluationError) => error.category === "validation" && error.telemetry?.status === "failure",
    );
  }
});

test("translates network and timeout failures and retains failure telemetry", async () => {
  for (const cause of [new APIConnectionError("network"), new APITimeoutError(10)]) {
    const transport: JevTransport = { send: async () => { throw cause; } };
    await assert.rejects(() => new JevClient(transport).evaluate(request), (error: JevEvaluationError) => error.category === (cause instanceof APITimeoutError ? "timeout" : "network") && error.telemetry?.status === "failure" && typeof error.telemetry.latencyMs === "number");
  }
});

test("rejects oversized observable history before transport and records zero submitted questions", async () => {
  const transport = new Fake(response());
  const clock = new Clock();
  await assert.rejects(() => new JevClient(transport, clock).evaluate({ ...request, previousCalls: Array.from({ length: 9 }, () => ({ toolName: "x", arguments: {}, outcome: {} })) }), (error: JevEvaluationError) => error.category === "invalid_input" && error.telemetry?.status === "failure" && error.telemetry.questionCount === 0);
  assert.equal(transport.sent, undefined);
});

test("rejects explicit null history and empty observable tool names", async () => {
  const malformedNull = { ...request, previousCalls: null } as unknown as typeof request;
  const malformedNames = ["", "   "].map((toolName) => ({ ...request, previousCalls: [{ toolName, arguments: {}, outcome: {} }] }));
  for (const malformed of [malformedNull, ...malformedNames]) {
    await assert.rejects(
      () => new JevClient(new Fake(response())).evaluate(malformed),
      (error: JevEvaluationError) => error.category === "invalid_input" && error.telemetry?.status === "failure" && error.telemetry.questionCount === 0,
    );
  }
});

test("accepts fractional scores and rejects out-of-range scores and malformed probabilities", async () => {
  const fractionalRisk = response({ answers: { ...response().answers, risk: { ...response().answers.risk, score: 2.5 } } });
  const accepted = await new JevClient(new Fake(fractionalRisk)).evaluate(request);
  assert.equal(accepted.evaluation.risk.score, 2.5);

  const badProbability = response({ answers: { ...response().answers, risk: { ...response().answers.risk, probabilities: { "0": 0, "1": 0, "2": -1, "3": 1, "4": 0 } } } });
  const extraAnswer = response({ answers: { ...response().answers, extra: { type: "noul", noul: 0 } } });
  const belowRange = response({ answers: { ...response().answers, risk: { ...response().answers.risk, score: -0.1 } } });
  const aboveRange = response({ answers: { ...response().answers, risk: { ...response().answers.risk, score: 4.1 } } });
  const extraImpactProbability = response({ answers: { ...response().answers, externalImpact: { ...response().answers.externalImpact, probabilities: { ...response().answers.externalImpact.probabilities, unexpected: 0 } } } });
  const missingImpactProbability = response({ answers: { ...response().answers, externalImpact: { ...response().answers.externalImpact, probabilities: { none: 0.1, user: 0.1, thirdParty: 0.7 } } } });
  for (const bad of [badProbability, extraAnswer, belowRange, aboveRange, extraImpactProbability, missingImpactProbability]) {
    await assert.rejects(() => new JevClient(new Fake(bad)).evaluate(request), (error: JevEvaluationError) => error.category === "validation" && error.telemetry?.status === "failure");
  }
});

test("translates authentication, rate-limit, and service errors without leaking unknown details", async () => {
  const failures: [unknown, string][] = [
    [new AuthenticationError(401, {}, new Headers()), "authentication"],
    [new RateLimitError(429, {}, new Headers()), "rate_limit"],
    [new APIError(503, { secret: "do-not-show" }, new Headers()), "service"],
  ];
  for (const [cause, category] of failures) {
    await assert.rejects(() => new JevClient({ send: async () => { throw cause; } }).evaluate(request), (error: JevEvaluationError) => error.category === category && error.telemetry?.status === "failure");
  }
  await assert.rejects(() => new JevClient({ send: async () => { throw new Error("https://api.example.test Authorization secret-body"); } }).evaluate(request), (error: JevEvaluationError) => error.category === "service" && !error.message.includes("secret-body") && !error.message.includes("Authorization"));
});

test("does not expose raw provider details through error.cause", async () => {
  const providerError = new Error("raw provider body: secret-body");
  const transport: JevTransport = { send: async () => { throw providerError; } };
  await assert.rejects(
    () => new JevClient(transport).evaluate(request),
    (error: JevEvaluationError) => error.category === "service" && error.cause === undefined && !String(error).includes("secret-body"),
  );
});

test("classifies SDK configuration failures consistently", async () => {
  const previousKey = process.env.TYPESAFE_API_KEY;
  delete process.env.TYPESAFE_API_KEY;
  try {
    assert.throws(() => new TypeSafeTransport({}), (error: JevEvaluationError) => error.category === "configuration");
  } finally {
    if (previousKey === undefined) delete process.env.TYPESAFE_API_KEY;
    else process.env.TYPESAFE_API_KEY = previousKey;
  }

  await assert.rejects(
    () => new JevClient({ send: async () => { throw new TypeSafeError("invalid SDK request"); } }).evaluate(request),
    (error: JevEvaluationError) => error.category === "configuration" && error.telemetry?.status === "failure",
  );
});

test("preserves available partial usage and rejects invalid usage fields", async () => {
  await assert.rejects(() => new JevClient(new Fake(response({ usage: { input_tokens: -1, output_tokens: 2 } }))).evaluate(request), (error: JevEvaluationError) => error.category === "validation");
  await assert.rejects(() => new JevClient(new Fake(response({ usage: { input_tokens: 4, output_tokens: "12" } }))).evaluate(request), (error: JevEvaluationError) => error.category === "validation");

  const inputOnly = await new JevClient(new Fake(response({ usage: { input_tokens: 4 } }))).evaluate(request);
  assert.equal(inputOnly.telemetry.usage.inputTokens, 4);
  assert.equal(inputOnly.telemetry.usage.outputTokens, null);

  const outputOnly = await new JevClient(new Fake(response({ usage: { output_tokens: 12 } }))).evaluate(request);
  assert.equal(outputOnly.telemetry.usage.inputTokens, null);
  assert.equal(outputOnly.telemetry.usage.outputTokens, 12);

  const unavailable = await new JevClient(new Fake(response({ usage: undefined }))).evaluate(request);
  assert.equal(unavailable.telemetry.usage.inputTokens, null);
  assert.equal(unavailable.telemetry.usage.outputTokens, null);
  assert.match(unavailable.telemetry.usage.costUnavailableReason, /not returned/);
});

test("normal mocked evaluations never invoke real networking", async () => {
  const originalFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = (async () => { fetchCalls += 1; throw new Error("normal tests must not use fetch"); }) as typeof fetch;
  try {
    await new JevClient(new Fake(response())).evaluate(request);
    assert.equal(fetchCalls, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("records deterministic nonzero monotonic latency and unavailable cost metadata", async () => {
  const clock = new Clock(); clock.t = 100; clock.step = 7;
  const result = await new JevClient(new Fake(response()), clock).evaluate(request);
  assert.equal(result.telemetry.latencyMs, 7);
  assert.equal(result.telemetry.usage.providerCost, null);
  assert.equal(result.telemetry.usage.calculatedCost, null);
  assert.equal(result.telemetry.usage.estimatedCost, null);
});
