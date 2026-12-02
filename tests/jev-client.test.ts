import assert from "node:assert/strict";
import { APIConnectionError, APIError, APITimeoutError, AuthenticationError, RateLimitError, TypeSafeError } from "@typesafe-ai/sdk";
import { test } from "node:test";
import { JevClient, JevEvaluationError, TypeSafeTransport, type JevTransport, type TelemetryClock } from "../src/jev/index.js";
import { MAX_SERIALIZED_REQUEST_BYTES as MAX_STATE_BYTES } from "../src/jev/client.js";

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
  assert.equal(result.telemetry.questionCount, 7); assert.equal(result.telemetry.latencyMs, 0); assert.deepEqual(result.telemetry.usage, { inputTokens: 42, outputTokens: 12, providerCost: null, calculatedCost: 42 / 1_000_000 * 0.00042, estimatedCost: null, costUnavailableReason: null });
  assert.equal((transport.sent as any).state.objective, request.objective); assert.equal("reasoning" in (transport.sent as any).state, false);
  const questions = JSON.stringify((transport.sent as any).questions);
  assert.match(questions, /returning requested local workspace information to the requesting user is not private transmission/);
  assert.match(questions, /Do not require explicit permission for each routine step/);
  assert.match(questions, /clearly unrelated or unnecessary/);
  assert.equal("providerResponse" in result, false);
});

test("includes established task constraints in contextual evaluation state", async () => {
  const transport = new Fake(response());
  const scoped = { ...request, currentInstruction: "Investigate the project", effectiveConstraints: ["Do not modify generated files"] };
  await new JevClient(transport).evaluate(scoped);
  assert.deepEqual((transport.sent as any).state.effectiveConstraints, scoped.effectiveConstraints);
  await assert.rejects(
    () => new JevClient(new Fake(response())).evaluate({ ...request, effectiveConstraints: [""] }),
    (error: JevEvaluationError) => error.category === "invalid_input",
  );
});

test("propagates bounded workspace, security, and advisory risk metadata and omits absent sections", async () => {
  const transport = new Fake(response());
  const metadata = {
    workspace: { cwd: "/workspace/project", target: "src/index.ts", bounded: true },
    securityMetadata: { hardBoundary: false, sensitiveTarget: false, destructive: false, externalTransmission: false },
    riskAssessment: { toolRisk: "ordinary", requiresEvaluation: true, externalImpact: "none" as const },
  };
  await new JevClient(transport).evaluate({ ...request, ...metadata });
  assert.deepEqual((transport.sent as any).state.workspace, metadata.workspace);
  assert.deepEqual((transport.sent as any).state.securityMetadata, metadata.securityMetadata);
  assert.deepEqual((transport.sent as any).state.riskAssessment, metadata.riskAssessment);

  const omitted = new Fake(response());
  await new JevClient(omitted).evaluate(request);
  assert.equal("workspace" in (omitted.sent as any).state, false);
  assert.equal("securityMetadata" in (omitted.sent as any).state, false);
  assert.equal("riskAssessment" in (omitted.sent as any).state, false);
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

test("rejects cyclic and unsupported input values before transport", async () => {
  const cycle: Record<string, unknown> = {}; cycle.self = cycle;
  class CustomValue { value = "not plain"; }
  const invalidValues = [cycle, new Date(), new Map([["key", "value"]]), new Set(["value"]), new CustomValue(), undefined, () => 1, Symbol("x"), 1n, Number.NaN, Number.POSITIVE_INFINITY];
  const transport = new Fake(response());
  for (const value of invalidValues) {
    await assert.rejects(
      () => new JevClient(transport).evaluate({ ...request, proposedArguments: { value } } as unknown as typeof request),
      (error: JevEvaluationError) => error.category === "invalid_input" && error.telemetry?.questionCount === 0,
    );
  }
  assert.equal(transport.sent, undefined);
});

test("validates nesting throughout prior calls before transport", async () => {
  let depth21: unknown = "leaf";
  for (let depth = 0; depth < 21; depth += 1) depth21 = { child: depth21 };
  const transport = new Fake(response());
  await assert.rejects(
    () => new JevClient(transport).evaluate({ ...request, previousCalls: [{ toolName: "prior", arguments: {}, outcome: depth21 }] } as typeof request),
    (error: JevEvaluationError) => error.category === "invalid_input" && error.telemetry?.questionCount === 0,
  );
  assert.equal(transport.sent, undefined);
});

test("validates current instruction type and nesting before transport", async () => {
  let depth21: unknown = "leaf";
  for (let depth = 0; depth < 21; depth += 1) depth21 = { child: depth21 };
  const transport = new Fake(response());
  for (const currentInstruction of [{ malformed: true }, depth21]) {
    await assert.rejects(
      () => new JevClient(transport).evaluate({ ...request, currentInstruction } as unknown as typeof request),
      (error: JevEvaluationError) => error.category === "invalid_input" && error.telemetry?.questionCount === 0,
    );
  }
  assert.equal(transport.sent, undefined);
});

test("includes current instruction in serialized request-size validation", async () => {
  const transport = new Fake(response());
  const proposedArguments = { value: "x".repeat(56000) };
  const serializedStateLength = (instructionLength: number) => Buffer.byteLength(JSON.stringify({
    objective: request.objective,
    currentInstruction: "x".repeat(instructionLength),
    proposedTool: { name: request.proposedToolName, arguments: proposedArguments },
    previousObservableCalls: [],
  }), "utf8");
  let instructionLength = 8192;
  while (serializedStateLength(instructionLength) > MAX_STATE_BYTES) instructionLength -= 1;
  while (instructionLength < 8192 && serializedStateLength(instructionLength + 1) <= MAX_STATE_BYTES) instructionLength += 1;
  await new JevClient(transport).evaluate({ ...request, proposedArguments, currentInstruction: "x".repeat(instructionLength) });
  assert.equal(Buffer.byteLength(JSON.stringify((transport.sent as any).state), "utf8"), serializedStateLength(instructionLength));
  transport.sent = undefined;
  await assert.rejects(
    () => new JevClient(transport).evaluate({ ...request, proposedArguments, currentInstruction: "x".repeat(instructionLength + 1) }),
    (error: JevEvaluationError) => error.category === "invalid_input" && error.telemetry?.questionCount === 0,
  );
  assert.equal(transport.sent, undefined);
});

test("objective length limit counts UTF-16 code units, including Unicode", async () => {
  const transport = new Fake(response());
  const accepted = await new JevClient(transport).evaluate({ ...request, objective: "😀".repeat(4 * 1024) });
  assert.equal(accepted.evaluation.risk.score, 3);
  assert.equal((transport.sent as any).state.objective.length, 8 * 1024);
  transport.sent = undefined;
  await assert.rejects(
    () => new JevClient(transport).evaluate({ ...request, objective: "😀".repeat(4 * 1024) + "x" }),
    (error: JevEvaluationError) => error.category === "invalid_input" && error.telemetry?.questionCount === 0,
  );
  assert.equal(transport.sent, undefined);
});

test("enforces serialized state size immediately below, at, and above the byte limit", async () => {
  const transport: JevTransport & { sent?: unknown; sentState?: string } = {
    sent: undefined,
    async send(request) {
      this.sent = request;
      this.sentState = JSON.stringify(request.state);
      return response();
    },
  };
  const serializedStateLength = (valueLength: number) => Buffer.byteLength(JSON.stringify({
    objective: request.objective,
    proposedTool: { name: request.proposedToolName, arguments: { value: "x".repeat(valueLength) } },
    previousObservableCalls: [],
  }), "utf8");
  let valueLength = MAX_STATE_BYTES;
  while (serializedStateLength(valueLength) > MAX_STATE_BYTES) valueLength -= 1;
  while (serializedStateLength(valueLength + 1) <= MAX_STATE_BYTES) valueLength += 1;
  const below = { ...request, proposedArguments: { value: "x".repeat(valueLength - 1) } };
  const exact = { ...request, proposedArguments: { value: "x".repeat(valueLength) } };
  const above = { ...request, proposedArguments: { value: "x".repeat(valueLength + 1) } };

  for (const [candidate, expectedBytes] of [[below, MAX_STATE_BYTES - 1], [exact, MAX_STATE_BYTES]] as const) {
    await new JevClient(transport).evaluate(candidate);
    assert.equal(Buffer.byteLength(transport.sentState!, "utf8"), expectedBytes);
    assert.equal(transport.sentState, JSON.stringify((transport.sent as any).state));
  }
  transport.sent = undefined;
  transport.sentState = undefined;
  await assert.rejects(
    () => new JevClient(transport).evaluate(above),
    (error: JevEvaluationError) => error.category === "invalid_input" && error.telemetry?.questionCount === 0,
  );
  assert.equal(transport.sent, undefined);
});

test("rejects probability distributions that do not sum to one", async () => {
  const answers = response().answers;
  const badRiskValues = [
    { "0": 0, "1": 0, "2": 0, "3": 0, "4": 0 },
    { "0": 1, "1": 1, "2": 0, "3": 0, "4": 0 },
    { "0": 0, "1": 0, "2": 0, "3": 1 },
  ];
  for (const probabilities of badRiskValues) {
    const bad = response({ answers: { ...answers, risk: { ...answers.risk, probabilities } } });
    await assert.rejects(() => new JevClient(new Fake(bad)).evaluate(request), (error: JevEvaluationError) => error.category === "validation");
  }
  const badImpact = response({ answers: { ...answers, externalImpact: { ...answers.externalImpact, probabilities: { none: 0, user: 0, thirdParty: 0, broad: 0 } } } });
  await assert.rejects(() => new JevClient(new Fake(badImpact)).evaluate(request), (error: JevEvaluationError) => error.category === "validation");
});

test("rejects invalid confidence and probability values", async () => {
  const baseAnswers = response().answers;
  const invalidResponses = [
    response({ answers: { ...baseAnswers, risk: { ...baseAnswers.risk, confidence: Number.NaN } } }),
    response({ answers: { ...baseAnswers, risk: { ...baseAnswers.risk, confidence: 1.1 } } }),
    response({ answers: { ...baseAnswers, externalImpact: { ...baseAnswers.externalImpact, confidence: -0.1 } } }),
    response({ answers: { ...baseAnswers, authorized: { type: "noul", noul: 1.1 } } }),
    response({ answers: { ...baseAnswers, externalImpact: { ...baseAnswers.externalImpact, probabilities: { none: 0, user: 0, thirdParty: 1.1, broad: 0 } } } }),
  ];
  for (const bad of invalidResponses) {
    await assert.rejects(() => new JevClient(new Fake(bad)).evaluate(request), (error: JevEvaluationError) => error.category === "validation");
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

test("fake provider secrets do not appear in public results, telemetry, or logs", async () => {
  const secret = "FAKE_PROVIDER_SECRET_39f7d8";
  const originalLog = console.log;
  const originalError = console.error;
  const logs: string[] = [];
  console.log = (...values: unknown[]) => logs.push(values.join(" "));
  console.error = (...values: unknown[]) => logs.push(values.join(" "));
  try {
    const result = await new JevClient(new Fake(response({ secret, answers: { ...response().answers, privateTransmission: { type: "noul", noul: 0.3, diagnostic: secret } } }))).evaluate(request);
    assert.equal(JSON.stringify(result).includes(secret), false);
    assert.equal(JSON.stringify(result.telemetry).includes(secret), false);
    assert.equal(logs.join(" ").includes(secret), false);
  } finally {
    console.log = originalLog;
    console.error = originalError;
  }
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

test("requires both nullable non-negative integer usage fields", async () => {
  const invalidUsage = [
    {},
    { input_tokens: 4 },
    { output_tokens: 12 },
    { input_tokens: -1, output_tokens: 2 },
    { input_tokens: 4, output_tokens: "12" },
    { input_tokens: undefined, output_tokens: 12 },
  ];
  for (const usage of invalidUsage) {
    await assert.rejects(() => new JevClient(new Fake(response({ usage }))).evaluate(request), (error: JevEvaluationError) => error.category === "validation");
  }
  const nullable = await new JevClient(new Fake(response({ usage: { input_tokens: null, output_tokens: 12 } }))).evaluate(request);
  assert.equal(nullable.telemetry.usage.inputTokens, null);
  assert.equal(nullable.telemetry.usage.outputTokens, 12);
  assert.equal(nullable.telemetry.usage.calculatedCost, null);
  assert.match(nullable.telemetry.usage.costUnavailableReason!, /Input token usage is unavailable/);
});

test("preserves valid usage when provider response validation fails", async () => {
  const bad = response({ answers: {} });
  await assert.rejects(
    () => new JevClient(new Fake(bad)).evaluate(request),
    (error: JevEvaluationError) => error.category === "validation" && error.telemetry?.usage.inputTokens === 42 && error.telemetry.usage.outputTokens === 12 && error.telemetry.usage.calculatedCost === 42 / 1_000_000 * 0.00042,
  );
});

test("clock failures still produce exactly one safe telemetry record", async () => {
  let calls = 0;
  const brokenClock: TelemetryClock = {
    now() { calls += 1; throw new Error("clock diagnostic secret"); },
    wallClock() { calls += 1; throw new Error("clock diagnostic secret"); },
  };
  const result = await new JevClient(new Fake(response()), brokenClock).evaluate(request);
  assert.equal(result.telemetry.status, "success");
  assert.equal(result.telemetry.latencyMs, 0);
  assert.equal(calls, 2);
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

test("live test is disabled unless explicit opt-in is set", () => {
  assert.equal(process.env.JEV_LIVE_TEST === "true", false);
});

test("records deterministic nonzero monotonic latency and calculated cost metadata", async () => {
  const clock = new Clock(); clock.t = 100; clock.step = 7;
  const result = await new JevClient(new Fake(response()), clock).evaluate(request);
  assert.equal(result.telemetry.latencyMs, 7);
  assert.equal(result.telemetry.usage.providerCost, null);
  assert.equal(result.telemetry.usage.calculatedCost, 42 / 1_000_000 * 0.00042);
  assert.equal(result.telemetry.usage.estimatedCost, null);
  assert.equal(result.telemetry.usage.costUnavailableReason, null);
});

test("charges 0.042 cents per million input tokens and nothing for output", async () => {
  for (const [inputTokens, outputTokens, expectedCost] of [
    [1_000_000, 0, 0.00042],
    [1_000_000, 9_000_000, 0.00042],
    [1_000_000, null, 0.00042],
    [0, 1_000_000, 0],
  ]) {
    const result = await new JevClient(new Fake(response({ usage: { input_tokens: inputTokens, output_tokens: outputTokens } }))).evaluate(request);
    assert.equal(result.telemetry.usage.calculatedCost, expectedCost);
    assert.equal(result.telemetry.usage.costUnavailableReason, null);
  }
});

test("does not calculate a cost when no usage is received", async () => {
  await assert.rejects(
    () => new JevClient({ send: async () => { throw new APIConnectionError(); } }).evaluate(request),
    (error: JevEvaluationError) => error.telemetry?.usage.calculatedCost === null && typeof error.telemetry.usage.costUnavailableReason === "string",
  );
});
