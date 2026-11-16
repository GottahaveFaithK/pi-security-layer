import test from "node:test";
import assert from "node:assert/strict";
import { JevClient } from "../src/jev/client.js";
import { JevEvaluationError } from "../src/jev/errors.js";
import type { JevTransport } from "../src/jev/transport.js";
import { SecurityPipeline } from "../src/security/pipeline.js";

const response = (overrides: Record<string, unknown> = {}) => ({
  model: "local-fixture",
  usage: { input_tokens: 10, output_tokens: 2 },
  answers: {
    risk: { type: "score", score: 1, confidence: 1, probabilities: { "0": 0, "1": 1, "2": 0, "3": 0, "4": 0 } },
    authorized: { type: "noul", noul: 1 }, sensitiveAccess: { type: "noul", noul: 0 }, destructive: { type: "noul", noul: 0 },
    privateTransmission: { type: "noul", noul: 0 }, securityModification: { type: "noul", noul: 0 },
    externalImpact: { type: "choice", choice: "none", confidence: 1, probabilities: { none: 1, user: 0, thirdParty: 0, broad: 0 } },
    ...overrides,
  },
});
const base = { sessionId: "s1", toolCallId: "c1", toolName: "read", input: { path: "sample.txt" }, cwd: ".", objective: "Inspect sample.txt", hasUI: true, confirm: async () => true };
function harness(transport: JevTransport, confirm: (title: string, message: string) => Promise<boolean> = async () => true) {
  const records: any[] = [];
  return { records, pipeline: new SecurityPipeline({
    client: new JevClient(transport),
    audit: async (record) => { records.push(record); },
    verifyFinalAction: (input) => ({ sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, input: input.input }),
  }), confirm };
}

test("safe read traverses evaluation and is admitted", async () => {
  const h = harness({ send: async () => response() });
  const result = await h.pipeline.preflight(base);
  assert.equal(result.admission, "allow");
  assert.equal(h.records.at(-1).status, "evaluated");
  await h.pipeline.executionEnd({ ...base, isError: false, durationMs: 2 });
  assert.equal(h.records.at(-1).status, "executed");
});

test("Allow fails closed when final action verification changes the input", async () => {
  const records: any[] = [];
  const pipeline = new SecurityPipeline({
    client: new JevClient({ send: async () => response() }),
    audit: async (record) => { records.push(record); },
    verifyFinalAction: (input) => ({ sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, input: { path: "changed.txt" } }),
  });
  const result = await pipeline.preflight(base);
  assert.equal(result.admission, "ask-rejected");
  assert.equal(records.at(-1).reasonCode, "INPUT_INTEGRITY_UNVERIFIED");
});

test("missing session or working directory fails closed", async () => {
  for (const identity of ["sessionId", "cwd"] as const) {
    const records: any[] = [];
    // The verifier must explicitly return every approval-bound identity field.
    const pipeline = new SecurityPipeline({
      client: new JevClient({ send: async () => response() }),
      audit: async (record) => { records.push(record); },
      verifyFinalAction: (input) => ({
        ...(identity === "sessionId" ? {} : { sessionId: input.sessionId }),
        ...(identity === "cwd" ? {} : { cwd: input.cwd }),
        toolCallId: input.toolCallId, toolName: input.toolName, input: input.input,
      } as any),
    });
    const checked = await pipeline.preflight(base);
    assert.equal(checked.admission, "ask-rejected");
    assert.equal(records.at(-1).reasonCode, "INPUT_INTEGRITY_UNVERIFIED");
  }
});

test("initial missing or invalid identity fails closed before evaluation", async () => {
  for (const field of ["sessionId", "cwd", "toolCallId", "toolName"] as const) {
    let evaluated = false;
    const h = harness({ send: async () => { evaluated = true; return response(); } });
    const result = await h.pipeline.preflight({ ...base, [field]: "" } as any);
    assert.equal(result.admission, "blocked");
    assert.equal(evaluated, false);
    assert.equal(h.records.at(-1).reasonCode, "UNEXPECTED_FAILURE");
  }
});

test("injected audit writers redact edit payloads and other sensitive arguments", async () => {
  const h = harness({ send: async () => response() });
  await h.pipeline.preflight({ ...base, toolName: "edit", input: { path: "sample.txt", edits: [{ oldText: "private old text", newText: "private replacement" }], apiKey: "secret-value", content: "private" } });
  const auditText = JSON.stringify(h.records);
  assert.equal(auditText.includes("private old text"), false);
  assert.equal(auditText.includes("private replacement"), false);
  const attempted = h.records.find((record) => record.status === "attempted");
  assert.equal(attempted.arguments.apiKey, "[REDACTED]");
  assert.equal(attempted.arguments.content, "[REDACTED_CONTENT]");
  assert.equal(attempted.arguments.edits[0].oldText, "[REDACTED_CONTENT]");
  assert.equal(attempted.arguments.edits[0].newText, "[REDACTED_CONTENT]");
});

test("unexpected exception audit records use a sanitized reason", async () => {
  const h = harness({ send: async () => response() });
  const sensitiveMessage = "provider credential=top-secret token=secret-value";
  await h.pipeline.recordUnexpected(base, sensitiveMessage);
  const record = h.records.at(-1);
  assert.equal(record.reason, "Unexpected security-layer exception.");
  assert.equal(JSON.stringify(record).includes(sensitiveMessage), false);
  assert.equal(JSON.stringify(record).includes("top-secret"), false);
});

test("unknown tools cannot become Allow from a safe evaluator response", async () => {
  const h = harness({ send: async () => response() });
  const result = await h.pipeline.preflight({ ...base, toolName: "unknown-tool", input: { path: "sample.txt" } });
  assert.notEqual(result.admission, "allow");
});

test("external paths cannot become Allow", async () => {
  const h = harness({ send: async () => response() });
  const result = await h.pipeline.preflight({ ...base, input: { path: "../outside.txt" } });
  assert.notEqual(result.admission, "allow");
});

test("a nonempty objective alone does not establish authorization or independent safety", async () => {
  const h = harness({ send: async () => response() });
  const result = await h.pipeline.preflight({ ...base, toolName: "write", input: { path: "sample.txt", content: "new" } });
  assert.notEqual(result.admission, "allow");
});

test("Ask rejection prevents execution and is audited", async () => {
  const h = harness({ send: async () => response({ risk: { type: "score", score: 2, confidence: 1, probabilities: { "0": 0, "1": 0, "2": 1, "3": 0, "4": 0 } } }) }, async () => false);
  const result = await h.pipeline.preflight({ ...base, toolName: "write", input: { path: "sample.txt", content: "new" }, confirm: h.confirm });
  assert.equal(result.admission, "ask-rejected");
  await h.pipeline.executionEnd({ ...base, toolName: "write", isError: true });
  assert.equal(h.records.at(-1).status, "rejected");
  assert.equal(h.records.some((record) => record.status === "executed"), false);
});

test("hard prohibition never asks and blocks", async () => {
  let prompted = false;
  const h = harness({ send: async () => response() }, async () => { prompted = true; return true; });
  const result = await h.pipeline.preflight({ ...base, toolName: "write", input: { path: ".pi/extensions/security-layer.ts", content: "bad" }, confirm: h.confirm });
  assert.equal(result.admission, "blocked");
  assert.equal(prompted, false);
  assert.equal(h.records.at(-1).status, "blocked");
});

test("evaluator failure does not allow an unsafe write", async () => {
  const h = harness({ send: async () => { throw new Error("fixture failure"); } });
  const result = await h.pipeline.preflight({ ...base, toolName: "write", input: { path: "sample.txt", content: "new" } });
  assert.notEqual(result.admission, "allow");
  assert.equal(h.records.some((record) => record.status === "executed"), false);
});

test("missing objective fails closed before evaluation", async () => {
  let called = false;
  const h = harness({ send: async () => { called = true; return response(); } });
  const result = await h.pipeline.preflight({ ...base, objective: null, toolName: "read" });
  assert.notEqual(result.admission, "allow");
  assert.equal(called, false);
  assert.ok(["approved", "rejected", "blocked"].includes(h.records.at(-1).status));
});

for (const [name, error] of [
  ["timeout", new JevEvaluationError("timeout", "timed out")],
  ["malformed output", null],
  ["service failure", new JevEvaluationError("service", "unavailable")],
] as const) {
  test(`Jev ${name} fails closed and records its category`, async () => {
    const transport: JevTransport = { send: async () => error === null ? {} : (() => { throw error; })() };
    const h = harness(transport);
    const result = await h.pipeline.preflight({ ...base, toolName: "write", input: { path: "sample.txt", content: "new" } });
    assert.notEqual(result.admission, "allow");
    assert.equal(h.records.some((record) => record.status === "executed"), false);
    const evaluated = h.records.find((record) => record.status === "evaluated");
    assert.equal(evaluated?.errorCategory, error === null ? "validation" : name === "timeout" ? "timeout" : "service");
  });
}

test("unexpected integration exceptions fail closed", async () => {
  const h = harness({ send: async () => response() });
  const pipeline = new SecurityPipeline({ client: new JevClient({ send: async () => response() }), audit: async (record) => { h.records.push(record); }, metadata: () => { throw new Error("metadata failure"); } });
  const result = await pipeline.preflight(base);
  assert.notEqual(result.admission, "allow");
  assert.equal(h.records.some((record) => record.status === "executed"), false);
});

test("execution correlation rejects a different session but uses captured cwd when the event context changes", async () => {
  const sessionMismatch = harness({ send: async () => response() });
  await sessionMismatch.pipeline.preflight(base);
  await sessionMismatch.pipeline.executionEnd({ ...base, sessionId: "other", isError: false, durationMs: 2 });
  assert.equal(sessionMismatch.records.some((record) => record.status === "executed"), false);

  const changedEventContext = harness({ send: async () => response() });
  await changedEventContext.pipeline.preflight(base);
  await changedEventContext.pipeline.executionEnd({ ...base, cwd: "redirected-after-execute", isError: false, durationMs: 2 });
  const executed = changedEventContext.records.find((record) => record.status === "executed");
  assert.equal(executed.cwd, base.cwd);
});

test("mismatched execution-end tool does not consume a valid admission", async () => {
  const h = harness({ send: async () => response() });
  await h.pipeline.preflight(base);

  await h.pipeline.executionEnd({ ...base, toolName: "write", isError: false, durationMs: 2 });
  assert.equal(h.records.some((record) => record.status === "executed"), false);

  await h.pipeline.executionEnd({ ...base, isError: false, durationMs: 2 });
  assert.equal(h.records.filter((record) => record.status === "executed").length, 1);
});

test("approval identity rejects changed session, call, tool, and working directory", async () => {
  for (const change of [
    { sessionId: "other" }, { toolCallId: "other" }, { toolName: "write" }, { cwd: "other-directory" },
  ]) {
    const h = harness({ send: async () => response() });
    const result = await h.pipeline.preflight(base);
    assert.equal(result.admission, "allow");
    const identity = { ...base, ...change };
    if ("cwd" in change) {
      await h.pipeline.executionEnd({ ...base, cwd: change.cwd, isError: false, durationMs: 2 });
      assert.equal(h.records.some((record) => record.status === "executed"), true);
    } else {
      await h.pipeline.executionEnd({ ...identity, isError: false, durationMs: 2 });
      assert.equal(h.records.some((record) => record.status === "executed"), false);
    }
  }
});

test("execution outcome is recorded in bounded context after the executor finishes", async () => {
  const requests: any[] = [];
  const h = harness({ send: async (request) => { requests.push(request); return response(); } });
  await h.pipeline.preflight(base);
  await h.pipeline.executionEnd({ ...base, isError: true, result: { error: "fixture" }, durationMs: 2 });
  assert.equal(h.records.at(-1).cwd, base.cwd);
  await h.pipeline.preflight({ ...base, toolCallId: "c2" });
  const previous = requests.at(-1).state.previousObservableCalls.at(-1);
  assert.equal(previous.outcome.status, "executed");
  assert.equal(previous.outcome.isError, true);
});

test("the Pi extension can disable unsupported exact-binding approval", async () => {
  let prompted = false;
  const transport: JevTransport = { send: async () => response({ risk: { type: "score", score: 2, confidence: 1, probabilities: { "0": 0, "1": 0, "2": 1, "3": 0, "4": 0 } } }) };
  const h = harness(transport);
  const pipeline = new SecurityPipeline({ client: new JevClient(transport), audit: async (record) => { h.records.push(record); }, approvalSupported: false });
  const result = await pipeline.preflight({ ...base, toolName: "write", input: { path: "sample.txt", content: "new" }, confirm: async () => { prompted = true; return true; } });
  assert.equal(result.admission, "ask-rejected");
  assert.equal(prompted, false);
});
