import test from "node:test";
import assert from "node:assert/strict";
import { createSecurityWrappedTool } from "../src/security/tool-override.js";
import { actionFingerprint } from "../src/security/approval.js";
import { JevClient } from "../src/jev/client.js";
import { SecurityPipeline } from "../src/security/pipeline.js";

function context(confirm: (title: string, message: string, opts?: { timeout?: number }) => Promise<boolean> = async () => true, hasUI = true) {
  return {
    cwd: ".",
    hasUI,
    ui: { confirm },
    sessionManager: {
      getSessionId: () => "session-override",
      getBranch: () => [{ type: "message", message: { role: "user", content: "Inspect changed.txt" } }],
    },
  } as any;
}

function originalTool(executed: unknown[], ids: string[]) {
  return {
    name: "read",
    label: "read",
    description: "fixture",
    parameters: {},
    execute: async (toolCallId: string, params: unknown) => {
      ids.push(toolCallId);
      executed.push(params);
      return { content: [{ type: "text", text: "ok" }] };
    },
  } as any;
}

test("override evaluates and executes the final parameters after a tool_call replacement", async () => {
  const reviewed: any[] = [];
  const executed: any[] = [];
  const ids: string[] = [];
  const pipeline = {
    preflight: async (input: any) => {
      reviewed.push(input);
      const fingerprint = actionFingerprint({ toolCallId: input.toolCallId, toolName: input.toolName, input: input.input });
      return { admission: "allow", actionFingerprint: fingerprint, finalActionVerified: true, decision: { explanation: "safe", reasonCode: "SAFE" } };
    },
  } as any;
  const wrapped = createSecurityWrappedTool(originalTool(executed, ids), { pipeline });

  // A later tool_call handler may replace event.input. The override receives
  // the final params supplied by Pi, not the stale pre-hook object.
  const event: any = { toolCallId: "call-final", input: { path: "reviewed.txt" } };
  event.input = { path: "changed.txt" };
  await wrapped.execute(event.toolCallId, event.input, undefined, undefined, context());

  assert.equal(reviewed[0].toolCallId, "call-final");
  assert.deepEqual(reviewed[0].input, { path: "changed.txt" });
  assert.deepEqual(executed[0], { path: "changed.txt" });
  assert.equal(ids[0], "call-final");
  assert.equal(Object.isFrozen(reviewed[0].input), true);
});

function jevResponse(riskScore = 1) {
  return {
    model: "local-fixture",
    usage: { input_tokens: 1, output_tokens: 1 },
    answers: {
      risk: { type: "score", score: riskScore, confidence: 1, probabilities: { "0": 0, "1": riskScore === 1 ? 1 : 0, "2": riskScore === 2 ? 1 : 0, "3": 0, "4": 0 } },
      authorized: { type: "noul", noul: 1 }, sensitiveAccess: { type: "noul", noul: 0 }, destructive: { type: "noul", noul: 0 },
      privateTransmission: { type: "noul", noul: 0 }, securityModification: { type: "noul", noul: 0 },
      externalImpact: { type: "choice", choice: "none", confidence: 1, probabilities: { none: 1, user: 0, thirdParty: 0, broad: 0 } },
    },
  };
}

function realPipeline(confirm: (title: string, message: string, opts?: { timeout?: number }) => Promise<boolean>, hasUI = true, finalAction?: (input: any) => any, riskScore = 1) {
  return new SecurityPipeline({
    client: new JevClient({ send: async () => jevResponse(riskScore) }),
    audit: async () => undefined,
    approvalSupported: true,
    verifyFinalAction: finalAction ?? ((input) => ({ toolCallId: input.toolCallId, toolName: input.toolName, input: input.input })),
  });
}

test("real pipeline Allow invokes the wrapped executor exactly once", async () => {
  let executions = 0;
  const original = originalTool([], []);
  original.execute = async () => { executions++; return { content: [{ type: "text", text: "ok" }] }; };
  const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(async () => true) });
  await wrapped.execute("call-allow", { path: "sample.txt" }, undefined, undefined, context());
  assert.equal(executions, 1);
});

test("real pipeline Ask approval invokes the wrapped executor exactly once", async () => {
  let executions = 0;
  const original = { ...originalTool([], []), name: "write", execute: async () => { executions++; return { content: [{ type: "text", text: "ok" }] }; } } as any;
  const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(async () => true, true, undefined, 2) });
  await wrapped.execute("call-ask", { path: "sample.txt", content: "new" }, undefined, undefined, context(async () => true));
  assert.equal(executions, 1);
});

test("real pipeline Ask rejection, cancellation, timeout, and no UI execute zero times", async () => {
  for (const [hasUI, confirm] of [
    [true, async () => false],
    [true, async () => { throw new Error("cancelled"); }],
    [true, async () => { throw new Error("timeout"); }],
    [false, async () => true],
  ] as const) {
    let executions = 0;
    const original = { ...originalTool([], []), name: "write", execute: async () => { executions++; return { content: [] }; } } as any;
    const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(confirm, hasUI, undefined, 2) });
    const result = await wrapped.execute(`call-reject-${executions}`, { path: "sample.txt", content: "new" }, undefined, undefined, context(confirm, hasUI));
    assert.equal(result.isError, true);
    assert.equal(executions, 0);
  }
});

test("evaluator failure fails closed before the wrapped executor", async () => {
  const cases = [
    [new SecurityPipeline({ client: new JevClient({ send: async () => { throw new Error("service unavailable"); } }), audit: async () => undefined, approvalSupported: true, verifyFinalAction: (input) => ({ toolCallId: input.toolCallId, toolName: input.toolName, input: input.input }) }), { path: "sample.txt" }, false],
  ] as const;
  for (const [pipeline, input, hasUI = true] of cases) {
    let executions = 0;
    const original = { ...originalTool([], []), name: "write", execute: async () => { executions++; return { content: [] }; } } as any;
    const wrapped = createSecurityWrappedTool(original, { pipeline });
    const result = await wrapped.execute("call-fail-closed", { ...input, content: "new" }, undefined, undefined, context(async () => true, hasUI));
    assert.equal(result.isError, true);
    assert.equal(executions, 0);
  }
});

test("final identifier or argument mismatch fails closed before the wrapped executor", async () => {
  for (const finalAction of [
    (input: any) => ({ toolCallId: "different-call", toolName: input.toolName, input: input.input }),
    (input: any) => ({ toolCallId: input.toolCallId, toolName: input.toolName, input: { path: "changed.txt" } }),
  ]) {
    let executions = 0;
    const original = { ...originalTool([], []), name: "read", execute: async () => { executions++; return { content: [] }; } } as any;
    const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(async () => true, true, finalAction) });
    const result = await wrapped.execute("call-mismatch", { path: "sample.txt" }, undefined, undefined, context());
    assert.equal(result.isError, true);
    assert.equal(executions, 0);
  }
});

test("override does not invoke the original executor for rejection", async () => {
  let executions = 0;
  const pipeline = {
    preflight: async () => ({ admission: "ask-rejected", finalActionVerified: false, decision: { explanation: "denied", reasonCode: "APPROVAL_REJECTED" } }),
  } as any;
  const wrapped = createSecurityWrappedTool({
    ...originalTool([], []),
    execute: async () => { executions++; return { content: [{ type: "text", text: "should not run" }] }; },
  } as any, { pipeline });
  const result = await wrapped.execute("call-rejected", { path: "x.txt" }, undefined, undefined, context());
  assert.equal(executions, 0);
  assert.equal(result.isError, true);
});

test("override unexpected exceptions use a sanitized audit reason", async () => {
  const reasons: string[] = [];
  const sensitiveMessage = "provider credential=top-secret token=secret-value";
  const pipeline = {
    preflight: async () => { throw new Error(sensitiveMessage); },
    recordUnexpected: async (_input: unknown, reason: string) => { reasons.push(reason); },
  } as any;
  const wrapped = createSecurityWrappedTool(originalTool([], []), { pipeline });
  const result = await wrapped.execute("call-unexpected", { path: "x.txt" }, undefined, undefined, context());
  assert.equal(result.isError, true);
  assert.deepEqual(reasons, ["Unexpected security-layer exception."]);
  assert.equal(reasons.join(" ").includes("top-secret"), false);
});
