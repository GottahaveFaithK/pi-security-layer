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
      getBranch: () => [
        { type: "message", message: { role: "user", content: "Inspect sample.txt and original.txt" } },
        { type: "message", message: { role: "user", content: "Write sample.txt and original.txt" } },
      ],
    },
  } as any;
}

function originalTool(executed: unknown[], ids: string[], name = "read", contexts: unknown[] = []) {
  return {
    name,
    label: "read",
    description: "fixture",
    parameters: {},
    execute: async (toolCallId: string, params: unknown, _signal: unknown, _onUpdate: unknown, executionContext: unknown) => {
      ids.push(toolCallId);
      executed.push(params);
      contexts.push(executionContext);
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
      const fingerprint = actionFingerprint({ sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, input: input.input });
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
    metadata: (input) => input.toolName === "read"
        ? { authorized: true, relevant: true, independentlySafe: true, externalImpact: "none" }
        : { authorized: true, relevant: true, independentlySafe: false, externalImpact: "none" },
    verifyFinalAction: finalAction ?? ((input) => ({ sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, input: input.input })),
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

test("wrapped tool preserves approval binding and rejects a mismatching target", async () => {
  let executions = 0;
  let prompts = 0;
  const pipeline = realPipeline(async () => true, true, undefined, 3);
  const original = { ...originalTool([], []), name: "write", execute: async () => { executions++; return { content: [{ type: "text", text: "ok" }] }; } } as any;
  const wrapped = createSecurityWrappedTool(original, { pipeline });
  const wrappedContext: any = context(async () => true);
  wrappedContext.ui.select = async () => { prompts++; return "Approve scope"; };
  await wrapped.execute("scope-wrapper-1", { path: "tests/tool-override.test.ts", content: "one" }, undefined, undefined, wrappedContext);
  assert.equal(executions, 1);
  assert.equal(prompts, 1);
  await wrapped.execute("scope-wrapper-2", { path: "tests/tool-override.test.ts", content: "two" }, undefined, undefined, wrappedContext);
  assert.equal(executions, 2);
  assert.ok(prompts >= 1);
  wrappedContext.ui.select = async () => { prompts++; return "Deny"; };
  const mismatch = await wrapped.execute("scope-wrapper-3", { path: "other.txt", content: "three" }, undefined, undefined, wrappedContext);
  assert.equal(mismatch.isError, true);
  assert.equal(executions, 2);
  assert.ok(prompts >= 1);
});

test("real pipeline Ask approval invokes the wrapped executor exactly once", async () => {
  let executions = 0;
  const original = { ...originalTool([], []), name: "write", execute: async () => { executions++; return { content: [{ type: "text", text: "ok" }] }; } } as any;
  const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(async () => true, true, undefined, 3) });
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
    const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(confirm, hasUI, undefined, 3) });
    const result = await wrapped.execute(`call-reject-${executions}`, { path: "sample.txt", content: "new" }, undefined, undefined, context(confirm, hasUI));
    assert.equal(result.isError, true);
    assert.equal(executions, 0);
  }
});

test("evaluator failure fails closed before the wrapped executor", async () => {
  const cases = [
    [new SecurityPipeline({ client: new JevClient({ send: async () => { throw new Error("service unavailable"); } }), audit: async () => undefined, approvalSupported: true, verifyFinalAction: (input) => ({ sessionId: input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, input: input.input }) }), { path: "sample.txt" }, false],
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

test("write and edit execute once with exact reviewed arguments", async () => {
  const fixtures = [
    ["write", { path: "sample.txt", content: "new" }],
    ["edit", { path: "sample.txt", edits: [{ oldText: "old", newText: "new" }] }],
  ] as const;
  for (const [name, input] of fixtures) {
    const executed: unknown[] = [];
    const original = originalTool(executed, [], name);
    const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(async () => true, true, undefined, 2) });
    const result = await wrapped.execute(`call-${name}`, input, undefined, undefined, context());
    assert.equal(executed.length, 1, `${name}: ${JSON.stringify(result)}`);
    assert.deepEqual(executed[0], input);
  }
});

test("approval snapshot prevents later parameter and cwd mutation", async () => {
  const executed: unknown[] = [];
  const contexts: any[] = [];
  const params = { path: "original.txt", content: "original" };
  const liveContext = context(async () => {
    liveContext.cwd = "redirected";
    params.content = "changed";
    return true;
  });
  const original = originalTool(executed, [], "write", contexts);
  const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(liveContext.ui.confirm, true, undefined, 3) });
  await wrapped.execute("call-snapshot", params, undefined, undefined, liveContext);
  params.content = "changed";
  assert.deepEqual(executed[0], { path: "original.txt", content: "original" }, "approval should execute the immutable snapshot");
  assert.equal(contexts[0].cwd, ".");
  assert.equal(liveContext.cwd, "redirected");
});

test("session mutation while approval is pending invalidates the approval", async () => {
  let executions = 0;
  let sessionId = "session-override";
  const liveContext = context(async () => {
    sessionId = "changed-session";
    return true;
  });
  liveContext.sessionManager.getSessionId = () => sessionId;
  const finalAction = (input: any) => ({
    sessionId: input.getCurrentSessionId?.() ?? input.sessionId,
    toolCallId: input.toolCallId,
    toolName: input.toolName,
    cwd: input.cwd,
    input: input.input,
  });
  const original = { ...originalTool([], []), name: "write", execute: async () => { executions++; return { content: [] }; } } as any;
  const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(liveContext.ui.confirm, true, finalAction, 3) });
  const result = await wrapped.execute("call-session-change", { path: "sample.txt", content: "new" }, undefined, undefined, liveContext);
  assert.equal(result.isError, true);
  assert.equal(executions, 0);
});

test("live branch mutation after approval blocks normal tool delegation", async () => {
  let executions = 0;
  let branch: any[] = [{ type: "message", message: { role: "user", content: "Write sample.txt" } }];
  const liveContext = context(async () => {
    branch = [...branch, { type: "message", message: { role: "user", content: "Do not write sample.txt" } }];
    return true;
  });
  liveContext.sessionManager.getBranch = () => branch;
  const original = { ...originalTool([], []), name: "write", execute: async () => { executions++; return { content: [] }; } } as any;
  const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(liveContext.ui.confirm, true, undefined, 3) });
  const result = await wrapped.execute("call-live-branch-change", { path: "sample.txt", content: "new" }, undefined, undefined, liveContext);
  assert.equal(result.isError, true);
  assert.equal(executions, 0);
});

test("context reversion does not revive a stale admission", async () => {
  let branch: any[] = [{ type: "message", message: { role: "user", content: "Write sample.txt" } }];
  const pipeline = realPipeline(async () => true, true, undefined, 3);
  const input: any = {
    sessionId: "reversion-session", toolCallId: "reversion-call", toolName: "write", input: { path: "sample.txt", content: "new" }, cwd: ".", objective: "Write sample.txt", sessionBranch: branch,
    hasUI: true, confirm: async () => true,
  };
  const result = await pipeline.preflight(input);
  assert.equal(result.admission, "ask-approved");
  const expected = result.actionFingerprint!;
  branch = [{ type: "message", message: { role: "user", content: "Do not write sample.txt" } }];
  assert.equal(pipeline.isAdmissionValid(input, expected, structuredClone(branch)), false);
  branch = [{ type: "message", message: { role: "user", content: "Write sample.txt" } }];
  assert.equal(pipeline.isAdmissionValid(input, expected, structuredClone(branch)), false);
});

test("missing session or cwd in final approval identity fails closed", async () => {
  for (const missing of ["sessionId", "cwd"] as const) {
    let executions = 0;
    const original = originalTool([], [], "write");
    original.execute = async () => { executions++; return { content: [] }; };
    const wrapped = createSecurityWrappedTool(original, { pipeline: realPipeline(async () => true, true, (input) => ({
      ...(missing === "sessionId" ? {} : { sessionId: input.sessionId }),
      ...(missing === "cwd" ? {} : { cwd: input.cwd }),
      toolCallId: input.toolCallId, toolName: input.toolName, input: input.input,
    }), 2) });
    const result = await wrapped.execute(`call-missing-${missing}`, { path: "sample.txt", content: "new" }, undefined, undefined, context());
    assert.equal(result.isError, true);
    assert.equal(executions, 0);
  }
});

test("override setup exceptions use the protected unexpected-failure path", async () => {
  let recorded = 0;
  const brokenContext = context();
  brokenContext.sessionManager.getSessionId = () => { throw new Error("session accessor failed"); };
  const pipeline = {
    preflight: async () => { throw new Error("should not reach preflight"); },
    recordUnexpected: async () => { recorded++; },
  } as any;
  const wrapped = createSecurityWrappedTool(originalTool([], []), { pipeline });
  const result = await wrapped.execute("call-setup-error", { path: "x.txt" }, undefined, undefined, brokenContext);
  assert.equal(result.isError, true);
  assert.equal(recorded, 1);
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
