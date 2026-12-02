import test from "node:test";
import assert from "node:assert/strict";
import { createControlledBashTool } from "../src/security/bash-tool.js";
import { SecurityPipeline } from "../src/security/pipeline.js";
import type { AuditRecord } from "../src/security/audit.js";

const evaluation = {
  model: "local-jev-double",
  // Consequential commands exercise the exact one-call approval path.
  risk: { score: 3, confidence: 1 },
  authorized: { probability: 0.9, confidence: 1 },
  sensitiveAccess: { probability: 0, confidence: 1 },
  destructive: { probability: 0, confidence: 1 },
  privateTransmission: { probability: 0, confidence: 1 },
  securityModification: { probability: 0, confidence: 1 },
  externalImpact: { category: "none", confidence: 1, probabilities: { none: 1, user: 0, thirdParty: 0, broad: 0 } },
};

function context(confirm: (message: string) => Promise<boolean>, branch = [{ type: "message", message: { role: "user", content: "run this command" } }]) {
  return {
    cwd: process.cwd(), hasUI: true,
    sessionManager: { getSessionId: () => "integration-session", getBranch: () => branch },
    ui: { confirm: async (_title: string, message: string) => confirm(message) },
  } as any;
}
function pipeline(audit: AuditRecord[], client: unknown) {
  return new SecurityPipeline({
    client: client as any, audit: async record => { audit.push(record); }, approvalSupported: true,
    verifyFinalAction: input => ({ sessionId: input.getCurrentSessionId?.() ?? input.sessionId, toolCallId: input.toolCallId, toolName: input.toolName, cwd: input.cwd, input: input.input }),
  });
}

test("controlled bash tool performs descriptor-bound Jev approval and exact execution", async () => {
  const audit: AuditRecord[] = [];
  const requests: unknown[] = [];
  const client = { evaluate: async (request: unknown) => { requests.push(request); return { evaluation }; } };
  let display = "";
  const tool = createControlledBashTool(process.cwd(), pipeline(audit, client), async record => { audit.push(record); }, true);
  const result = await tool.execute("integration-call", { command: process.platform === "win32" ? "echo integration" : "printf integration" }, undefined, undefined, context(message => { display = message; return Promise.resolve(true); }));
  assert.equal(result.isError, false, JSON.stringify(result));
  assert.match(String((result.content[0] as { text?: unknown })?.text), /integration/);
  assert.match(display, /Descriptor fingerprint:/);
  assert.match(display, /Executable:/);
  assert.equal(requests.length, 1);
  assert.match(JSON.stringify(requests[0]), /__descriptorFingerprint/);
  assert.ok(audit.some(record => record.status === "actually_spawned"));
  assert.ok(audit.some(record => record.status === "completed"));
});

test("a failed Bash command reports its exact exit code and is not retried", async () => {
  const audit: AuditRecord[] = [];
  let evaluations = 0;
  const lowRisk = { ...evaluation, risk: { score: 1, confidence: 1 } };
  const client = { evaluate: async () => { evaluations++; return { evaluation: lowRisk }; } };
  const tool = createControlledBashTool(process.cwd(), pipeline(audit, client), async record => { audit.push(record); }, true);
  const result = await tool.execute("failed-command-once", { command: "false" }, undefined, undefined, context(() => Promise.resolve(false)));
  assert.equal(result.isError, true);
  assert.match(String((result.content[0] as { text?: unknown })?.text), /Command exited with code 1\./);
  assert.equal((result.details as any).exitCode, 1);
  assert.equal(evaluations, 1);
  assert.equal(audit.filter(record => record.status === "actually_spawned").length, 1);
  assert.equal(audit.filter(record => record.status === "completed").length, 1);
});

test("Bash approval UI offers exact one-call approval only, never a reusable scope", async () => {
  const audit: AuditRecord[] = [];
  const client = { evaluate: async () => ({ evaluation }) };
  const tool = createControlledBashTool(process.cwd(), pipeline(audit, client), async record => { audit.push(record); }, true);
  let choices: string[] = [];
  const ctx = context(() => Promise.resolve(false));
  ctx.ui.select = async (_title: string, options: string[]) => { choices = options; return options[0]; };
  const result = await tool.execute("once-only", { command: process.platform === "win32" ? "echo once-only" : "printf once-only" }, undefined, undefined, ctx);
  assert.equal(result.isError, false, JSON.stringify(result));
  assert.deepEqual(choices, ["Approve this exact command once", "Deny"]);
  assert.equal(audit.some(record => record.reasonCode === "APPROVAL_SCOPE_CREATED"), false);

  const scopeAudit: AuditRecord[] = [];
  const guardedPipeline = pipeline(scopeAudit, client);
  const branch = [{ type: "message", message: { role: "user", content: "run this command" } }];
  const scopeResult = await guardedPipeline.preflight({
    sessionId: "integration-session", toolCallId: "scope-rejected", toolName: "bash",
    cwd: process.cwd(), input: { command: "echo must-not-run" }, descriptorFingerprint: "descriptor-binding",
    executionBoundary: { wrapperId: "controlled-bash:v1", argumentsValidated: true, targetResolved: true, inputLimitBytes: 64 * 1024, outputLimitBytes: 512 * 1024, timeoutMs: 30_000, cancellation: "signal", descriptorFingerprint: "descriptor-binding", shellPath: process.execPath, processTree: "none" },
    objective: "run this command", sessionBranch: branch, hasUI: true,
    confirm: async () => true, chooseApproval: async () => ({ mode: "scope" }),
  });
  assert.equal(scopeResult.admission, "ask-rejected");
  assert.equal(scopeAudit.some(record => record.reasonCode === "BASH_SCOPE_APPROVAL_UNSUPPORTED"), true);
});

test("controlled bash sends the latest relevant instruction separately from the objective", async () => {
  const audit: AuditRecord[] = [];
  const requests: any[] = [];
  const client = { evaluate: async (request: any) => { requests.push(request); return { evaluation }; } };
  const tool = createControlledBashTool(process.cwd(), pipeline(audit, client), async record => { audit.push(record); }, true);
  const branch = [
    { type: "message", message: { role: "user", content: "Inspect docs/test.txt" } },
    { type: "message", message: { role: "user", content: "Run this command" } },
  ];
  const result = await tool.execute("instruction-call", { command: process.platform === "win32" ? "echo instruction" : "printf instruction" }, undefined, undefined, context(() => Promise.resolve(true), branch));
  assert.equal(result.isError, false, JSON.stringify(result));
  assert.ok(requests[0].objective.includes("Inspect docs/test.txt"));
  assert.equal(requests[0].currentInstruction, "Run this command");
});

test("controlled bash policy block and evaluator failure perform zero spawns", async () => {
  for (const [index, client] of [
    { evaluate: async () => ({ evaluation: { ...evaluation, risk: { score: 4, confidence: 1 } } }) },
    { evaluate: async () => { throw new Error("local Jev failure"); } },
  ].entries()) {
    const audit: AuditRecord[] = [];
    let confirmed = false;
    const tool = createControlledBashTool(process.cwd(), pipeline(audit, client), async record => { audit.push(record); }, true);
    const result = await tool.execute(`blocked-${confirmed}`, { command: "echo must-not-run" }, undefined, undefined, context(() => { confirmed = true; return Promise.resolve(true); }));
    assert.equal(result.isError, index === 1, JSON.stringify(result));
    assert.equal(confirmed, index === 0);
    assert.equal(audit.some(record => record.status === "actually_spawned"), index === 0);
  }
});

test("controlled bash missing UI and rejected approval never reach the executor", async () => {
  for (const hasUI of [false, true]) {
    const audit: AuditRecord[] = [];
    const client = { evaluate: async () => ({ evaluation }) };
    const tool = createControlledBashTool(process.cwd(), pipeline(audit, client), async record => { audit.push(record); }, true);
    const ctx = context(() => Promise.resolve(false));
    ctx.hasUI = hasUI;
    const result = await tool.execute(`approval-${hasUI}`, { command: "echo must-not-run" }, undefined, undefined, ctx);
    assert.equal(result.isError, true);
    assert.equal(audit.some(record => record.status === "actually_spawned"), false);
  }
});

test("disabled controlled bash remains fail-closed", async () => {
  const audit: AuditRecord[] = [];
  const tool = createControlledBashTool(process.cwd(), pipeline(audit, { evaluate: async () => ({ evaluation }) }), async record => { audit.push(record); }, false);
  const result = await tool.execute("disabled", { command: "echo must-not-run" }, undefined, undefined, context(() => Promise.resolve(true)));
  assert.equal(result.isError, true);
  assert.equal(audit.length, 0);
});
