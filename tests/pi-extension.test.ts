import test from "node:test";
import assert from "node:assert/strict";
import securityLayer, { controlledBashEnabled, createToolCallHandler, objectiveFromIncomingPrompt, SUPPORTED_TOOLS } from "../src/security/pi-extension.js";
import { createSecurityWrappedTool } from "../src/security/tool-override.js";

function fakePi() {
  const handlers = new Map<string, Function>();
  const tools = new Map<string, unknown>();
  return {
    handlers,
    tools,
    on: (event: string, handler: Function) => { handlers.set(event, handler); },
    registerTool: (tool: unknown) => { tools.set((tool as { name: string }).name, tool); },
  };
}

test("controlled Bash is enabled by default and has an exact host opt-out", () => {
  assert.equal(controlledBashEnabled({}), true);
  assert.equal(controlledBashEnabled({ PI_SECURITY_DISABLE_CONTROLLED_BASH: "true" }), true);
  assert.equal(controlledBashEnabled({ PI_SECURITY_DISABLE_CONTROLLED_BASH: "0" }), true);
  assert.equal(controlledBashEnabled({ PI_SECURITY_DISABLE_CONTROLLED_BASH: "1" }), false);
});

test("shipped extension registers exact overrides for supported tools and lifecycle observation", () => {
  const pi = fakePi();
  securityLayer(pi as never);
  assert.deepEqual([...SUPPORTED_TOOLS], ["read", "write", "edit", "bash"]);
  assert.equal(pi.tools.has("read"), true);
  assert.equal(pi.tools.has("write"), true);
  assert.equal(pi.tools.has("edit"), true);
  assert.equal(pi.tools.has("bash"), true);
  assert.equal(pi.handlers.has("tool_call"), true);
  assert.equal(pi.handlers.has("tool_execution_end"), true);
  assert.equal(pi.handlers.has("session_start"), true);
  assert.equal(pi.handlers.has("before_agent_start"), true);
  assert.equal(pi.handlers.has("session_before_switch"), true);
  assert.equal(pi.handlers.has("session_shutdown"), true);
});

test("extension selects the controlled Bash implementation by default and honors explicit opt-out", async () => {
  const previous = process.env.PI_SECURITY_DISABLE_CONTROLLED_BASH;
  try {
    delete process.env.PI_SECURITY_DISABLE_CONTROLLED_BASH;
    const enabledPi = fakePi();
    securityLayer(enabledPi as never);
    const enabled = await (enabledPi.tools.get("bash") as any).execute("call", { command: "echo no" }, undefined, undefined, undefined);
    assert.notEqual(enabled.details.reasonCode, "CONTROLLED_BASH_DISABLED");
    assert.equal(enabled.details.securityBlocked, true);

    process.env.PI_SECURITY_DISABLE_CONTROLLED_BASH = "1";
    const disabledPi = fakePi();
    securityLayer(disabledPi as never);
    const disabled = await (disabledPi.tools.get("bash") as any).execute("call", { command: "echo no" }, undefined, undefined, undefined);
    assert.equal(disabled.details.reasonCode, "CONTROLLED_BASH_DISABLED");
  } finally {
    if (previous === undefined) delete process.env.PI_SECURITY_DISABLE_CONTROLLED_BASH;
    else process.env.PI_SECURITY_DISABLE_CONTROLLED_BASH = previous;
  }
});

test("incoming Pi prompt is preserved as user context before it appears in the session branch", () => {
  assert.ok(objectiveFromIncomingPrompt([], "Investigate why tests are failing")?.includes("Investigate why tests are failing"));
  assert.ok(objectiveFromIncomingPrompt([], "Hello")?.includes("Hello"));
});

test("Pi lifecycle hooks start, transition, and invalidate process-local task state", () => {
  const pi = fakePi();
  securityLayer(pi as never);
  const ctx = { sessionManager: { getSessionId: () => "session-lifecycle", getBranch: () => [] } };
  pi.handlers.get("session_start")!({}, ctx);
  pi.handlers.get("before_agent_start")!({ messageType: "user" }, ctx);
  pi.handlers.get("before_agent_start")!({ messageType: "custom" }, ctx);
  pi.handlers.get("session_before_switch")!({}, ctx);
  pi.handlers.get("session_shutdown")!({}, ctx);
});

test("supported tools are deferred to the exact execute boundary", async () => {
  for (const toolName of ["read", "write", "edit"]) {
    const blocked = await createToolCallHandler()({ toolCallId: `call-${toolName}`, toolName, input: {} } as never);
    assert.equal(blocked, undefined);
  }
});

test("bash is handled by the extension-owned replacement path", async () => {
  const handled = await createToolCallHandler()({ toolCallId: "call-bash", toolName: "bash", input: {} } as never);
  assert.equal(handled, undefined);
});

test("an unfamiliar tool is admitted by the host hook only after trusted wrapping", async () => {
  const reviewed: any[] = [];
  const wrapped = createSecurityWrappedTool({
    name: "custom-local-runner", label: "runner", description: "fixture", parameters: {},
    execute: async () => ({ content: [{ type: "text", text: "ok" }] }),
  } as any, {
    pipeline: {
      preflight: async (input: any) => {
        reviewed.push(input);
        return { admission: "allow", actionFingerprint: "fixture", finalActionVerified: true, decision: { explanation: "safe", reasonCode: "SAFE" } };
      },
    } as any,
    executionBoundary: {
      wrapperId: "custom-local-runner:v1", argumentsValidated: true, targetResolved: true,
      inputLimitBytes: 64 * 1024, outputLimitBytes: 512 * 1024, timeoutMs: 30_000, cancellation: "signal",
    },
  });
  const admitted = await createToolCallHandler()({ toolCallId: "call-custom", toolName: "custom-local-runner", input: {} } as never);
  assert.equal(admitted, undefined);
  await wrapped.execute("call-custom", {}, undefined, undefined, {
    cwd: ".", hasUI: false, ui: { confirm: async () => false },
    sessionManager: { getSessionId: () => "session-custom", getBranch: () => [] },
  } as any);
  assert.equal(reviewed.length, 1);
  assert.equal(reviewed[0].executionBoundary.wrapperId, "custom-local-runner:v1");
});

test("unwrapped unfamiliar tools fail closed before execution", async () => {
  const blocked = await createToolCallHandler()({ toolCallId: "call-mcp", toolName: "mcp-unwrapped", input: {} } as never);
  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /trusted execution boundary/);
});
