import test from "node:test";
import assert from "node:assert/strict";
import securityLayer, { controlledBashTestingEnabled, createToolCallHandler, SUPPORTED_TOOLS } from "../src/security/pi-extension.js";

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

test("controlled Bash testing opt-in is exact and disabled by default", () => {
  assert.equal(controlledBashTestingEnabled({}), false);
  assert.equal(controlledBashTestingEnabled({ PI_SECURITY_ENABLE_CONTROLLED_BASH: "true" }), false);
  assert.equal(controlledBashTestingEnabled({ PI_SECURITY_ENABLE_CONTROLLED_BASH: "0" }), false);
  assert.equal(controlledBashTestingEnabled({ PI_SECURITY_ENABLE_CONTROLLED_BASH: "1" }), true);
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

test("extension opt-in selects only the controlled Bash implementation", async () => {
  const previous = process.env.PI_SECURITY_ENABLE_CONTROLLED_BASH;
  try {
    delete process.env.PI_SECURITY_ENABLE_CONTROLLED_BASH;
    const disabledPi = fakePi();
    securityLayer(disabledPi as never);
    const disabled = await (disabledPi.tools.get("bash") as any).execute("call", { command: "echo no" }, undefined, undefined, undefined);
    assert.equal(disabled.details.reasonCode, "BASH_RUNTIME_VALIDATION_INCOMPLETE");

    process.env.PI_SECURITY_ENABLE_CONTROLLED_BASH = "1";
    const enabledPi = fakePi();
    securityLayer(enabledPi as never);
    const enabled = await (enabledPi.tools.get("bash") as any).execute("call", { command: "echo no" }, undefined, undefined, undefined);
    assert.notEqual(enabled.details.reasonCode, "BASH_RUNTIME_VALIDATION_INCOMPLETE");
    assert.equal(enabled.details.securityBlocked, true);
  } finally {
    if (previous === undefined) delete process.env.PI_SECURITY_ENABLE_CONTROLLED_BASH;
    else process.env.PI_SECURITY_ENABLE_CONTROLLED_BASH = previous;
  }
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

test("unsupported tool paths are explicitly blocked before execution", async () => {
  const blocked = await createToolCallHandler()({ toolCallId: "call-mcp", toolName: "mcp", input: {} } as never);
  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /does not support/);
});
