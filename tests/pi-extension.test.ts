import test from "node:test";
import assert from "node:assert/strict";
import securityLayer, { createToolCallHandler, SUPPORTED_TOOLS } from "../.pi/extensions/security-layer.js";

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

test("shipped extension registers exact overrides for supported tools and lifecycle observation", () => {
  const pi = fakePi();
  securityLayer(pi as never);
  assert.deepEqual([...SUPPORTED_TOOLS], ["read", "write", "edit"]);
  assert.equal(pi.tools.has("read"), true);
  assert.equal(pi.tools.has("write"), true);
  assert.equal(pi.tools.has("edit"), true);
  assert.equal(pi.tools.has("bash"), false);
  assert.equal(pi.handlers.has("tool_call"), true);
  assert.equal(pi.handlers.has("tool_execution_end"), true);
});

test("supported tools are deferred to the exact execute boundary", async () => {
  for (const toolName of ["read", "write", "edit"]) {
    const blocked = await createToolCallHandler()({ toolCallId: `call-${toolName}`, toolName, input: {} } as never);
    assert.equal(blocked, undefined);
  }
});

test("bash remains explicitly unsupported because its effective shell environment is dynamic", async () => {
  const blocked = await createToolCallHandler()({ toolCallId: "call-bash", toolName: "bash", input: {} } as never);
  assert.equal(blocked?.block, true);
});

test("unsupported tool paths are explicitly blocked before execution", async () => {
  const blocked = await createToolCallHandler()({ toolCallId: "call-mcp", toolName: "mcp", input: {} } as never);
  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /does not support/);
});
