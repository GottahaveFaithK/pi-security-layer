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

test("shipped extension registers the exact read override and lifecycle observation", () => {
  const pi = fakePi();
  securityLayer(pi as never);
  assert.deepEqual([...SUPPORTED_TOOLS], ["read"]);
  assert.equal(pi.tools.has("read"), true);
  assert.equal(pi.handlers.has("tool_call"), true);
  assert.equal(pi.handlers.has("tool_execution_end"), true);
});

test("supported read tool_call is deferred to the exact execute boundary", async () => {
  const blocked = await createToolCallHandler()({ toolCallId: "call-read", toolName: "read", input: {} } as never);
  assert.equal(blocked, undefined);
});

test("unsupported tool paths are explicitly blocked before execution", async () => {
  const blocked = await createToolCallHandler()({ toolCallId: "call-bash", toolName: "bash", input: { command: "echo unsafe" } } as never);
  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /does not support/);
});
