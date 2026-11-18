import test from "node:test";
import assert from "node:assert/strict";
import { requestApproval, type ApprovalAction } from "../src/security/approval.js";

function action(finalAction: ApprovalAction["finalAction"] = async () => ({
  sessionId: "session-1",
  toolCallId: "call-1",
  toolName: "read",
  cwd: "C:/project",
  input: { path: "src/example.ts" },
})): ApprovalAction {
  return {
    sessionId: "session-1",
    taskId: "task-1",
    toolCallId: "call-1",
    toolName: "read",
    cwd: "C:/project",
    input: { path: "src/example.ts" },
    explanation: "Read the requested project file.",
    impact: "low",
    finalAction,
  };
}

test("requestApproval rejects unknown approval modes without executing the action", async () => {
  let finalActionCalls = 0;
  const result = await requestApproval(action(async () => {
    finalActionCalls += 1;
    return {
      sessionId: "session-1",
      toolCallId: "call-1",
      toolName: "read",
      cwd: "C:/project",
      input: { path: "src/example.ts" },
    };
  }), true, async () => ({ mode: "unexpected-value" }));

  assert.deepEqual(result, { result: "rejected" });
  assert.equal(finalActionCalls, 0);
});

test("requestApproval rejects null and non-object approval results", async () => {
  for (const choice of [null, "Approve once", 42, { mode: "approve" }, {}]) {
    const result = await requestApproval(action(), true, async () => choice);
    assert.deepEqual(result, { result: "rejected" }, `choice: ${JSON.stringify(choice)}`);
  }
});

test("requestApproval rejects approval callback failures", async () => {
  const result = await requestApproval(action(), true, async () => {
    throw new Error("approval UI unavailable");
  });

  assert.deepEqual(result, { result: "rejected" });
});

test("requestApproval accepts only the defined approval modes", async () => {
  for (const mode of ["once", "scope"] as const) {
    const result = await requestApproval(action(), true, async () => ({ mode }));
    assert.deepEqual(result, { result: "approved", mode });
  }

  const denied = await requestApproval(action(), true, async () => ({ mode: "deny" }));
  assert.deepEqual(denied, { result: "rejected" });
});
