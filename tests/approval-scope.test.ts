import test from "node:test";
import assert from "node:assert/strict";
import { createApprovalScope, matchApprovalScope, ApprovalScopeStore } from "../src/security/approval-scope.js";

test("approval scopes bind task/session, operations, targets, and exclusions", () => {
  const scope = createApprovalScope({ sessionId: "s1", taskId: "t1", operations: ["read", "edit"], targets: ["C:/project/src"], characteristics: ["bounded"], exclusions: [".env", "bash"], createdAt: 0, expiresAt: 1000 });
  assert.equal(matchApprovalScope(scope, { sessionId: "s1", taskId: "t1", operation: "edit", target: "c:/project/src/a.ts", characteristics: ["bounded"] }, 500).matches, true);
  assert.equal(matchApprovalScope(scope, { sessionId: "s1", taskId: "t2", operation: "edit", target: "c:/project/src/a.ts", characteristics: ["bounded"] }, 500).reason, "scope-task-session-mismatch");
  assert.equal(matchApprovalScope(scope, { sessionId: "s1", taskId: "t1", operation: "bash", target: "c:/project/src", characteristics: ["bounded"] }, 500).matches, false);
  assert.equal(matchApprovalScope(scope, { sessionId: "s1", taskId: "t1", operation: "edit", target: "c:/project/src/.env", characteristics: ["bounded"] }, 500).reason, "explicit-exclusion");
  assert.equal(matchApprovalScope(scope, { sessionId: "s1", taskId: "t1", operation: "edit", target: "c:/project/src/a.ts", characteristics: ["bounded"] }, 1000).reason, "scope-expired");
});

test("create-only scopes do not authorize a later overwrite", () => {
  const scope = createApprovalScope({ sessionId: "s1", taskId: "t1", operations: ["write"], targets: ["project/new.ts"], targetKinds: ["file"], characteristics: ["bounded", "create-only"], exclusions: [], createdAt: 0, expiresAt: 1000 });
  assert.equal(matchApprovalScope(scope, { sessionId: "s1", taskId: "t1", operation: "write", target: "project/new.ts", targetKind: "file", characteristics: ["bounded", "create-only"] }, 500).matches, true);
  assert.equal(matchApprovalScope(scope, { sessionId: "s1", taskId: "t1", operation: "write", target: "project/new.ts", targetKind: "file", characteristics: ["bounded", "overwrite"] }, 500).reason, "characteristic-not-approved");
});

test("mutation characteristics invalidate changed edit target state", () => {
  const scope = createApprovalScope({ sessionId: "s1", taskId: "t1", operations: ["edit"], targets: ["project/existing.ts"], targetKinds: ["file"], characteristics: ["bounded", "existing-target"], exclusions: [], createdAt: 0, expiresAt: 1000 });
  assert.equal(matchApprovalScope(scope, { sessionId: "s1", taskId: "t1", operation: "edit", target: "project/existing.ts", targetKind: "file", characteristics: ["bounded", "existing-target"] }, 500).matches, true);
  assert.equal(matchApprovalScope(scope, { sessionId: "s1", taskId: "t1", operation: "edit", target: "project/existing.ts", targetKind: "file", characteristics: ["bounded", "missing-target"] }, 500).reason, "characteristic-not-approved");
});

test("file targets match exactly while directory targets match descendants", () => {
  const file = createApprovalScope({ sessionId: "s1", taskId: "t1", operations: ["edit"], targets: ["project/src/example.ts"], targetKinds: ["file"], characteristics: [], exclusions: [], createdAt: 0, expiresAt: 1000 });
  assert.equal(matchApprovalScope(file, { sessionId: "s1", taskId: "t1", operation: "edit", target: "project/src/example.ts", targetKind: "file" }, 500).matches, true);
  assert.equal(matchApprovalScope(file, { sessionId: "s1", taskId: "t1", operation: "edit", target: "project/src/example.ts/child", targetKind: "file" }, 500).reason, "target-not-approved");
  const directory = createApprovalScope({ sessionId: "s1", taskId: "t1", operations: ["read"], targets: ["project/src"], targetKinds: ["directory"], characteristics: [], exclusions: [], createdAt: 0, expiresAt: 1000 });
  assert.equal(matchApprovalScope(directory, { sessionId: "s1", taskId: "t1", operation: "read", target: "project/src/example.ts", targetKind: "file" }, 500).matches, true);
});

test("scope store invalidates task-local approvals", () => {
  const store = new ApprovalScopeStore();
  const scope = createApprovalScope({ sessionId: "s1", taskId: "t1", operations: ["read"], targets: ["project"], characteristics: [], exclusions: [], createdAt: 0, expiresAt: Date.now() + 10000 });
  store.add(scope);
  assert.equal(store.match(scope.id, { sessionId: "s1", taskId: "t1", operation: "read", target: "project/a" }).matches, true);
  store.invalidateTask("s1");
  assert.equal(store.match(scope.id, { sessionId: "s1", taskId: "t1", operation: "read", target: "project/a" }).matches, false);
});
