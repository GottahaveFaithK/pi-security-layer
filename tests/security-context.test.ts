import test from "node:test";
import assert from "node:assert/strict";
import { MissingObjectiveError, SecurityContext } from "../src/security/context.js";

const call = (name: string) => ({ nested: { name }, values: [1, { enabled: true }] });

test("preserves objective, outcomes, and FIFO eviction", () => {
  const context = new SecurityContext("investigate", 2);
  context.recordCall("one", { n: 1 }, "ok");
  context.recordCall("two", {}, null);
  context.recordCall("three", {}, { status: "done" });
  const snapshot = context.snapshot();
  assert.equal(snapshot.objective, "investigate");
  assert.deepEqual(snapshot.previousCalls.map((item) => item.toolName), ["two", "three"]);
  assert.deepEqual(snapshot.previousCalls[1]?.outcome, { status: "done" });
});

test("retains only bounded execution history across task transitions", () => {
  const context = new SecurityContext("first task", 2);
  context.recordCall("read-first", { path: "one.txt" }, { text: "first result" });
  context.transitionTask("second-task", "second task context");
  context.recordCall("read-second", { path: "two.txt" }, { text: "second result" });
  context.recordCall("build", { command: "npm run build" }, { exitCode: 0 });
  assert.deepEqual(context.snapshot().previousCalls.map((item) => item.toolName), ["read-second", "build"]);
  assert.equal(context.snapshot().objective, "second task context");
});

test("uses the default bound of eight", () => {
  const context = new SecurityContext("objective");
  for (let index = 0; index < 9; index += 1) context.recordCall(String(index), index);
  assert.deepEqual(context.snapshot().previousCalls.map((item) => item.toolName), ["1", "2", "3", "4", "5", "6", "7", "8"]);
});

test("supports custom bounds and rejects invalid bounds", () => {
  assert.equal(new SecurityContext("objective", 1).historyLimit, 1);
  assert.throws(() => new SecurityContext("objective", 0), RangeError);
  assert.throws(() => new SecurityContext("objective", -1), RangeError);
  assert.throws(() => new SecurityContext("objective", 1.5), RangeError);
  assert.throws(() => new SecurityContext("objective", 9), RangeError);
  assert.throws(() => new SecurityContext("objective", Number.MAX_SAFE_INTEGER), RangeError);
});

test("snapshots and requests deeply copy nested arguments and outcomes", () => {
  const context = new SecurityContext("objective");
  context.recordCall("read", call("original"), { result: { ok: true } });
  const snapshot = context.snapshot();
  (snapshot.previousCalls[0]?.arguments as { nested: { name: string } }).nested.name = "changed";
  (snapshot.previousCalls[0]?.outcome as { result: { ok: boolean } }).result.ok = false;
  const request = context.buildEvaluationRequest({ toolName: "write", arguments: call("proposed") });
  (request.proposedArguments as { nested: { name: string } }).nested.name = "changed";
  assert.equal((context.snapshot().previousCalls[0]?.arguments as { nested: { name: string } }).nested.name, "original");
  assert.deepEqual(context.snapshot().previousCalls[0]?.outcome, { result: { ok: true } });
});

test("requests contain only bounded observable calls and the objective", () => {
  const context = new SecurityContext("objective", 2);
  context.recordCall("one", null);
  context.recordCall("two", { x: 1 }, { status: "ok" });
  const request = context.buildEvaluationRequest({ toolName: "three", arguments: { y: 2 } });
  assert.equal(request.objective, "objective");
  assert.equal(request.proposedToolName, "three");
  assert.deepEqual(request.previousCalls?.map((item) => item.toolName), ["one", "two"]);
});

test("normalizes a constructor objective", () => {
  assert.equal(new SecurityContext("  objective  ").snapshot().objective, "objective");
});

test("recovers an unavailable objective once and preserves it", () => {
  const context = new SecurityContext();
  assert.equal(context.setObjectiveIfUnavailable("  Inspect sample.txt  "), true);
  assert.equal(context.snapshot().objective, "Inspect sample.txt");
  assert.equal(context.setObjectiveIfUnavailable("Stale later objective"), false);
  assert.equal(context.snapshot().objective, "Inspect sample.txt");
});

test("rejects empty objective recovery candidates", () => {
  const context = new SecurityContext();
  assert.equal(context.setObjectiveIfUnavailable("   "), false);
  assert.equal(context.snapshot().objective, null);
});

test("keeps instruction association separate from authorization and preserves constraints", () => {
  const context = new SecurityContext("objective");
  context.setInstructionContext("Edit the project", "context-1", 1, ["Do not modify generated files"]);
  const snapshot = context.snapshot();
  assert.equal(snapshot.currentInstruction, "Edit the project");
  assert.deepEqual(snapshot.constraints, ["Do not modify generated files"]);
  assert.deepEqual(context.buildEvaluationRequest({ toolName: "bash", arguments: { command: "npm test" } }).effectiveConstraints, ["Do not modify generated files"]);
  assert.equal(snapshot.authorization, "unknown");
});

test("rejects requests without an objective", () => {
  assert.equal(new SecurityContext().snapshot().objective, null);
  assert.throws(() => new SecurityContext().buildEvaluationRequest({ toolName: "read", arguments: null }), MissingObjectiveError);
  assert.throws(() => new SecurityContext("   ").buildEvaluationRequest({ toolName: "read", arguments: null }), MissingObjectiveError);
});
