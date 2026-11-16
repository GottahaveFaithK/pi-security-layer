import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { buildBashDescriptor } from "../src/security/bash-descriptor.js";
import { BashExecutor } from "../src/security/bash-executor.js";

test("executor performs zero spawns when the final admission check fails", async () => {
  const descriptor = buildBashDescriptor({ sessionId: "s", toolCallId: "c", command: "echo should-not-run", cwd: process.cwd() });
  let spawned = false;
  const result = await new BashExecutor({
    spawn: (() => { spawned = true; throw new Error("unexpected spawn"); }) as never,
    beforeSpawn: () => false,
  }).execute(descriptor);
  assert.equal(spawned, false);
  assert.equal(result.status, "rejected");
});

test("cancellation before spawn performs zero spawns", async () => {
  const descriptor = buildBashDescriptor({ sessionId: "s", toolCallId: "cancel", command: "echo never", cwd: process.cwd() });
  const controller = new AbortController();
  controller.abort();
  let spawned = false;
  const result = await new BashExecutor({ spawn: (() => { spawned = true; }) as never, beforeSpawn: () => { spawned = true; return true; } }).execute(descriptor, controller.signal);
  assert.equal(result.status, "cancelled");
  assert.equal(spawned, false);
});

test("delayed spawn audit is completed before the final check and cannot bypass cancellation", async () => {
  const descriptor = buildBashDescriptor({ sessionId: "s", toolCallId: "race", command: "echo never", cwd: process.cwd() });
  const controller = new AbortController();
  let releaseSpawnAudit!: () => void;
  let spawnAuditReached!: () => void;
  const reached = new Promise<void>(resolve => { spawnAuditReached = resolve; });
  const delayedAudit = async (record: { status: string }) => {
    if (record.status === "spawn_attempted") {
      spawnAuditReached();
      await new Promise<void>(resolve => { releaseSpawnAudit = resolve; });
    }
  };
  let spawned = false;
  const execution = new BashExecutor({
    audit: delayedAudit as never,
    spawn: (() => { spawned = true; throw new Error("unexpected spawn"); }) as never,
    beforeSpawn: () => !controller.signal.aborted,
  }).execute(descriptor, controller.signal);
  await reached;
  controller.abort();
  releaseSpawnAudit();
  const result = await execution;
  assert.equal(result.status, "cancelled");
  assert.equal(spawned, false);
});

test("asynchronous process creation errors are spawn_failed, not completed", async () => {
  const descriptor = buildBashDescriptor({ sessionId: "s", toolCallId: "error", command: "echo never", cwd: process.cwd() });
  const audit: string[] = [];
  const spawn = (() => {
    const child = new EventEmitter() as any;
    child.pid = undefined;
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    process.nextTick(() => child.emit("error", new Error("ENOENT")));
    return child;
  }) as never;
  const result = await new BashExecutor({ spawn, beforeSpawn: () => true, audit: async record => { audit.push(record.status); } }).execute(descriptor);
  assert.equal(result.status, "spawn_failed");
  assert.equal(audit.includes("completed"), false);
  assert.equal(audit.at(-1), "spawn_failed");
});

test("executor reports normal completion only after an admitted child closes", async () => {
  const command = process.platform === "win32" ? "echo phase4d" : "printf phase4d";
  const descriptor = buildBashDescriptor({ sessionId: "s", toolCallId: "c", command, cwd: process.cwd(), timeoutSeconds: 5 });
  const statuses: string[] = [];
  const result = await new BashExecutor({ beforeSpawn: () => true, audit: async record => { statuses.push(record.status); } }).execute(descriptor);
  assert.equal(result.status, "completed");
  assert.match(result.stdout, /phase4d/);
  assert.deepEqual(statuses.slice(0, 4), ["admitted", "spawn_attempted", "actually_spawned", "completed"]);
});
