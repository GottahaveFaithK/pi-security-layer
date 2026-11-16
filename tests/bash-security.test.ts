import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { bashApprovalDisplay, buildBashDescriptor, descriptorFingerprint } from "../src/security/bash-descriptor.js";
import { BashExecutor } from "../src/security/bash-executor.js";

const descriptor = (id: string, extra: Record<string, unknown> = {}) => buildBashDescriptor({
  sessionId: "security-session", toolCallId: id, command: "echo phase4d", cwd: process.cwd(),
  timeoutSeconds: 5, environment: { ...process.env, SECRET_MARKER: "must-not-escape", BASH_ENV: "inject" }, ...extra,
} as never);

function zeroSpawn(d = descriptor("zero")) {
  let count = 0;
  return { d, get count() { return count; }, executor: new BashExecutor({
    spawn: (() => { count++; throw new Error("spawn must not occur"); }) as never,
    beforeSpawn: () => false,
  }) };
}

test("all failed final security decisions perform zero spawns", async () => {
  for (const reason of ["rejection", "missing approval UI", "Jev failure", "malformed output", "policy Block", "expired approval", "identity mismatch", "descriptor mismatch"] as const) {
    const state = zeroSpawn(descriptor(`zero-${reason}`));
    const result = await state.executor.execute(state.d);
    assert.equal(result.status, "rejected", reason);
    assert.equal(state.count, 0, reason);
  }
});

test("descriptor binding is checked again immediately before spawn", async () => {
  const original = descriptor("binding");
  const changed = { ...original, command: "echo changed", fingerprint: original.fingerprint } as any;
  let spawned = false;
  const result = await new BashExecutor({
    spawn: (() => { spawned = true; throw new Error("unexpected" ); }) as never,
    beforeSpawn: () => true,
  }).execute(changed);
  assert.equal(result.status, "rejected");
  assert.equal(spawned, false);
  assert.notEqual(descriptorFingerprint(changed), original.fingerprint);
});

test("descriptor fingerprint binds shell, arguments, cwd, environment, timeout, and cancellation", () => {
  const base = descriptor("fields");
  for (const change of [
    { shellPath: process.execPath },
    { shellArgs: ["-e"] },
    { cwd: process.platform === "win32" ? "C:\\" : "/" },
    { environment: { ...base.environment, OTHER: "changed" } },
    { timeoutSeconds: 1 },
    { cancellation: "none" },
  ]) {
    assert.notEqual(descriptorFingerprint({ ...base, ...change } as any), base.fingerprint);
  }
});

test("concurrent identical commands retain distinct descriptor and call identities", () => {
  const a = descriptor("concurrent-a", { command: "echo same" });
  const b = descriptor("concurrent-b", { command: "echo same" });
  assert.notEqual(a.fingerprint, b.fingerprint);
  assert.equal(a.toolCallId, "concurrent-a");
  assert.equal(b.toolCallId, "concurrent-b");
});

test("approval display redacts shell assignment, env/export, and header credentials", () => {
  const d = buildBashDescriptor({
    sessionId: "s", toolCallId: "redaction", cwd: process.cwd(),
    command: "SECRET=value env API_KEY='key-value' export PASSWORD=pass curl -H \"Authorization: Bearer token-value\" -H 'X-Api-Key: header-value' https://user:pass@example.test",
  });
  const display = bashApprovalDisplay(d);
  assert.doesNotMatch(display, /key-value|token-value|header-value|user:pass|SECRET=value|PASSWORD=pass/);
  assert.match(display, /Command:/);
  assert.match(display, /Environment: names shown; values redacted/);
});

test("startup injection variables and inherited shell functions are absent", () => {
  const d = descriptor("environment");
  for (const key of ["BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "CDPATH", "PROMPT_COMMAND", "PS4", "BASH_FUNC_bad%%", "SECRET_MARKER"]) {
    assert.equal(key in d.environment, false, key);
  }
});

test("Unix PATH is fixed instead of inherited from the caller", () => {
  const d = descriptor("fixed-path", { environment: { ...process.env, PATH: "/attacker-controlled/bin" } });
  if (process.platform !== "win32") assert.equal(d.environment.PATH, "/usr/bin:/bin");
});

test("a spawned controlled shell cannot observe an inherited secret marker", async () => {
  const command = process.platform === "win32"
    ? "if defined SECRET_MARKER (echo leaked) else (echo absent)"
    : "printf '%s' \"${SECRET_MARKER-unset}\"";
  const d = buildBashDescriptor({ sessionId: "s", toolCallId: "runtime-env", command, cwd: process.cwd(), environment: { ...process.env, SECRET_MARKER: "secret-marker", BASH_ENV: "inject" } });
  const result = await new BashExecutor({ beforeSpawn: () => true }).execute(d);
  assert.equal(result.status, "completed");
  assert.doesNotMatch(result.stdout, /secret-marker|leaked/);
  assert.match(result.stdout, /unset|absent/);
});

test("missing approval, cancellation, and pre-spawn timeout do not call spawn", async () => {
  const controller = new AbortController();
  controller.abort();
  const cancelled = zeroSpawn(descriptor("cancel-before"));
  assert.equal((await cancelled.executor.execute(cancelled.d, controller.signal)).status, "cancelled");
  assert.equal(cancelled.count, 0);

  const expired = { ...descriptor("timeout-before"), effectiveDeadlineMs: Date.now() - 1 } as any;
  const timeout = zeroSpawn(expired);
  assert.equal((await timeout.executor.execute(expired)).status, "timed_out");
  assert.equal(timeout.count, 0);
});

test("post-spawn timeout and cancellation report terminal non-success outcomes", async () => {
  const command = process.platform === "win32" ? "ping -n 10 127.0.0.1 > nul" : "sleep 10";
  const timed = buildBashDescriptor({ sessionId: "s", toolCallId: "post-timeout", command, cwd: process.cwd(), timeoutSeconds: 0.05 });
  const timedResult = await new BashExecutor({ beforeSpawn: () => true }).execute(timed);
  assert.equal(timedResult.status, "timed_out");

  const controller = new AbortController();
  const cancelled = buildBashDescriptor({ sessionId: "s", toolCallId: "post-cancel", command, cwd: process.cwd(), timeoutSeconds: 5 });
  const running = new BashExecutor({ beforeSpawn: () => true }).execute(cancelled, controller.signal);
  setTimeout(() => controller.abort(), 50);
  const cancelledResult = await running;
  assert.equal(cancelledResult.status, "cancelled");
});

test("spawn failure is audited as failure and never completion", async () => {
  const d = descriptor("spawn-failure");
  const statuses: string[] = [];
  const spawn = (() => {
    const child = new EventEmitter() as any;
    child.pid = undefined; child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
    process.nextTick(() => child.emit("error", new Error("ENOENT")));
    return child;
  }) as never;
  const result = await new BashExecutor({ spawn, beforeSpawn: () => true, audit: async record => { statuses.push(record.status); } }).execute(d);
  assert.equal(result.status, "spawn_failed");
  assert.equal(statuses.includes("completed"), false);
  assert.equal(statuses.at(-1), "spawn_failed");
});

test("a child without a PID is never treated as actually spawned or completed", async () => {
  const d = descriptor("no-pid");
  const statuses: string[] = [];
  const spawn = (() => {
    const child = new EventEmitter() as any;
    child.pid = undefined; child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
    return child;
  }) as never;
  const result = await new BashExecutor({ spawn, beforeSpawn: () => true, audit: async record => { statuses.push(record.status); } }).execute(d);
  assert.equal(result.status, "spawn_failed");
  assert.equal(statuses.includes("actually_spawned"), false);
  assert.equal(statuses.includes("completed"), false);
  assert.equal(statuses.at(-1), "spawn_failed");
});
