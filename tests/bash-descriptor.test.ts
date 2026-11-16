import test from "node:test";
import assert from "node:assert/strict";
import { bashApprovalDisplay, buildBashDescriptor, descriptorFingerprint } from "../src/security/bash-descriptor.js";

test("Bash descriptor is immutable and fingerprints all execution inputs", () => {
  const descriptor = buildBashDescriptor({ sessionId: "s", toolCallId: "c", command: "echo hello", cwd: process.cwd(), timeoutSeconds: 5, environment: { ...process.env, BASH_ENV: "inject", SECRET_MARKER: "hidden" } });
  assert.equal(Object.isFrozen(descriptor), true);
  assert.equal(Object.isFrozen(descriptor.environment), true);
  assert.equal("BASH_ENV" in descriptor.environment, false);
  assert.equal("SECRET_MARKER" in descriptor.environment, false);
  assert.equal(descriptorFingerprint(descriptor), descriptor.fingerprint);
  assert.match(bashApprovalDisplay(descriptor), /Descriptor fingerprint:/);
  const display = bashApprovalDisplay(buildBashDescriptor({ sessionId: "s", toolCallId: "display", command: "curl --token \"abc\" https://user:pass@example.test --header 'Authorization: Bearer xyz'", cwd: process.cwd() }));
  assert.match(display, /Environment:/);
  assert.doesNotMatch(display, /abc|user:pass|xyz/);
});

test("descriptor captures an effective deadline for final checks", () => {
  const descriptor = buildBashDescriptor({ sessionId: "s", toolCallId: "deadline", command: "echo no", cwd: process.cwd(), timeoutSeconds: 5 });
  assert.equal(typeof descriptor.effectiveDeadlineMs, "number");
  assert.ok(descriptor.effectiveDeadlineMs! > Date.now());
});

test("approval display includes all descriptor timing and process-control fields", () => {
  const descriptor = buildBashDescriptor({ sessionId: "s", toolCallId: "display-fields", command: "echo safe", cwd: process.cwd(), timeoutSeconds: 5, cancellation: "signal" });
  const display = bashApprovalDisplay(descriptor);
  assert.match(display, /Descriptor version: 1/);
  assert.match(display, /Deadline:/);
  assert.match(display, /Effective deadline:/);
  assert.match(display, /Process control path:/);
  assert.match(display, /values redacted/);
});

test("arbitrary shell paths and invocation flags are rejected", () => {
  assert.throws(() => buildBashDescriptor({ sessionId: "s", toolCallId: "shell-path", command: "echo no", cwd: process.cwd(), shellPath: process.execPath }), /custom shell configuration/);
  assert.throws(() => buildBashDescriptor({ sessionId: "s", toolCallId: "shell-args", command: "echo no", cwd: process.cwd(), shellArgs: ["--login", "-c"] }), /custom shell configuration/);
});

test("descriptor fingerprint changes when process-affecting values change", () => {
  const base = buildBashDescriptor({ sessionId: "s", toolCallId: "c", command: "echo one", cwd: process.cwd() });
  const changed = buildBashDescriptor({ sessionId: "s", toolCallId: "c", command: "echo two", cwd: process.cwd() });
  assert.notEqual(base.fingerprint, changed.fingerprint);
});
