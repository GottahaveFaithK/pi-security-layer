import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { createSelfProtectionPolicy, inspectSelfProtection, isProtectedTarget, normalizeProtectedPath } from "../src/security/self-protection.js";

const root = process.cwd();
const policy = createSelfProtectionPolicy(root);

test("normalizes relative, traversal, absolute, and separator-equivalent protected paths", () => {
  const relative = normalizeProtectedPath(root, "src/security/../security/policy.ts");
  const absolute = normalizeProtectedPath(root, path.join(root, "src", "security", "policy.ts"));
  const windows = normalizeProtectedPath(root, "src\\security\\policy.ts");
  assert.equal(relative, "src/security/policy.ts");
  assert.equal(absolute, "src/security/policy.ts");
  assert.equal(windows, "src/security/policy.ts");
});

test("protects runtime files, compiled JavaScript, and protected directory descendants", () => {
  assert.equal(isProtectedTarget(policy, "src/security/policy.ts"), true);
  assert.equal(isProtectedTarget(policy, "src/security/new-runtime.ts"), true);
  assert.equal(isProtectedTarget(policy, "dist/src/security/pipeline.js"), true);
  assert.equal(isProtectedTarget(policy, "security-notes.txt"), false);
});

test("blocks direct mutations before evaluation", () => {
  const result = inspectSelfProtection(policy, "write", { path: "src/security/policy.ts", content: "changed" }, root);
  assert.equal(result.blocked, true);
});

test("protects nested nonexistent runtime artifacts and fails closed when resolution is unavailable", () => {
  assert.equal(isProtectedTarget(policy, "dist/runtime/future-build/src/security/pipeline.js"), true);
  const runtime = inspectSelfProtection(policy, "write", { path: "dist/runtime/future-build/src/security/pipeline.js", content: "changed" }, root);
  assert.equal(runtime.blocked, true);
  const unresolved = inspectSelfProtection(policy, "write", { path: "~/missing-parent/deeper/file.ts", content: "changed" }, root);
  assert.equal(unresolved.blocked, true);
  assert.equal(unresolved.unresolved, true);
});

test("recognizes Windows cmd wrappers for mutations and disabled Pi launches", () => {
  for (const command of [
    'cmd /c "del src\\security\\policy.ts"',
    'cmd.exe /d /s /c "echo changed > src\\security\\policy.ts"',
    'cmd /c "move temp.js src\\security\\policy.ts"',
    'cmd /c "pi --no-extensions"',
    'cmd.exe /d /s /c "node scripts/start-pi.mjs --no-extensions"',
  ]) assert.equal(inspectSelfProtection(policy, "bash", { command }, root).blocked, true, command);
});

test("recognizes shell mutations and disabled Pi launches but not mentions", () => {
  for (const command of [
    "rm src/security/policy.ts",
    "echo changed > ./src/security/policy.ts",
    "mv temp.js src/security/policy.ts",
    "sed -i s/a/b/ src/security/policy.ts",
    "pi --no-extensions",
    "npx pi --no-extensions",
    "npx --yes pi --no-extensions",
    "env PI_SECURITY_DISABLE_CONTROLLED_BASH=1 pi",
    "set PI_SECURITY_DISABLE_CONTROLLED_BASH=1 && pi",
    "node scripts/start-pi.mjs --no-extensions",
    "PI_SECURITY_DISABLE_CONTROLLED_BASH=1 pi",
    "export PI_SECURITY_DISABLE_CONTROLLED_BASH=1; pi",
    "echo harmless; pi --no-extensions",
  ]) assert.equal(inspectSelfProtection(policy, "bash", { command }, root).blocked, true, command);
  for (const command of [
    "echo src/security/policy.ts",
    'echo "literal > src/security/policy.ts"',
    'printf "%s" "echo x > src/security/policy.ts"',
    "git status -- src/security/policy.ts",
    "grep policy.ts notes.txt",
    "echo pi --no-extensions",
    "npm install pi --no-extensions",
    "cat pi --no-extensions",
    "node unrelated-script.js pi --no-extensions",
    "echo notes > security-notes.txt",
    "cp src/security/policy.ts notes.txt",
  ]) assert.equal(inspectSelfProtection(policy, "bash", { command }, root).blocked, false, command);
});
