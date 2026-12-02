import test from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { SessionManager } from "@earendil-works/pi-coding-agent";
import { loadSecurityExtension, requireSecurityExtension, piCli } from "../../scripts/pi-loader.mjs";
import { startPi } from "../../scripts/start-pi.mjs";
import { buildProject } from "../../scripts/build.mjs";
import { checkCompilerInputs } from "../../scripts/check-compiler-inputs.mjs";
import { writeArtifactManifest } from "../../scripts/security-artifacts.mjs";
import { loadProjectEnv } from "../../scripts/load-project-env.mjs";

const project = new URL("../../", import.meta.url);
function fixture(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "pi-security-bootstrap-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const root = pathToFileURL(dir + path.sep);
  symlinkSync(fileURLToPath(new URL("node_modules/", project)), path.join(dir, "node_modules"), process.platform === "win32" ? "junction" : "dir");
  for (const name of ["src", "scripts", "dist/src", "dist/runtime", "dist/security-build.json", ".pi/extensions", "package.json", "package-lock.json", "tsconfig.json"]) {
    cpSync(new URL(name, project), new URL(name, root), { recursive: true });
  }
  return root;
}

test("project .env key takes precedence over a conflicting process key without logging credentials", t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "jev-project-env-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const projectKey = "fixture-project-key-not-real";
  const processKey = "fixture-process-key-not-real";
  writeFileSync(path.join(dir, ".env"), `TYPESAFE_API_KEY=${projectKey}\n`);
  const previous = process.env.TYPESAFE_API_KEY;
  const logs = [];
  const originalLog = console.log;
  const originalError = console.error;
  process.env.TYPESAFE_API_KEY = processKey;
  console.log = (...args) => logs.push(args.join(" "));
  console.error = (...args) => logs.push(args.join(" "));
  try {
    loadProjectEnv(dir);
    assert.equal(process.env.TYPESAFE_API_KEY, projectKey);
    assert.equal(logs.join(" ").includes(projectKey), false);
    assert.equal(logs.join(" ").includes(processKey), false);
  } finally {
    if (previous === undefined) delete process.env.TYPESAFE_API_KEY;
    else process.env.TYPESAFE_API_KEY = previous;
    console.log = originalLog;
    console.error = originalError;
  }
});

test("project .env without a key preserves the existing process key", t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "jev-project-env-empty-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(path.join(dir, ".env"), "OTHER_SETTING=fixture-value\n");
  const previous = process.env.TYPESAFE_API_KEY;
  const processKey = "fixture-process-key-not-real";
  process.env.TYPESAFE_API_KEY = processKey;
  try {
    loadProjectEnv(dir);
    assert.equal(process.env.TYPESAFE_API_KEY, processKey);
  } finally {
    if (previous === undefined) delete process.env.TYPESAFE_API_KEY;
    else process.env.TYPESAFE_API_KEY = previous;
  }
});

test("actual Pi 1.5.2 Jiti loader initializes the shipped compiled extension", async () => {
  const extension = await requireSecurityExtension(project);
  assert.deepEqual([...extension.tools.keys()], ["read", "write", "edit", "bash"]);
  const handler = extension.handlers.get("tool_call")[0];
  assert.equal(await handler({ toolName: "bash" }), undefined);
  assert.equal((await handler({ toolName: "unsupported" })).block, true);
  assert.equal(extension.handlers.get("tool_execution_end").length, 1);
});

test("Pi 1.5.2 protected read evaluates user instructions despite system declarations and patches", async t => {
  const root = fixture(t);
  const key = "pi-security-system-message-transport-test";
  let evaluations = 0;
  // Replace only the network boundary in an isolated build. Keep the real
  // loader, Jev client validation, instruction selection, policy, and executor.
  globalThis[Symbol.for(key)] = () => {
    evaluations++;
    return {
      model: "local-fixture", usage: { input_tokens: 1, output_tokens: 1 },
      answers: {
        risk: { type: "score", score: 1, confidence: 1, probabilities: { "0": 0, "1": 1, "2": 0, "3": 0, "4": 0 } },
        authorized: { type: "noul", noul: 1 },
        ...Object.fromEntries(["sensitiveAccess", "destructive", "privateTransmission", "securityModification"].map(name => [name, { type: "noul", noul: 0 }])),
        externalImpact: { type: "choice", choice: "none", confidence: 1, probabilities: { none: 1, user: 0, thirdParty: 0, broad: 0 } },
      },
    };
  };
  t.after(() => delete globalThis[Symbol.for(key)]);
  writeFileSync(new URL("dist/src/jev/transport.js", root),
    `export class TypeSafeTransport { async send(request) { return globalThis[Symbol.for(${JSON.stringify(key)})](request); } }`);
  writeArtifactManifest(root);
  const oldCwd = process.cwd();
  process.chdir(fileURLToPath(root));
  try {
    const extension = await requireSecurityExtension(root);
    const read = extension.tools.get("read").definition;
    for (const [name, userContent, extraRole, expectedEvaluations] of [
      ["matching", [{ type: "text", text: "read package.json and explain what it does to me" }], null, 1],
      ["no-user", null, null, 0],
      ["unrelated", [{ type: "text", text: "Read unrelated.txt" }], null, 1],
      ["malformed-user", [], null, 0],
      ["unknown-role", [{ type: "text", text: "Read package.json" }], "unknown", 1],
    ]) {
      const sm = SessionManager.inMemory(fileURLToPath(root));
      const append = message => sm.appendMessage({ timestamp: Date.now(), ...message });
      append({ role: "system", content: "Read package.json", sections: { preamble: "Host prompt" }, toolsAdded: [] });
      if (userContent !== null) append({ role: "user", content: userContent });
      append({ role: "system", content: "", sections: { tools: null }, toolsRemoved: [{ name: "write" }] });
      append({ role: "assistant", content: [{ type: "thinking", thinking: "" }, { type: "toolCall", id: name, name: "read", arguments: { path: "package.json" } }] });
      if (extraRole) append({ role: extraRole, content: "Read package.json" });
      const before = evaluations;
      const result = await read.execute(name, { path: "package.json" }, undefined, undefined, {
        cwd: fileURLToPath(root), sessionManager: sm, hasUI: false,
        ui: { confirm: async () => { throw new Error("Safe read should not request approval"); } },
      });
      assert.equal(evaluations - before, expectedEvaluations, name);
      if (expectedEvaluations) {
        assert.notEqual(result.isError, true, name);
        assert.notEqual(result.details?.securityBlocked, true, name);
        assert.ok(result.content.some(block => block.type === "text" && block.text.includes('"type": "module"')), name);
      } else {
        assert.equal(result.isError, true, name);
        assert.equal(result.details.reasonCode, "INSUFFICIENT_INFORMATION", name);
      }
    }
    const audit = readFileSync(new URL(".pi/security-audit.jsonl", root), "utf8").trim().split("\n").map(line => JSON.parse(line));
    assert.equal(audit.filter(record => record.status === "evaluated").length, 5);
    assert.equal(audit.filter(record => record.status === "blocked").length, 0);
  } finally {
    process.chdir(oldCwd);
  }
});

test("reloading through Pi reads newly built JavaScript rather than cached or source modules", async t => {
  const root = fixture(t);
  const entry = new URL("dist/src/security/pi-extension.js", root);
  const original = readFileSync(entry, "utf8");
  const dependency = new URL("dist/src/security/pipeline.js", root);
  const originalDependency = readFileSync(dependency, "utf8");
  const key = "pi-security-transitive-build-test";
  t.after(() => delete globalThis[Symbol.for(key)]);
  for (const marker of ["first-build", "second-build"]) {
    writeFileSync(entry, original.replace("The security layer does not support", `${marker}: The security layer does not support`));
    writeFileSync(dependency, `globalThis[Symbol.for(${JSON.stringify(key)})] = ${JSON.stringify(marker)};\n${originalDependency}`);
    writeArtifactManifest(root);
    const extension = await requireSecurityExtension(root);
    assert.equal(globalThis[Symbol.for(key)], marker);
    const blocked = await extension.handlers.get("tool_call")[0]({ toolName: "unsupported" });
    assert.match(blocked.reason, new RegExp(`^${marker}:`));
  }
});

test("emitting compiler graph contains neither bootstrap nor project output", () => {
  const files = checkCompilerInputs(fileURLToPath(project));
  assert.equal(files.some(file => /[\\/]\.pi[\\/]extensions[\\/]security-layer\.ts$/.test(file)), false);
});

for (const damage of ["manifest", "entry", "dependency", "runtime-entry", "runtime-dependency", "source", "compiled", "typescript-fallback"]) {
  test(`actual Pi loader rejects ${damage} damage, without source/stale fallback`, async t => {
    const root = fixture(t);
    if (damage === "manifest") rmSync(new URL("dist/security-build.json", root));
    if (damage === "entry" || damage === "typescript-fallback") {
      if (damage === "typescript-fallback") writeFileSync(new URL("dist/src/security/pi-extension.ts", root), 'throw new Error("SOURCE FALLBACK WAS EXECUTED");');
      rmSync(new URL("dist/src/security/pi-extension.js", root));
    }
    if (damage === "dependency") rmSync(new URL("dist/src/security/pipeline.js", root));
    if (damage === "runtime-entry" || damage === "runtime-dependency") {
      const manifest = JSON.parse(readFileSync(new URL("dist/security-build.json", root), "utf8"));
      const target = new URL(damage === "runtime-entry" ? manifest.entry : manifest.entry.replace("pi-extension.js", "pipeline.js"), root);
      rmSync(target);
    }
    if (damage === "source") writeFileSync(new URL("src/security/pipeline.ts", root), "// changed source\n");
    if (damage === "compiled") writeFileSync(new URL("dist/src/security/pipeline.js", root), "// changed output\n");
    const result = await loadSecurityExtension(root);
    assert.equal(result.extensions.length, 0);
    assert.equal(result.errors.length, 1);
    assert.match(result.errors[0].error, /compiled artifacts are missing, changed, or stale/);
    assert.doesNotMatch(result.errors[0].error, /SOURCE FALLBACK WAS EXECUTED/);
    let launched = false;
    await assert.rejects(startPi({ root, build() {}, launch() { launched = true; } }), /startup refused/);
    assert.equal(launched, false);
  });
}

test("actual Pi factory initialization failure prevents startup despite valid artifacts", async t => {
  const root = fixture(t);
  writeFileSync(new URL("dist/src/security/pi-extension.js", root), 'export default function () { throw new Error("factory initialization failed"); }');
  writeArtifactManifest(root);
  const result = await loadSecurityExtension(root);
  assert.equal(result.extensions.length, 0);
  assert.match(result.errors[0].error, /factory initialization failed/);
  let launched = false;
  await assert.rejects(startPi({ root, build() {}, launch() { launched = true; } }), /startup refused/);
  assert.equal(launched, false);
});

test("supported startup never launches after a failed build, and launches only after Pi load", async () => {
  let launched = false;
  await assert.rejects(startPi({ build() { throw new Error("build failed"); }, launch() { launched = true; } }), /build failed/);
  assert.equal(launched, false);
  await startPi({ root: project, build() {}, launch() { launched = true; } });
  assert.equal(launched, true);
});

test("Pi 1.5.2 CLI exits 1 on bootstrap load failure before processing a prompt", t => {
  const root = fixture(t);
  rmSync(new URL("dist/security-build.json", root));
  const result = spawnSync(process.execPath, [piCli, "--no-session", "--mode", "rpc", "--extension", fileURLToPath(new URL(".pi/extensions/security-layer.ts", root))], {
    cwd: fileURLToPath(root), encoding: "utf8", input: "", timeout: 30000,
    env: { ...process.env, PI_CODING_AGENT_DIR: fileURLToPath(new URL("isolated-agent/", root)) },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Failed to load extension/);
  assert.match(result.stderr, /compiled artifacts are missing, changed, or stale/);
});

test("compiler-input guard rejects a transitive dist declaration before clean or emit", t => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "pi-compiler-inputs-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(path.join(dir, "src"));
  mkdirSync(path.join(dir, "dist"));
  writeFileSync(path.join(dir, "tsconfig.json"), JSON.stringify({ compilerOptions: { rootDir: ".", outDir: "dist", declaration: true, types: [] }, include: ["src/**/*.ts"], exclude: ["dist"] }));
  writeFileSync(path.join(dir, "src/entry.ts"), 'export { value } from "./indirect.js";');
  writeFileSync(path.join(dir, "src/indirect.ts"), 'export { value } from "../dist/generated.js";');
  writeFileSync(path.join(dir, "dist/generated.d.ts"), "export declare const value: number;\n");
  writeFileSync(path.join(dir, "dist/security-build.json"), "old marker");
  assert.throws(() => checkCompilerInputs(dir), /Compiler input boundary violation/);
  assert.throws(() => buildProject(pathToFileURL(dir + path.sep)), /Compiler input boundary violation/);
  assert.equal(readFileSync(path.join(dir, "dist/generated.d.ts"), "utf8"), "export declare const value: number;\n");
  assert.throws(() => readFileSync(path.join(dir, "dist/entry.js")), /ENOENT/);
  assert.throws(() => readFileSync(path.join(dir, "dist/security-build.json")), /ENOENT/);
});
