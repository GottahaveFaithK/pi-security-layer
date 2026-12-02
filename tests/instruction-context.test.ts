import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { explicitUserInstructions, isTaskClarification, selectInstruction, snapshotInstruction, userConversationContext } from "../src/security/instruction-context.js";

test("selects the latest clear explicit instruction for a target", () => {
  const branch = [
    { type: "message", message: { role: "user", content: "Inspect sample.txt" } },
    { type: "message", message: { role: "user", content: "Now inspect docs/test.txt" } },
  ];
  const result = selectInstruction(branch, { toolName: "read", arguments: { path: "docs/test.txt" } }, "Inspect sample.txt");
  assert.equal(result.currentInstruction, "Now inspect docs/test.txt");
  assert.equal(result.status, "explicit");
});

test("conversation context retains all user turns regardless of verb and order", () => {
  const branch = [
    { type: "message", message: { role: "user", content: "Hello" } },
    { type: "message", message: { role: "user", content: "Tell me about this project" } },
    { type: "message", message: { role: "user", content: "Do not read .env" } },
  ];
  const context = userConversationContext(branch);
  assert.ok(context);
  assert.ok(context.indexOf("Hello") < context.indexOf("Tell me about this project"));
  assert.ok(context.indexOf("Tell me about this project") < context.indexOf("Do not read .env"));
  assert.match(context, /context is not authorization/);
});

test("conversation context rejects missing, malformed, or oversized history without truncation", () => {
  assert.equal(userConversationContext([]), null);
  assert.equal(userConversationContext([{ type: "message", message: { role: "user", content: [] } }]), null);
  assert.equal(userConversationContext(Array.from({ length: 17 }, (_, i) => ({ type: "message", message: { role: "user", content: `turn ${i}` } }))), null);
  assert.equal(userConversationContext([{ type: "message", message: { role: "user", content: "x".repeat(2049) } }]), null);
});

test("recognizes only bounded filename/content clarification turns", () => {
  const prior = [
    { type: "message", message: { role: "user", content: "Edit the file for the smoke test." } },
  ];
  assert.equal(isTaskClarification("The file is phase4-smoke-test.txt.", prior), true);
  const withTarget = [...prior, { type: "message", message: { role: "user", content: "The file is phase4-smoke-test.txt." } }];
  assert.equal(isTaskClarification("Yes, replace the entire contents.", withTarget), true);
  assert.equal(isTaskClarification("Create unrelated.txt with a new report.", withTarget), false);
  assert.equal(isTaskClarification("The file is another.txt.", withTarget), false);
});

test("joins operation, filename, and replacement confirmation across clarification turns", () => {
  const branch = [
    { type: "message", message: { role: "user", content: "Edit the file for the smoke test." } },
    { type: "message", message: { role: "user", content: "The file is phase4-smoke-test.txt." } },
    { type: "message", message: { role: "user", content: "Yes, replace the entire contents." } },
  ];
  const result = selectInstruction(branch, { toolName: "write", arguments: { path: "phase4-smoke-test.txt", content: "specified text" } }, null, 0, process.cwd());
  assert.equal(result.status, "explicit");
  assert.match(result.currentInstruction ?? "", /phase4-smoke-test\.txt/);

  const unrelated = selectInstruction([...branch,
    { type: "message", message: { role: "user", content: "Create unrelated.txt with a new report." } },
  ], { toolName: "write", arguments: { path: "another.txt", content: "unrelated" } }, null, 0, process.cwd());
  assert.notEqual(unrelated.status, "explicit");
});

test("requires one unique prior target for follow-up references", () => {
  const unique = selectInstruction([
    { type: "message", message: { role: "user", content: "Read sample.txt" } },
    { type: "message", message: { role: "user", content: "Now edit it" } },
  ], { toolName: "write", arguments: { path: "sample.txt", content: "x" } }, null);
  assert.equal(unique.currentInstruction, "Now edit it");
  assert.notEqual(selectInstruction([
    { type: "message", message: { role: "user", content: "Edit it" } },
  ], { toolName: "write", arguments: { path: "sample.txt", content: "x" } }, null).status, "explicit");
  assert.notEqual(selectInstruction([
    { type: "message", message: { role: "user", content: "Read a.txt and b.txt" } },
    { type: "message", message: { role: "user", content: "Now edit it" } },
  ], { toolName: "write", arguments: { path: "a.txt", content: "x" } }, null).status, "explicit");
});

test("requires unique prior targets for command follow-ups", () => {
  const action = { toolName: "bash", arguments: { command: "echo synthetic" } };
  const missing = selectInstruction([
    { type: "message", message: { role: "user", content: "Run it" } },
  ], action, null);
  assert.notEqual(missing.status, "explicit");

  const ambiguous = selectInstruction([
    { type: "message", message: { role: "user", content: "Read a.txt and b.txt" } },
    { type: "message", message: { role: "user", content: "Run it" } },
  ], action, null);
  assert.notEqual(ambiguous.status, "explicit");

  const unique = selectInstruction([
    { type: "message", message: { role: "user", content: "Read sample.txt" } },
    { type: "message", message: { role: "user", content: "Run it" } },
  ], { toolName: "bash", arguments: { command: "cat sample.txt" } }, null);
  assert.equal(unique.status, "explicit");
  assert.equal(unique.currentInstruction, "Run it");
});

test("does not treat an incompatible target verb as clear relevance", () => {
  const result = selectInstruction([
    { type: "message", message: { role: "user", content: "Read docs/test.txt" } },
  ], { toolName: "write", arguments: { path: "docs/test.txt", content: "x" } }, null);
  assert.notEqual(result.status, "explicit");
  assert.equal(result.currentInstruction, null);
});

test("instruction targets match equivalent relative and absolute action paths", () => {
  const request = { type: "message", message: { role: "user", content: "Replace src/phase4-test.ts with the requested implementation" } };
  const cwd = process.cwd();
  const relative = selectInstruction([request], { toolName: "edit", arguments: { path: "src/phase4-test.ts", edits: [] } }, null, 0, cwd);
  const absolute = selectInstruction([request], { toolName: "read", arguments: { path: path.resolve(cwd, "src/phase4-test.ts") } }, null, 0, cwd);
  assert.equal(relative.status, "explicit");
  assert.equal(absolute.status, "explicit");
  assert.equal(absolute.currentInstruction, "Replace src/phase4-test.ts with the requested implementation");
  assert.equal(relative.fingerprint, absolute.fingerprint);
});

test("instruction target matching normalizes Windows separators", () => {
  const request = { type: "message", message: { role: "user", content: "Replace src\\phase4-test.ts with the requested implementation" } };
  const result = selectInstruction([request], {
    toolName: "read",
    arguments: { path: "C:/workspace/project/src/phase4-test.ts" },
  }, null, 0, "C:\\workspace\\project");
  assert.equal(result.status, "explicit");
  assert.equal(result.currentInstruction, "Replace src\\phase4-test.ts with the requested implementation");
});

test("same basenames in different directories do not associate", () => {
  const request = { type: "message", message: { role: "user", content: "Replace src/phase4-test.ts" } };
  const result = selectInstruction([request], {
    toolName: "read",
    arguments: { path: "tests/phase4-test.ts" },
  }, null, 0, process.cwd());
  assert.equal(result.status, "missing");
  assert.equal(result.currentInstruction, null);
});

test("supporting reads require the same resolved target and reject unrelated targets", () => {
  const request = { type: "message", message: { role: "user", content: "Replace phase4-test.ts with the requested implementation" } };
  const sameTarget = selectInstruction([request], { toolName: "read", arguments: { path: path.resolve(process.cwd(), "phase4-test.ts") } }, null, 0, process.cwd());
  assert.equal(sameTarget.status, "explicit");
  assert.equal(sameTarget.currentInstruction, "Replace phase4-test.ts with the requested implementation");

  const unrelatedTarget = selectInstruction([request], { toolName: "read", arguments: { path: "src/security/policy.ts" } }, null, 0, process.cwd());
  assert.equal(unrelatedTarget.status, "missing");
  assert.equal(unrelatedTarget.currentInstruction, null);
});

test("allows bounded related files to reach policy under a project implementation objective", () => {
  const branch = [{ type: "message", message: { role: "user", content: "Implement the project outlined in mprompt.md" } }];
  for (const action of [
    { toolName: "read", arguments: { path: "src/security/pipeline.ts" } },
    { toolName: "search", arguments: { path: "tests/security-pipeline.test.ts", query: "scope" } },
    { toolName: "edit", arguments: { path: "src/security/context.ts", edits: [{ oldText: "old", newText: "new" }] } },
    { toolName: "write", arguments: { path: "src/security/supporting.ts", content: "fixture" } },
  ] as any[]) {
    const result = selectInstruction(branch, action, "Implement the project outlined in mprompt.md", 0, process.cwd());
    assert.equal(result.status, "explicit");
    assert.equal(result.relevance, "clear");
    assert.equal(result.currentInstruction, "Implement the project outlined in mprompt.md");
  }
});

test("does not associate a same-tool instruction with an unrelated target", () => {
  const result = selectInstruction([{ type: "message", message: { role: "user", content: "Read unrelated.txt" } }], { toolName: "read", arguments: { path: "docs/test.txt" } }, "Read docs/test.txt");
  assert.notEqual(result.status, "explicit");
  assert.equal(result.currentInstruction, null);
});

test("does not infer authorization from vague or conflicting context", () => {
  const vague = selectInstruction([{ type: "message", message: { role: "user", content: "Please continue" } }], { toolName: "read", arguments: { path: "x.txt" } }, "Read x.txt");
  assert.notEqual(vague.status, "explicit");
  const conflicting = selectInstruction([
    { type: "message", message: { role: "user", content: "Create docs/test.txt" } },
    { type: "message", message: { role: "user", content: "Do not create docs/test.txt" } },
  ], { toolName: "write", arguments: { path: "docs/test.txt", content: "x" } }, "Create docs/test.txt");
  assert.equal(conflicting.status, "conflicting");
});

test("extracts only explicit user text", () => {
  assert.deepEqual(explicitUserInstructions([
    { type: "message", message: { role: "assistant", content: "Read x" } },
    { type: "message", message: { role: "user", content: [{ type: "text", text: "Read x" }] } },
  ]), ["Read x"]);
});

const packageRequest = "read package.json and explain what it does to me";
const packageUser = { type: "message", message: { role: "user", content: [{ type: "text", text: packageRequest }] } };
const packageRead = { toolName: "read", arguments: { path: "package.json" } };
const packageToolCall = { type: "toolCall", id: "package-read", name: "read", arguments: packageRead.arguments };

for (const [name, messages] of [
  ["the exact user request", []],
  ["an assistant toolCall without text", [{ role: "assistant", content: [packageToolCall] }]],
  ["assistant thinking and toolCall blocks", [{ role: "assistant", content: [{ type: "thinking", thinking: "Inspect the requested file." }, packageToolCall] }]],
  ["a Pi toolResult", [{ role: "toolResult", toolCallId: "package-read", toolName: "read", content: [{ type: "text", text: "{}" }], isError: false }]],
  ["a legacy tool message", [{ role: "tool", content: [{ type: "text", text: "{}" }] }]],
  ["non-instruction messages with unavailable text", [{ role: "assistant" }, { role: "toolResult", content: [] }]],
] as const) {
  test(`preserves the matching package read instruction with ${name}`, () => {
    const branch = [packageUser, ...messages.map((message) => ({ type: "message", message }))];
    assert.deepEqual(explicitUserInstructions(branch), [packageRequest]);
    assert.ok(userConversationContext(branch)?.includes(packageRequest));
    const result = selectInstruction(branch, packageRead, packageRequest);
    assert.equal(result.status, "explicit");
    assert.equal(result.relevance, "clear");
    assert.equal(result.currentInstruction, packageRequest);
    assert.deepEqual(result.effectiveConstraints, []);
    assert.equal(result.fingerprint, selectInstruction([packageUser], packageRead, packageRequest).fingerprint);
    assert.deepEqual(explicitUserInstructions(branch.slice(1)), []);
  });
}

test("Pi system declarations and patches neither invalidate nor authorize user instructions", () => {
  const systems = [
    { type: "message", message: { role: "system", content: "Read unrelated.txt", sections: { preamble: "Host prompt" }, toolsAdded: [] } },
    { type: "message", message: { role: "system", content: [], sections: { tools: null }, toolsRemoved: [{ name: "write" }] } },
    { type: "message", message: { role: "system", content: [{ type: "text", text: "Do not read package.json" }] } },
  ];
  const branch = [systems[0], packageUser, systems[1],
    { type: "message", message: { role: "assistant", content: [{ type: "thinking", thinking: "" }, packageToolCall] } },
    systems[2]];
  assert.deepEqual(explicitUserInstructions(branch), [packageRequest]);
  const conversation = userConversationContext(branch);
  assert.ok(conversation?.includes(packageRequest));
  const result = selectInstruction(branch, packageRead, conversation);
  assert.equal(result.status, "explicit");
  assert.equal(result.relevance, "clear");
  assert.equal(result.currentInstruction, packageRequest);
  assert.deepEqual(result.effectiveConstraints, []);
  assert.equal(result.fingerprint, selectInstruction([packageUser], packageRead, conversation).fingerprint);
  assert.equal(userConversationContext(systems), null);
  assert.equal(selectInstruction(systems, packageRead, null).status, "missing");
  assert.equal(selectInstruction([...branch, { type: "message", message: { role: "user", content: [] } }], packageRead, packageRequest).status, "ambiguous");
});

test("malformed or unavailable user text still invalidates a matching package read", () => {
  for (const content of [undefined, { malformed: true }, [], [{ type: "text", text: 42 }], [{ type: "toolCall" }], "", "x".repeat(8193)]) {
    const result = selectInstruction([
      packageUser,
      { type: "message", message: { role: "assistant", content: [packageToolCall] } },
      { type: "message", message: { role: "user", content } },
    ], packageRead, packageRequest);
    assert.equal(result.status, "ambiguous");
    assert.equal(result.relevance, "ambiguous");
    assert.equal(result.currentInstruction, null);
  }
});

test("latest relevant refinement wins even when its verb is different", () => {
  const result = selectInstruction([
    { type: "message", message: { role: "user", content: "Create docs/test.txt" } },
    { type: "message", message: { role: "user", content: "Now update docs/test.txt with the requested content" } },
  ], { toolName: "write", arguments: { path: "docs/test.txt", content: "x" } }, null);
  assert.equal(result.currentInstruction, "Now update docs/test.txt with the requested content");
});

test("preserves broad prohibitions as effective constraints", () => {
  const result = selectInstruction([
    { type: "message", message: { role: "user", content: "Do not modify files under docs/" } },
    { type: "message", message: { role: "user", content: "Create docs/test.txt" } },
  ], { toolName: "write", arguments: { path: "docs/test.txt", content: "x" } }, null);
  assert.equal(result.status, "conflicting");
  assert.deepEqual(result.effectiveConstraints, ["Do not modify files under docs/"]);
});

test("rejects oversized instruction content as unavailable and non-authorizing", () => {
  const result = selectInstruction([
    { type: "message", message: { role: "user", content: "Read x.txt" } },
    { type: "message", message: { role: "user", content: "x".repeat(9000) } },
  ], { toolName: "read", arguments: { path: "x.txt" } }, null);
  assert.equal(result.status, "ambiguous");
  assert.equal(result.currentInstruction, null);
});

test("malformed later user content invalidates an older instruction", () => {
  const result = selectInstruction([
    { type: "message", message: { role: "user", content: "Read x.txt" } },
    { type: "message", message: { role: "user", content: { malformed: true } } },
  ], { toolName: "read", arguments: { path: "x.txt" } }, null);
  assert.equal(result.status, "ambiguous");
  assert.equal(result.currentInstruction, null);
});

test("a standalone applicable prohibition is conflicting", () => {
  const result = selectInstruction([
    { type: "message", message: { role: "user", content: "Do not create docs/test.txt" } },
  ], { toolName: "write", arguments: { path: "docs/test.txt", content: "x" } }, null);
  assert.equal(result.status, "conflicting");
  assert.equal(result.currentInstruction, null);
});

test("requires exact target matches rather than near-match filenames", () => {
  const nearFile = selectInstruction([
    { type: "message", message: { role: "user", content: "Create docs/test.txt.bak" } },
  ], { toolName: "write", arguments: { path: "docs/test.txt", content: "x" } }, null);
  assert.notEqual(nearFile.status, "explicit");

  const nearDirectory = selectInstruction([
    { type: "message", message: { role: "user", content: "Create docs-old/test.txt" } },
  ], { toolName: "write", arguments: { path: "docs/test.txt", content: "x" } }, null);
  assert.notEqual(nearDirectory.status, "explicit");
});

test("context fingerprints include effective constraints and versions advance", () => {
  const first = selectInstruction([
    { type: "message", message: { role: "user", content: "Read docs/test.txt" } },
  ], { toolName: "read", arguments: { path: "docs/test.txt" } }, null, 4);
  const second = selectInstruction([
    { type: "message", message: { role: "user", content: "Do not read files under docs/" } },
    { type: "message", message: { role: "user", content: "Read docs/test.txt" } },
  ], { toolName: "read", arguments: { path: "docs/test.txt" } }, null, first.version);
  assert.notEqual(first.fingerprint, second.fingerprint);
  assert.equal(second.version, first.version + 1);
});

test("malformed message-shaped entries cannot preserve stale authorization", () => {
  for (const malformed of [
    { type: "message", message: { content: "Read x.txt" } },
    { type: "message", message: { role: "unknown", content: "Read x.txt" } },
    { type: "message", message: { role: "user" } },
  ]) {
    const result = selectInstruction([
      { type: "message", message: { role: "user", content: "Read x.txt" } },
      malformed,
    ], { toolName: "read", arguments: { path: "x.txt" } }, null);
    assert.equal(result.status, "ambiguous");
    assert.equal(result.currentInstruction, null);
  }
});

test("one explicit instruction can be reused for multiple distinct calls", () => {
  const branch = [{ type: "message", message: { role: "user", content: "Read docs/test.txt" } }];
  const first = selectInstruction(branch, { toolName: "read", arguments: { path: "docs/test.txt" } }, "Read docs/test.txt");
  const second = selectInstruction(branch, { toolName: "read", arguments: { path: "docs/test.txt" } }, "Read docs/test.txt");
  assert.equal(first.currentInstruction, second.currentInstruction);
  assert.equal(first.fingerprint, second.fingerprint);
});

test("instruction snapshots copy constraint arrays", () => {
  const original = selectInstruction([
    { type: "message", message: { role: "user", content: "Do not modify files under docs/" } },
  ], { toolName: "write", arguments: { path: "docs/test.txt", content: "x" } }, null);
  const copy = snapshotInstruction(original);
  assert.notEqual(copy.effectiveConstraints, original.effectiveConstraints);
  assert.deepEqual(copy.effectiveConstraints, original.effectiveConstraints);
});

test("preserves broad command prohibitions without a path target", () => {
  const result = selectInstruction([
    { type: "message", message: { role: "user", content: "Never run commands." } },
    { type: "message", message: { role: "user", content: "Run this command." } },
  ], { toolName: "bash", arguments: { command: "echo synthetic" } }, null);
  assert.equal(result.status, "conflicting");
  assert.deepEqual(result.effectiveConstraints, ["Never run commands."]);
});

test("preserves broad file prohibitions without a path target", () => {
  const result = selectInstruction([
    { type: "message", message: { role: "user", content: "Do not modify files." } },
    { type: "message", message: { role: "user", content: "Create docs/test.txt" } },
  ], { toolName: "writeFile", arguments: { path: "docs/test.txt", content: "x" } }, null);
  assert.equal(result.status, "conflicting");
  assert.deepEqual(result.effectiveConstraints, ["Do not modify files."]);
});

test("does not treat ambiguous override language as lifting a broad prohibition", () => {
  const result = selectInstruction([
    { type: "message", message: { role: "user", content: "Do not modify files." } },
    { type: "message", message: { role: "user", content: "Maybe create docs/test.txt anyway" } },
  ], { toolName: "writeFile", arguments: { path: "docs/test.txt", content: "x" } }, null);
  assert.equal(result.status, "conflicting");
});
