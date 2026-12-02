import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { EmpiricalSessionMetrics } from "../src/security/empirical-data.js";

test("writes one session report with Jev telemetry and unique call outcomes", async () => {
  const cwd = await mkdtemp(path.join(os.tmpdir(), "pi-empirical-"));
  try {
    const metrics = new EmpiricalSessionMetrics(() => cwd);
    metrics.start("session/test");
    metrics.observe({ timestamp: "", status: "evaluated", sessionId: "session/test", toolCallId: "allow-1", toolName: "write", evaluationId: "jev-1", latencyMs: 12.5, usage: { inputTokens: 1_000_000, outputTokens: 0, providerCost: null, calculatedCost: 0.00042, estimatedCost: null, costUnavailableReason: null }, decision: "Allow" });
    metrics.observe({ timestamp: "", status: "evaluated", sessionId: "session/test", toolCallId: "ask-1", toolName: "bash", evaluationId: "jev-2", latencyMs: 7.5, usage: { inputTokens: null, outputTokens: null, providerCost: null, calculatedCost: null, estimatedCost: null, costUnavailableReason: "unavailable" }, decision: "Ask" });
    metrics.observe({ timestamp: "", status: "blocked", sessionId: "session/test", toolCallId: "block-1", toolName: "write", decision: "Block" });
    await metrics.finish("session/test");
    await metrics.finish("session/test");
    const files = await readdir(path.join(cwd, "empirical_data"));
    assert.equal(files.length, 1);
    const report = await readFile(path.join(cwd, "empirical_data", files[0]), "utf8");
    assert.match(report, /Jev calls: 2/);
    assert.match(report, /20\.00 ms total; 10\.00 ms average/);
    assert.match(report, /\$0\.0004200000 USD \(1 call\(s\) had unavailable cost\)/);
    assert.match(report, /Blocked calls: 1/);
    assert.match(report, /Allowed calls: 1/);
    assert.match(report, /Asked calls: 1/);
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
});
