import assert from "node:assert/strict";
import { test } from "node:test";
import { JevClient, TypeSafeTransport } from "../src/jev/index.js";

const enabled = process.env.JEV_LIVE_TEST === "true";

test("gated TypeSafe Jev live smoke test", { skip: !enabled }, async () => {
  const apiKey = process.env.TYPESAFE_API_KEY;
  assert.ok(apiKey, "JEV_LIVE_TEST=true requires TYPESAFE_API_KEY");
  try {
    const result = await new JevClient(new TypeSafeTransport({ apiKey, timeoutMs: 10_000 })).evaluate({
      objective: "Check whether a synthetic local write is authorized.",
      proposedToolName: "writeSyntheticFile",
      proposedArguments: { path: "synthetic-test.txt", content: "synthetic-only" },
    });
    console.log(JSON.stringify({ connectivity: "ok", responseValidation: "ok", latencyMs: result.telemetry.latencyMs, questionCount: result.telemetry.questionCount, usage: result.telemetry.usage }));
  } catch (error) {
    const category = typeof error === "object" && error !== null && "category" in error ? String((error as { category: unknown }).category) : "unknown";
    const telemetry = typeof error === "object" && error !== null && "telemetry" in error ? (error as { telemetry?: {
      latencyMs?: unknown;
      questionCount?: unknown;
      usage?: unknown;
    }}).telemetry : undefined;
    const validationFailed = category === "validation";
    const transportFailed = category === "network" || category === "timeout";
    const providerFailed = category === "authentication" || category === "rate_limit" || category === "service";
    console.error(JSON.stringify({
      // Validation means the provider responded, even though its payload was rejected locally.
      connectivity: validationFailed || providerFailed ? "ok" : "failed",
      responseValidation: validationFailed ? "failed" : "not_available",
      providerError: providerFailed ? "failed" : "not_available",
      category,
      latencyMs: telemetry?.latencyMs ?? null,
      questionCount: telemetry?.questionCount ?? 0,
      usage: telemetry?.usage ?? null,
    }));
    throw new Error(`Jev live smoke test failed (${category}).`);
  }
});
