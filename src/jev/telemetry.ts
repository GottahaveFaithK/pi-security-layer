import { performance } from "node:perf_hooks";
import type { TelemetryRecord, UsageTelemetry } from "./types.js";

/** User-supplied pricing: 0.042 cents per million input tokens; output tokens are free. */
export const JEV_INPUT_USD_PER_MILLION_TOKENS = 0.00042;

export const unavailableUsage = (): UsageTelemetry => ({
  inputTokens: null, outputTokens: null, providerCost: null, calculatedCost: null, estimatedCost: null,
  costUnavailableReason: "Input token usage is unavailable; cost cannot be calculated.",
});

export function usageWithCost(inputTokens: number | null, outputTokens: number | null): UsageTelemetry {
  return {
    ...unavailableUsage(),
    inputTokens,
    outputTokens,
    calculatedCost: inputTokens === null ? null : inputTokens / 1_000_000 * JEV_INPUT_USD_PER_MILLION_TOKENS,
    costUnavailableReason: inputTokens === null ? "Input token usage is unavailable; cost cannot be calculated." : null,
  };
}

export interface TelemetryClock { now(): number; wallClock(): string; }
export const systemClock: TelemetryClock = { now: () => performance.now(), wallClock: () => new Date().toISOString() };

export function createTelemetryTimer(clock: TelemetryClock = systemClock): { finish(status: "success" | "failure", questionCount: number, usage: UsageTelemetry, errorCategory?: string): TelemetryRecord } {
  const evaluationId = crypto.randomUUID();
  let clockUsable = true;
  let startedAt: string;
  let started: number;
  try {
    startedAt = clock.wallClock();
  } catch {
    clockUsable = false;
    startedAt = new Date().toISOString();
  }
  try {
    started = clock.now();
  } catch {
    clockUsable = false;
    started = performance.now();
  }
  let finished: TelemetryRecord | undefined;
  return {
    finish(status, questionCount, usage, errorCategory) {
      if (finished) return finished;
      let completedAt = "";
      let ended = 0;
      if (clockUsable) {
        try {
          completedAt = clock.wallClock();
        } catch {
          clockUsable = false;
        }
      }
      if (!clockUsable) completedAt = new Date().toISOString();
      if (clockUsable) {
        try {
          ended = clock.now();
        } catch {
          clockUsable = false;
        }
      }
      if (!clockUsable) ended = performance.now();
      const latencyMs = clockUsable && Number.isFinite(ended - started) ? Math.max(0, ended - started) : 0;
      finished = {
        evaluationId, startedAt, completedAt, latencyMs, status, questionCount, usage,
        ...(errorCategory ? { errorCategory } : {}),
      };
      return finished;
    },
  };
}
