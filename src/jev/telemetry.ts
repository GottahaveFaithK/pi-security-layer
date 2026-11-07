import { performance } from "node:perf_hooks";
import type { TelemetryRecord, UsageTelemetry } from "./types.js";

export const unavailableUsage = (): UsageTelemetry => ({
  inputTokens: null, outputTokens: null, providerCost: null, calculatedCost: null, estimatedCost: null,
  costUnavailableReason: "The verified System One response reports token usage only; provider pricing/cost is not returned.",
});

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
