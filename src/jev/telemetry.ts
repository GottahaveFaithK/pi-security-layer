import { performance } from "node:perf_hooks";
import type { TelemetryRecord, UsageTelemetry } from "./types.js";

export const unavailableUsage = (): UsageTelemetry => ({
  inputTokens: null, outputTokens: null, providerCost: null, calculatedCost: null, estimatedCost: null,
  costUnavailableReason: "The verified System One response reports token usage only; provider pricing/cost is not returned.",
});

export interface TelemetryClock { now(): number; wallClock(): string; }
export const systemClock: TelemetryClock = { now: () => performance.now(), wallClock: () => new Date().toISOString() };

export class TelemetryTimer {
  readonly evaluationId: string;
  readonly startedAt: string;
  private readonly started: number;
  constructor(private readonly clock: TelemetryClock = systemClock, evaluationId = crypto.randomUUID()) {
    this.evaluationId = evaluationId;
    this.startedAt = clock.wallClock();
    this.started = clock.now();
  }
  finish(status: "success" | "failure", questionCount: number, usage: UsageTelemetry, errorCategory?: string): TelemetryRecord {
    return {
      evaluationId: this.evaluationId, startedAt: this.startedAt, completedAt: this.clock.wallClock(),
      latencyMs: Math.max(0, this.clock.now() - this.started), status, questionCount, usage,
      ...(errorCategory ? { errorCategory } : {}),
    };
  }
}
