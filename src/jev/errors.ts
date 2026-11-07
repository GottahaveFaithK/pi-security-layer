import type { TelemetryRecord } from "./types.js";

export type JevErrorCategory = "invalid_input" | "configuration" | "authentication" | "timeout" | "network" | "rate_limit" | "service" | "validation";

export class JevEvaluationError extends Error {
  readonly category: JevErrorCategory;
  readonly status?: number;
  readonly requestId?: string;
  telemetry?: TelemetryRecord;

  constructor(category: JevErrorCategory, message: string, options: { status?: number; requestId?: string } = {}) {
    // Never retain provider/SDK errors: they may expose response bodies, headers,
    // request metadata, or sensitive provider diagnostics through Error.cause.
    super(message);
    this.name = "JevEvaluationError";
    this.category = category;
    this.status = options.status;
    this.requestId = options.requestId;
  }
}

/** Returns a deliberately generic message; provider error text may contain sensitive data. */
export function safeMessage(_error: unknown): string {
  return "Unexpected provider failure";
}
