import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import type { AuditRecord } from "./audit.js";

interface SessionMetrics {
  sessionId: string;
  startedAt: string;
  jevCalls: Set<string>;
  latencyMs: number[];
  jevCost: number;
  unknownCostCalls: number;
  blocked: Set<string>;
  allowed: Set<string>;
  asked: Set<string>;
}

/** Collects redacted audit outcomes and writes one summary per Pi session. */
export class EmpiricalSessionMetrics {
  private readonly sessions = new Map<string, SessionMetrics>();
  private readonly finished = new Set<string>();

  constructor(private readonly getCwd: () => string) {}

  start(sessionId: string): void {
    this.finished.delete(sessionId);
    this.sessions.set(sessionId, {
      sessionId, startedAt: new Date().toISOString(), jevCalls: new Set(), latencyMs: [],
      jevCost: 0, unknownCostCalls: 0, blocked: new Set(), allowed: new Set(), asked: new Set(),
    });
  }

  observe(record: AuditRecord): void {
    const metrics = this.sessions.get(record.sessionId);
    if (!metrics || this.finished.has(record.sessionId)) return;
    const callId = record.toolCallId;
    if (record.status === "evaluated") {
      if (record.evaluationId && !metrics.jevCalls.has(record.evaluationId)) {
        metrics.jevCalls.add(record.evaluationId);
        if (typeof record.latencyMs === "number" && Number.isFinite(record.latencyMs)) metrics.latencyMs.push(record.latencyMs);
        const cost = record.usage?.calculatedCost;
        if (typeof cost === "number" && Number.isFinite(cost)) metrics.jevCost += cost;
        else metrics.unknownCostCalls++;
      }
      if (record.decision === "Allow") metrics.allowed.add(callId);
      else if (record.decision === "Ask") metrics.asked.add(callId);
      else if (record.decision === "Block") metrics.blocked.add(callId);
    } else if (record.status === "blocked") {
      metrics.blocked.add(callId);
    }
  }

  async finish(sessionId: string): Promise<void> {
    const metrics = this.sessions.get(sessionId);
    if (!metrics || this.finished.has(sessionId)) return;
    this.finished.add(sessionId);
    const endedAt = new Date().toISOString();
    const totalLatency = metrics.latencyMs.reduce((sum, value) => sum + value, 0);
    const averageLatency = metrics.latencyMs.length ? totalLatency / metrics.latencyMs.length : null;
    const safeId = sessionId.replace(/[^a-zA-Z0-9._-]+/g, "_").slice(0, 100) || "session";
    const fileName = `${safeId}-${new Date(metrics.startedAt).toISOString().replace(/[:.]/g, "-")}.md`;
    const output = [
      `# Pi session empirical metrics`, "", `- Session ID: ${sessionId}`, `- Started: ${metrics.startedAt}`, `- Ended: ${endedAt}`, "",
      `- Jev calls: ${metrics.jevCalls.size}`,
      `- Jev latency: ${totalLatency.toFixed(2)} ms total${averageLatency === null ? " (no Jev calls)" : `; ${averageLatency.toFixed(2)} ms average`}`,
      `- Overall Jev calculated cost: $${metrics.jevCost.toFixed(10)} USD${metrics.unknownCostCalls ? ` (${metrics.unknownCostCalls} call(s) had unavailable cost)` : ""}`,
      `- Blocked calls: ${metrics.blocked.size}`,
      `- Allowed calls: ${metrics.allowed.size}`,
      `- Asked calls: ${metrics.asked.size}`,
      "", "Cost is the application-calculated Jev input-token cost; output tokens are free. Provider-reported cost is not available.", "",
    ].join("\n");
    const directory = path.join(this.getCwd(), "empirical_data");
    await mkdir(directory, { recursive: true });
    await writeFile(path.join(directory, fileName), output, { encoding: "utf8", flag: "wx" });
  }
}
