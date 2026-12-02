import { appendFile, mkdir } from "node:fs/promises";
import path from "node:path";
import type { TelemetryRecord, UsageTelemetry } from "../jev/types.js";

export type AuditStatus = "attempted" | "evaluated" | "approved" | "rejected" | "blocked" | "executed" | "admitted" | "spawn_attempted" | "spawn_failed" | "actually_spawned" | "completed" | "timed_out" | "cancelled";
export interface AuditRecord {
  timestamp: string;
  status: AuditStatus;
  sessionId: string;
  toolCallId: string;
  toolName: string;
  decision?: string;
  reasonCode?: string;
  reason?: string;
  /** Non-sensitive assessment categories explaining an uncertainty Ask. */
  diagnosticFactors?: string[];
  parentToolCallId?: string;
  evaluationId?: string;
  actionFingerprint?: string;
  latencyMs?: number;
  usage?: UsageTelemetry;
  telemetryStatus?: TelemetryRecord["status"];
  /** Invocation lifecycle, separate from provider telemetry which exists only after evaluate(). */
  jevStatus?: "not_invoked" | "returned" | "failed" | "skipped_missing_context";
  errorCategory?: string;
  durationMs?: number;
  isError?: boolean;
  cwd?: string;
  arguments?: unknown;
  processId?: number;
  exitCode?: number | null;
  terminalOutcome?: string;
  /** Evidence for executor-owned helper processes, such as Windows tree termination. */
  processRole?: "target" | "tree-kill-helper";
  helperOutcome?: "created" | "failed";
  taskId?: string;
  approvalMode?: "once" | "scope";
  approvalScopeId?: string;
  approvalExpiresAt?: number;
  scopeMatch?: boolean;
  scopeMismatchReason?: string;
}

const SENSITIVE_KEY = /(token|secret|password|credential|api[_-]?key|authorization|cookie)/i;
const CONTENT_KEY = /^(content|body|command|oldText|newText)$/i;
function redact(value: unknown, key = ""): unknown {
  if (SENSITIVE_KEY.test(key)) return "[REDACTED]";
  if (CONTENT_KEY.test(key)) return "[REDACTED_CONTENT]";
  if (Array.isArray(value)) return value.map((item) => redact(item));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([childKey, child]) => [childKey, redact(child, childKey)]));
  }
  if (typeof value === "string" && value.length > 512) return `${value.slice(0, 512)}…`;
  return value;
}

export function redactAuditRecord(record: AuditRecord): AuditRecord {
  return { ...record, ...(record.arguments === undefined ? {} : { arguments: redact(record.arguments) }) };
}

export function createFileAuditWriter(getCwd: () => string): (record: AuditRecord) => Promise<void> {
  let queue = Promise.resolve();
  return async (record) => {
    const target = path.join(record.cwd ?? getCwd(), ".pi", "security-audit.jsonl");
    const write = queue.then(async () => {
      await mkdir(path.dirname(target), { recursive: true });
      await appendFile(target, `${JSON.stringify(redactAuditRecord(record))}\n`, "utf8");
    });
    queue = write.catch(() => undefined);
    await write;
  };
}
