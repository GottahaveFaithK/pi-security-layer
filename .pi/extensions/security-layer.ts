import { appendFile, mkdir } from "node:fs/promises";
import path from "node:path";
import type { ExtensionAPI, ExtensionContext, ToolCallEvent } from "@earendil-works/pi-coding-agent";
//update nodes

const BLOCK_MARKER = "__PHASE1_BLOCK__";
const OBJECTIVE_NOTE = "Original user objective is not directly exposed by tool_call.";

let auditQueue: Promise<void> = Promise.resolve();

type Decision =
  | { decision: "allow"; reason: string }
  | { decision: "block"; reason: string };

/** Temporary Phase 1 policy. Replace this function with the real policy later. */
function decide(input: unknown): Decision {
  const serialized = JSON.stringify(input);
  if (serialized.includes(BLOCK_MARKER)) {
    return {
      decision: "block",
      reason: `Tool arguments contain the temporary ${BLOCK_MARKER} test marker.`,
    };
  }
  return { decision: "allow", reason: "Temporary Phase 1 policy allows this call." };
}

function auditPath(ctx: ExtensionContext): string {
  return path.join(ctx.sessionManager.getCwd(), ".pi", "security-audit.jsonl");
}

async function appendAudit(ctx: ExtensionContext, record: Record<string, unknown>): Promise<void> {
  const target = auditPath(ctx);
  const write = auditQueue.then(async () => {
    await mkdir(path.dirname(target), { recursive: true });
    await appendFile(target, `${JSON.stringify(record)}\n`, "utf8");
  });
  // Keep later calls usable after a failed write while preserving this call's failure.
  auditQueue = write.catch(() => undefined);
  await write;
}

export default function securityLayer(pi: ExtensionAPI): void {
  pi.on("tool_call", async (event: ToolCallEvent, ctx: ExtensionContext) => {
    const decision = decide(event.input);
    const sessionFile = ctx.sessionManager.getSessionFile();
    const record = {
      timestamp: new Date().toISOString(),
      toolName: event.toolName,
      arguments: event.input,
      callId: event.toolCallId,
      ...(event.parentToolCallId ? { parentCallId: event.parentToolCallId } : {}),
      sessionId: ctx.sessionManager.getSessionId(),
      ...(sessionFile ? { sessionFile } : {}),
      cwd: ctx.sessionManager.getCwd(),
      decision: decision.decision,
      reason: decision.reason,
      objectiveContext: OBJECTIVE_NOTE,
    };

    // A failed audit write throws; Pi's documented fail-safe then blocks the call.
    await appendAudit(ctx, record);

    if (decision.decision === "block") {
      return { block: true, reason: decision.reason };
    }
    return undefined;
  });
}
