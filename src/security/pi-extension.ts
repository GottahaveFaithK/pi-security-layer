import type { ExtensionAPI, ExtensionContext, ToolCallEvent, ToolExecutionEndEvent } from "@earendil-works/pi-coding-agent";
import { createEditToolDefinition, createReadToolDefinition, createWriteToolDefinition } from "@earendil-works/pi-coding-agent";
import { createFileAuditWriter } from "./audit.js";
import { extractObjective, SecurityPipeline } from "./pipeline.js";
import { createSecurityWrappedTool } from "./tool-override.js";
import { createControlledBashTool } from "./bash-tool.js";

/** Replacement definitions intercept Pi's final ToolDefinition.execute() boundary.
 * Bash is executed by the extension-owned descriptor executor, never Pi's
 * default Bash implementation. */
export const SUPPORTED_TOOLS = new Set(["read", "write", "edit", "bash"]);

export function createToolCallHandler() {
  return async (event: ToolCallEvent) => {
    if (SUPPORTED_TOOLS.has(event.toolName)) return undefined;
    return { block: true, reason: `The security layer does not support the ${event.toolName} tool path.` };
  };
}

export default function securityLayer(pi: ExtensionAPI): void {
  const pipeline = new SecurityPipeline({
    audit: createFileAuditWriter(() => process.cwd()),
    approvalSupported: true,
    // The wrapper invokes this with the immutable, final execute() snapshot.
    verifyFinalAction: (input) => ({
      // Re-read the live host session at the final approval check so a session
      // change while Pi's confirmation UI is open invalidates the approval.
      sessionId: input.getCurrentSessionId?.() ?? input.sessionId,
      toolCallId: input.toolCallId,
      toolName: input.toolName,
      cwd: input.cwd,
      input: input.input,
    }),
  });
  let taskSequence = 0;
  const cwd = process.cwd();
  for (const original of [
    createReadToolDefinition(cwd),
    createWriteToolDefinition(cwd),
    createEditToolDefinition(cwd),
  ] as any[]) {
    pi.registerTool(createSecurityWrappedTool(original, { pipeline }));
  }
  pi.registerTool(createControlledBashTool(cwd, pipeline, createFileAuditWriter(() => process.cwd())) as any);
  pi.on("tool_call", createToolCallHandler());
  pi.on("session_start", (_event, ctx) => {
    const sessionId = ctx.sessionManager.getSessionId();
    pipeline.startTask(sessionId, `task-${sessionId}-${++taskSequence}`);
  });
  // Pi has no dedicated task-transition event. Treat each new user-started
  // agent run as a task boundary; tool follow-up runs do not reset the task.
  pi.on("before_agent_start", (event, ctx) => {
    if (event.messageType !== "user") return;
    const sessionId = ctx.sessionManager.getSessionId();
    const objective = extractObjective(ctx.sessionManager.getBranch());
    pipeline.transitionTask(sessionId, `task-${sessionId}-${++taskSequence}`, objective);
  });
  pi.on("session_shutdown", (_event, ctx) => pipeline.invalidateSession(ctx.sessionManager.getSessionId()));
  pi.on("session_before_switch", (_event, ctx) => pipeline.invalidateSession(ctx.sessionManager.getSessionId()));
  pi.on("tool_execution_end", async (event: ToolExecutionEndEvent, ctx: ExtensionContext) => {
    await pipeline.executionEnd({
      sessionId: ctx.sessionManager.getSessionId(), toolCallId: event.toolCallId,
      toolName: event.toolName, durationMs: event.durationMs, isError: event.isError,
      result: event.result, cwd: ctx.cwd,
    });
  });
}
