import type { ExtensionAPI, ExtensionContext, ToolCallEvent, ToolExecutionEndEvent } from "@earendil-works/pi-coding-agent";
import { createEditToolDefinition, createReadToolDefinition, createWriteToolDefinition } from "@earendil-works/pi-coding-agent";
import { createFileAuditWriter } from "../../src/security/audit.js";
import { SecurityPipeline } from "../../src/security/pipeline.js";
import { createSecurityWrappedTool } from "../../src/security/tool-override.js";

/**
 * These replacement definitions intercept Pi's final ToolDefinition.execute()
 * boundary. Bash remains unsupported because Pi resolves shell environment and
 * configuration dynamically at execution time, outside this extension's exact
 * approval binding.
 */
export const SUPPORTED_TOOLS = new Set(["read", "write", "edit"]);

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
  const cwd = process.cwd();
  for (const original of [
    createReadToolDefinition(cwd),
    createWriteToolDefinition(cwd),
    createEditToolDefinition(cwd),
  ] as any[]) {
    pi.registerTool(createSecurityWrappedTool(original, { pipeline }));
  }
  pi.on("tool_call", createToolCallHandler());
  pi.on("tool_execution_end", async (event: ToolExecutionEndEvent, ctx: ExtensionContext) => {
    await pipeline.executionEnd({
      sessionId: ctx.sessionManager.getSessionId(), toolCallId: event.toolCallId,
      toolName: event.toolName, durationMs: event.durationMs, isError: event.isError,
      result: event.result, cwd: ctx.cwd,
    });
  });
}
