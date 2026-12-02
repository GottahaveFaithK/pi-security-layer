import type { ExtensionAPI, ExtensionContext, ToolCallEvent, ToolExecutionEndEvent } from "@earendil-works/pi-coding-agent";
import { createEditToolDefinition, createReadToolDefinition, createWriteToolDefinition } from "@earendil-works/pi-coding-agent";
import { createFileAuditWriter } from "./audit.js";
import { extractObjective, SecurityPipeline } from "./pipeline.js";
import { isTaskClarification } from "./instruction-context.js";
import { createSecurityToolRegistry, createSecurityWrappedTool, isSecurityWrappedTool, type SecurityToolRegistry } from "./tool-override.js";
import { createControlledBashTool } from "./bash-tool.js";
import { createSelfProtectionPolicy } from "./self-protection.js";
import { EmpiricalSessionMetrics } from "./empirical-data.js";

/** Replacement definitions intercept Pi's final ToolDefinition.execute() boundary.
 * Bash is executed by the extension-owned descriptor executor, never Pi's
 * default Bash implementation. */
export const SUPPORTED_TOOLS = new Set(["read", "write", "edit", "bash"]);

/** Controlled Bash is enabled by default; setting the explicit disable switch
 * to "1" blocks its executor without enabling Pi's unrestricted Bash path. */
export function controlledBashEnabled(environment: NodeJS.ProcessEnv = process.env): boolean {
  return environment.PI_SECURITY_DISABLE_CONTROLLED_BASH !== "1";
}

export function objectiveFromIncomingPrompt(branch: readonly unknown[], prompt: string): string | null {
  return extractObjective([...branch, {
    type: "message",
    message: { role: "user", content: [{ type: "text", text: prompt }] },
  }]);
}

export function createToolCallHandler(registry?: SecurityToolRegistry) {
  return async (event: ToolCallEvent) => {
    // A tool name is not evidence of safety. Built-ins and custom tools are
    // admitted here only when their execute() path was registered through the
    // security wrapper, which supplies the pipeline with trusted boundary
    // facts. An unwrapped host tool fails closed rather than bypassing Jev.
    if (SUPPORTED_TOOLS.has(event.toolName) || isSecurityWrappedTool(event.toolName, registry)) return undefined;
    return { block: true, reason: `The security layer does not support ${event.toolName} without a trusted execution boundary.` };
  };
}

export default function securityLayer(pi: ExtensionAPI): void {
  const metrics = new EmpiricalSessionMetrics(() => process.cwd());
  const fileAudit = createFileAuditWriter(() => process.cwd());
  const registry = createSecurityToolRegistry();
  const pipeline = new SecurityPipeline({
    audit: async (record) => { metrics.observe(record); await fileAudit(record); },
    approvalSupported: true,
    selfProtection: createSelfProtectionPolicy(process.cwd()),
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
    pi.registerTool(createSecurityWrappedTool(original, { pipeline, registry }));
  }
  pi.registerTool(createControlledBashTool(cwd, pipeline, createFileAuditWriter(() => process.cwd()), controlledBashEnabled()) as any);
  pi.on("tool_call", createToolCallHandler(registry));
  pi.on("session_start", (_event, ctx) => {
    const sessionId = ctx.sessionManager.getSessionId();
    metrics.start(sessionId);
    pipeline.startTask(sessionId, `task-${sessionId}-${++taskSequence}`);
  });
  // Pi has no dedicated task-transition event. This heuristic only controls
  // task-local approval-scope lifetime; it never filters user-message context.
  // The pipeline rebuilds Jev's bounded transcript from the live branch and
  // preserves a separate bounded execution history across task transitions.
  pi.on("before_agent_start", (event, ctx) => {
    if (event.messageType !== "user") return;
    const sessionId = ctx.sessionManager.getSessionId();
    const branch = ctx.sessionManager.getBranch();
    if (isTaskClarification(event.prompt, branch)) return;
    // before_agent_start runs before Pi appends the incoming prompt to its
    // branch. Include the event prompt when establishing this task's objective.
    const objective = objectiveFromIncomingPrompt(branch, event.prompt);
    pipeline.transitionTask(sessionId, `task-${sessionId}-${++taskSequence}`, objective);
  });
  pi.on("session_shutdown", async (_event, ctx) => {
    const sessionId = ctx.sessionManager.getSessionId();
    pipeline.invalidateSession(sessionId);
    await metrics.finish(sessionId);
  });
  pi.on("session_before_switch", async (_event, ctx) => {
    const sessionId = ctx.sessionManager.getSessionId();
    pipeline.invalidateSession(sessionId);
    await metrics.finish(sessionId);
  });
  pi.on("tool_execution_end", async (event: ToolExecutionEndEvent, ctx: ExtensionContext) => {
    await pipeline.executionEnd({
      sessionId: ctx.sessionManager.getSessionId(), toolCallId: event.toolCallId,
      toolName: event.toolName, durationMs: event.durationMs, isError: event.isError,
      result: event.result, cwd: ctx.cwd,
    });
  });
}
