import type { AgentToolResult, AgentToolUpdateCallback } from "@earendil-works/pi-agent-core";
import type { ExtensionToolContext, ToolDefinition } from "@earendil-works/pi-coding-agent";
import type { JsonValue } from "../jev/types.js";
import { actionFingerprint } from "./approval.js";
import { extractObjective, SecurityPipeline, type PipelineInput } from "./pipeline.js";

function snapshot(value: unknown): JsonValue {
  return JSON.parse(JSON.stringify(value)) as JsonValue;
}

function freeze(value: unknown): void {
  if (!value || typeof value !== "object" || Object.isFrozen(value)) return;
  Object.freeze(value);
  for (const child of Object.values(value as Record<string, unknown>)) freeze(child);
}

export interface SecurityWrappedToolOptions {
  pipeline: SecurityPipeline;
}

/**
 * Wraps a Pi ToolDefinition at its execution boundary. The params received here
 * are the final validated parameters selected by Pi, so the reviewed snapshot is
 * the same value passed to the original executor.
 */
export function createSecurityWrappedTool<TDetails = unknown, TState = unknown>(
  original: ToolDefinition<any, TDetails, TState>,
  options: SecurityWrappedToolOptions,
): ToolDefinition<any, TDetails, TState> {
  return {
    ...original,
    async execute(toolCallId: string, params: any, signal: AbortSignal | undefined, onUpdate: AgentToolUpdateCallback<TDetails> | undefined, ctx: ExtensionToolContext): Promise<AgentToolResult<TDetails>> {
      const reviewedInput = snapshot(params);
      freeze(reviewedInput);
      const base: PipelineInput = {
        sessionId: ctx.sessionManager.getSessionId(),
        toolCallId,
        toolName: original.name,
        input: reviewedInput,
        cwd: ctx.cwd,
        objective: extractObjective(ctx.sessionManager.getBranch()),
        hasUI: ctx.hasUI,
        confirm: (title, message, opts) => ctx.ui.confirm(title, message, opts),
      };
      const fingerprint = actionFingerprint({ toolCallId, toolName: original.name, input: reviewedInput });
      let result;
      try {
        result = await options.pipeline.preflight(base);
      } catch (error) {
        await options.pipeline.recordUnexpected(base, "Unexpected security-layer exception.");
        return {
          content: [{ type: "text", text: `Security layer blocked ${original.name}: unexpected security-layer failure.` }],
          details: { securityBlocked: true, reasonCode: "UNEXPECTED_EXCEPTION" } as TDetails,
          isError: true,
        };
      }
      const admitted = result.admission === "allow" || result.admission === "ask-approved";
      if (!admitted || result.actionFingerprint !== fingerprint || result.finalActionVerified !== true) {
        return {
          content: [{ type: "text", text: `Security layer blocked ${original.name}: ${result.decision.explanation}` }],
          details: { securityBlocked: true, reasonCode: result.decision.reasonCode } as TDetails,
          isError: true,
        };
      }
      return original.execute(toolCallId, reviewedInput, signal, onUpdate, ctx);
    },
  };
}