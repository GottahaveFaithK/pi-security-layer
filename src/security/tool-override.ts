import type { AgentToolResult, AgentToolUpdateCallback } from "@earendil-works/pi-agent-core";
import type { ExtensionToolContext, ToolDefinition } from "@earendil-works/pi-coding-agent";
import type { JsonValue } from "../jev/types.js";
import { actionFingerprint, isValidApprovalAction } from "./approval.js";
import { extractObjective, SecurityPipeline, type PipelineInput, type TrustedExecutionBoundary } from "./pipeline.js";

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
  /** Host-owned execution facts for custom/unfamiliar tools. */
  executionBoundary?: TrustedExecutionBoundary | ((input: PipelineInput) => TrustedExecutionBoundary | undefined);
  /** Registry owned by the current extension registration. */
  registry?: SecurityToolRegistry;
}

/** Registration-local identity prevents one extension instance from trusting a
 * later replacement merely because it reuses a tool name. */
export type SecurityToolRegistry = Set<string>;
export function createSecurityToolRegistry(): SecurityToolRegistry { return new Set<string>(); }
const defaultRegistry = createSecurityToolRegistry();
export function isSecurityWrappedTool(name: string, registry: SecurityToolRegistry = defaultRegistry): boolean {
  return registry.has(name);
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
  (options.registry ?? defaultRegistry).add(original.name);
  return {
    ...original,
    async execute(toolCallId: string, params: any, signal: AbortSignal | undefined, onUpdate: AgentToolUpdateCallback<TDetails> | undefined, ctx: ExtensionToolContext): Promise<AgentToolResult<TDetails>> {
      let base: PipelineInput;
      let reviewedInput: JsonValue = null;
      try {
        reviewedInput = snapshot(params);
        freeze(reviewedInput);
        const branch = structuredClone(ctx.sessionManager.getBranch());
        base = {
          sessionId: ctx.sessionManager.getSessionId(),
          toolCallId,
          toolName: original.name,
          input: reviewedInput,
          cwd: ctx.cwd,
          objective: extractObjective(branch),
          sessionBranch: branch,
          hasUI: ctx.hasUI,
          confirm: (title, message, opts) => ctx.ui.confirm(title, message, opts),
          chooseApproval: async (title, message, opts) => {
            if (typeof (ctx.ui as any).select !== "function") return (await ctx.ui.confirm(title, message, opts)) ? { mode: "once" } : { mode: "deny" };
            const choice = await ctx.ui.select(title, ["Approve once", "Approve scope", "Deny"], opts);
            return choice === "Approve scope" ? { mode: "scope" } : choice === "Approve once" ? { mode: "once" } : { mode: "deny" };
          },
          getCurrentSessionId: () => ctx.sessionManager.getSessionId(),
        };
        const boundary = typeof options.executionBoundary === "function"
          ? options.executionBoundary(base)
          : options.executionBoundary;
        if (boundary) base.executionBoundary = boundary;
        if (!isValidApprovalAction(base)) throw new Error("invalid execution identity");
      } catch {
        base = {
          sessionId: "[unavailable]", toolCallId: typeof toolCallId === "string" && toolCallId.trim() ? toolCallId : "[unavailable]",
          toolName: original.name || "[unavailable]", input: reviewedInput, cwd: "[unavailable]",
          objective: null, hasUI: false, confirm: async () => false,
        };
        await options.pipeline.recordUnexpected(base, "Unexpected security-layer exception.");
        return {
          content: [{ type: "text", text: `Security layer blocked ${original.name}: unexpected security-layer failure.` }],
          details: { securityBlocked: true, reasonCode: "UNEXPECTED_EXCEPTION" } as TDetails,
          isError: true,
        };
      }
      const fingerprint = actionFingerprint({ sessionId: base.sessionId, toolCallId, toolName: original.name, cwd: base.cwd, input: reviewedInput });
      let result;
      try {
        result = await options.pipeline.preflight(base);
      } catch {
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
      // Revalidate once more after approval/audit awaits and immediately before
      // delegation. This closes the window in which the host session could
      // change after the approval check but before the original executor runs.
      if (options.pipeline.verifyFinalAction && !(await options.pipeline.verifyFinalAction(base))) {
        await options.pipeline.recordFinalActionMismatch(base);
        return {
          content: [{ type: "text", text: `Security layer blocked ${original.name}: the final tool-call identity changed before execution.` }],
          details: { securityBlocked: true, reasonCode: "INPUT_INTEGRITY_UNVERIFIED" } as TDetails,
          isError: true,
        };
      }
      let currentBranch: readonly unknown[];
      try { currentBranch = structuredClone(ctx.sessionManager.getBranch()); }
      catch {
        await options.pipeline.recordFinalActionMismatch(base);
        return {
          content: [{ type: "text", text: `Security layer blocked ${original.name}: the current instruction context is unavailable.` }],
          details: { securityBlocked: true, reasonCode: "INSUFFICIENT_INFORMATION" } as TDetails,
          isError: true,
        };
      }
      if (typeof options.pipeline.isAdmissionValid === "function" && !options.pipeline.isAdmissionValid(base, fingerprint, currentBranch)) {
        await options.pipeline.recordFinalActionMismatch(base);
        return {
          content: [{ type: "text", text: `Security layer blocked ${original.name}: the instruction context changed before execution.` }],
          details: { securityBlocked: true, reasonCode: "INSUFFICIENT_INFORMATION" } as TDetails,
          isError: true,
        };
      }
      // Pi executors derive filesystem and shell behavior from ctx.cwd. Pass a
      // call-local context so mutations to the live context while approval is
      // pending cannot redirect the admitted action.
      const executionContext = { ...ctx, cwd: base.cwd };
      return original.execute(toolCallId, reviewedInput, signal, onUpdate, executionContext);
    },
  };
}