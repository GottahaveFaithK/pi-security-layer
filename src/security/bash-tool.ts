import { createBashToolDefinition } from "@earendil-works/pi-coding-agent";
import type { AgentToolResult, AgentToolUpdateCallback } from "@earendil-works/pi-agent-core";
import type { ExtensionToolContext, ToolDefinition } from "@earendil-works/pi-coding-agent";
import { bashApprovalDisplay, buildBashDescriptor } from "./bash-descriptor.js";
import { BashExecutor } from "./bash-executor.js";
import { actionFingerprint } from "./approval.js";
import { extractObjective, type AuditWriter, type SecurityPipeline, type TrustedExecutionBoundary } from "./pipeline.js";

export function createControlledBashTool(cwd: string, pipeline: SecurityPipeline, audit: AuditWriter, enabled = false): ToolDefinition<any, any, any> {
  const original = createBashToolDefinition(cwd) as ToolDefinition<any, any, any>;
  return {
    ...original,
    async execute(toolCallId: string, params: { command: string; timeout?: number }, signal: AbortSignal | undefined, onUpdate: AgentToolUpdateCallback<any> | undefined, ctx: ExtensionToolContext): Promise<AgentToolResult<any>> {
      if (!enabled) return { content: [{ type: "text", text: "Security layer blocked bash: controlled Bash is disabled by host configuration." }], isError: true, details: { securityBlocked: true, reasonCode: "CONTROLLED_BASH_DISABLED" } };
      let descriptor;
      try { descriptor = buildBashDescriptor({ sessionId: ctx.sessionManager.getSessionId(), toolCallId, command: params.command, cwd: ctx.cwd, timeoutSeconds: params.timeout ?? 120, environment: process.env }); }
      catch { return { content: [{ type: "text", text: "Security layer blocked bash: controlled shell unavailable or invalid descriptor." }], isError: true, details: { securityBlocked: true, reasonCode: "UNSUPPORTED_SHELL" } }; }
      let input: { command: string; timeout?: number } = { command: typeof params?.command === "string" ? params.command : "", ...(typeof params?.timeout === "number" ? { timeout: params.timeout } : {}) };
      let branch: readonly unknown[];
      try {
        input = JSON.parse(JSON.stringify(params));
        branch = structuredClone(ctx.sessionManager.getBranch());
      } catch {
        await pipeline.recordUnexpected({ sessionId: descriptor.sessionId, toolCallId, toolName: "bash", input, cwd: descriptor.cwd }, "Instruction context unavailable.");
        return { content: [{ type: "text", text: "Security layer blocked bash: the current instruction context is unavailable." }], isError: true, details: { securityBlocked: true, reasonCode: "INSUFFICIENT_INFORMATION" } };
      }
      const executionBoundary: TrustedExecutionBoundary = {
        wrapperId: "controlled-bash:v1", argumentsValidated: true, targetResolved: true,
        inputLimitBytes: 64 * 1024, outputLimitBytes: 512 * 1024, timeoutMs: Math.max(1, (descriptor.effectiveDeadlineMs ?? (Date.now() + 120_000)) - Date.now()),
        cancellation: descriptor.cancellation, descriptorFingerprint: descriptor.fingerprint,
        shellPath: descriptor.shellPath, processTree: descriptor.processTree,
      };
      const pipelineInput = { sessionId: descriptor.sessionId, toolCallId, toolName: "bash", input, cwd: descriptor.cwd, descriptorFingerprint: descriptor.fingerprint, executionBoundary, approvalDisplay: bashApprovalDisplay(descriptor), objective: extractObjective(branch), sessionBranch: branch, hasUI: ctx.hasUI, confirm: (title: string, message: string, opts?: { timeout?: number }) => ctx.ui.confirm(title, message, opts), chooseApproval: async (title: string, message: string, opts?: { timeout?: number }) => { if (typeof (ctx.ui as any).select !== "function") return (await ctx.ui.confirm(title, message, opts)) ? { mode: "once" as const } : { mode: "deny" as const }; const choice = await ctx.ui.select(title, ["Approve this exact command once", "Deny"], opts); return choice === "Approve this exact command once" ? { mode: "once" as const } : { mode: "deny" as const }; }, getCurrentSessionId: () => ctx.sessionManager.getSessionId() };
      let result;
      try {
        result = await pipeline.preflight(pipelineInput);
      } catch {
        await pipeline.recordUnexpected(pipelineInput, "Unexpected security-layer exception.");
        return { content: [{ type: "text", text: "Security layer blocked bash: unexpected security-layer failure." }], isError: true, details: { securityBlocked: true, reasonCode: "UNEXPECTED_EXCEPTION" } };
      }
      const expected = actionFingerprint({ sessionId: descriptor.sessionId, toolCallId, toolName: "bash", cwd: descriptor.cwd, input, bindingFingerprint: descriptor.fingerprint });
      if (!(result.admission === "allow" || result.admission === "ask-approved") || result.actionFingerprint !== expected || result.finalActionVerified !== true) return { content: [{ type: "text", text: `Security layer blocked bash: ${result.decision.explanation}` }], isError: true, details: { securityBlocked: true, reasonCode: result.decision.reasonCode } };
      if (signal?.aborted || !(await pipeline.verifyFinalAction(pipelineInput))) return { content: [{ type: "text", text: "Security layer blocked bash: final identity check failed." }], isError: true, details: { securityBlocked: true, reasonCode: "INPUT_INTEGRITY_UNVERIFIED" } };
      const execution = await new BashExecutor({ audit, beforeSpawn: () => {
        // This synchronous callback is the authoritative last check. It
        // re-reads the live session identity and effective deadline immediately
        // before consuming the one-time admission and calling spawn().
        if (signal?.aborted || (descriptor.effectiveDeadlineMs !== undefined && Date.now() >= descriptor.effectiveDeadlineMs)) return false;
        if (ctx.sessionManager.getSessionId() !== descriptor.sessionId) return false;
        if (descriptor.toolName !== "bash" || pipelineInput.toolCallId !== toolCallId) return false;
        let currentBranch: readonly unknown[];
        try { currentBranch = structuredClone(ctx.sessionManager.getBranch()); }
        catch { return false; }
        if (!pipeline.isAdmissionValid(pipelineInput, expected, currentBranch)) return false;
        return pipeline.consumeAdmission(pipelineInput, expected, currentBranch);
      } }).execute(descriptor, signal);
      const commandOutcome = execution.status === "completed"
        ? execution.exitCode === 0 ? "" : `\nCommand exited with code ${execution.exitCode}.`
        : `\nCommand ${execution.status}.`;
      const text = `${execution.stdout}${execution.stderr}${commandOutcome}`;
      onUpdate?.({ content: [{ type: "text", text }], details: undefined });
      return { content: [{ type: "text", text: text || "(no output)" }], isError: execution.status !== "completed" || execution.exitCode !== 0, details: { status: execution.status, exitCode: execution.exitCode } };
    },
  };
}
