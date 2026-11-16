import { spawn as nodeSpawn, type ChildProcess } from "node:child_process";
import { kill as killProcess } from "node:process";
import { descriptorFingerprint, type BashExecutionDescriptor } from "./bash-descriptor.js";
import type { AuditWriter } from "./pipeline.js";

export type BashLifecycleStatus = "admitted" | "spawn_attempted" | "spawn_failed" | "actually_spawned" | "completed" | "timed_out" | "cancelled" | "rejected";
export interface BashExecutionResult { status: "completed" | "timed_out" | "cancelled" | "spawn_failed" | "rejected"; exitCode?: number | null; stdout: string; stderr: string; durationMs: number; }
export interface BashExecutorOptions {
  audit?: AuditWriter;
  spawn?: typeof nodeSpawn;
  now?: () => number;
  /** Synchronously validates and consumes the exact descriptor admission. */
  beforeSpawn?: (descriptor: BashExecutionDescriptor) => boolean;
}

async function terminate(child: ChildProcess, descriptor: BashExecutionDescriptor, spawn: typeof nodeSpawn, recordHelper: (outcome: "created" | "failed", processId?: number) => Promise<void>): Promise<void> {
  if (!child.pid) return;
  if (descriptor.processTree === "taskkill" && descriptor.processControlPath && process.platform === "win32") {
    await new Promise<void>((resolve) => {
      let killer: ChildProcess;
      try {
        killer = spawn(descriptor.processControlPath!, ["/F", "/T", "/PID", String(child.pid)], { windowsHide: true, stdio: "ignore" });
      } catch {
        void recordHelper("failed").finally(resolve);
        return;
      }
      if (killer.pid === undefined) {
        killer.once("error", () => undefined);
        void recordHelper("failed").finally(resolve);
        return;
      }
      void recordHelper("created", killer.pid);
      killer.once("close", () => resolve());
      killer.once("error", () => resolve());
    });
  } else if (descriptor.processTree === "process-group" && process.platform !== "win32") {
    try { killProcess(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* already exited */ } }
  } else {
    try { child.kill("SIGKILL"); } catch { /* already exited */ }
  }
}

export class BashExecutor {
  constructor(private readonly options: BashExecutorOptions = {}) {}
  async execute(descriptor: BashExecutionDescriptor, signal?: AbortSignal): Promise<BashExecutionResult> {
    const audit = this.options.audit;
    const now = this.options.now ?? (() => Date.now());
    // Capture the approved descriptor identity before any asynchronous work.
    // The immutable descriptor and this recomputation together ensure that the
    // values passed to spawn cannot differ from the values admitted earlier.
    const approvedDescriptorFingerprint = descriptor.fingerprint;
    const nowDescriptorFingerprint = () => descriptorFingerprint(descriptor);
    const spawn = this.options.spawn ?? nodeSpawn;
    const started = now();
    const record = async (status: BashLifecycleStatus, extra: Record<string, unknown> = {}) => audit?.({ timestamp: new Date().toISOString(), status, sessionId: descriptor.sessionId, toolCallId: descriptor.toolCallId, toolName: descriptor.toolName, cwd: descriptor.cwd, actionFingerprint: descriptor.fingerprint, ...extra });
    await record("admitted");

    const deadline = descriptor.effectiveDeadlineMs;
    if (signal?.aborted || deadline !== undefined && now() >= deadline) {
      const status = signal?.aborted ? "cancelled" : "timed_out";
      await record(status, { reasonCode: status === "cancelled" ? "CANCELLED_BEFORE_SPAWN" : "TIMEOUT_BEFORE_SPAWN" });
      return { status, stdout: "", stderr: "", durationMs: now() - started };
    }
    const command = descriptor.commandPrefix ? `${descriptor.commandPrefix}\n${descriptor.command}` : descriptor.command;
    // Audit admission before the final boundary. This await is intentionally
    // before validation so cancellation/expiry during a delayed audit cannot
    // be ignored by the subsequent spawn.
    await record("spawn_attempted");
    // This callback is deliberately synchronous and is the last security
    // boundary before spawn(). No await or event-loop turn occurs between it
    // and spawn(). An executor without an admission validator is never
    // permitted to spawn.
    const finalDescriptorChecks = (): boolean => descriptor.toolName === "bash"
      && nowDescriptorFingerprint() === approvedDescriptorFingerprint
      && !signal?.aborted
      && (descriptor.effectiveDeadlineMs === undefined || now() < descriptor.effectiveDeadlineMs);
    if (!this.options.beforeSpawn || !finalDescriptorChecks() || !this.options.beforeSpawn(descriptor) || !finalDescriptorChecks()) {
      const terminalStatus: BashExecutionResult["status"] = signal?.aborted ? "cancelled" : descriptor.effectiveDeadlineMs !== undefined && now() >= descriptor.effectiveDeadlineMs ? "timed_out" : "rejected";
      await record(terminalStatus, { reasonCode: terminalStatus === "rejected" ? "FINAL_SECURITY_CHECK_FAILED" : terminalStatus === "cancelled" ? "CANCELLED_BEFORE_SPAWN" : "TIMEOUT_BEFORE_SPAWN", isError: true, terminalOutcome: terminalStatus });
      return { status: terminalStatus, stdout: "", stderr: "", durationMs: now() - started };
    }
    let child: ChildProcess;
    try {
      child = spawn(descriptor.shellPath, [...descriptor.shellArgs, command], { cwd: descriptor.cwd, env: { ...descriptor.environment }, shell: false, detached: descriptor.processTree === "process-group", windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    } catch {
      await record("spawn_failed", { reasonCode: "PROCESS_CREATION_FAILED", isError: true });
      return { status: "spawn_failed", stdout: "", stderr: "", durationMs: now() - started };
    }
    // Node reports a process-creation failure asynchronously. A child without
    // a PID is not evidence that a process was created; fail closed instead of
    // waiting for close and potentially reporting completion.
    if (child.pid === undefined) {
      // Consume a possible asynchronous creation error so the fail-closed
      // return does not leave an unhandled child-process event behind.
      child.once("error", () => undefined);
      await record("spawn_failed", { reasonCode: "NO_PROCESS_ID", isError: true });
      return { status: "spawn_failed", stdout: "", stderr: "", durationMs: now() - started };
    }
    await record("actually_spawned", { processId: child.pid });
    let stdout = "", stderr = "", timedOut = false, cancelled = false, spawnFailed = false;
    child.stdout?.on("data", data => { stdout += data.toString(); });
    child.stderr?.on("data", data => { stderr += data.toString(); });
    let timer: NodeJS.Timeout | undefined;
    let termination: Promise<void> | undefined;
    const recordHelper = async (outcome: "created" | "failed", processId?: number) => {
      await record("spawn_attempted", { processRole: "tree-kill-helper", helperOutcome: outcome, ...(processId === undefined ? {} : { processId }) });
    };
    const abort = () => { if (!cancelled && !timedOut) { cancelled = true; termination = terminate(child, descriptor, spawn, recordHelper); } };
    if (signal) { if (signal.aborted) abort(); else signal.addEventListener("abort", abort, { once: true }); }
    if (deadline !== undefined) timer = setTimeout(() => { if (!cancelled && !timedOut) { timedOut = true; termination = terminate(child, descriptor, spawn, recordHelper); } }, Math.max(0, deadline - now()));
    const result = await new Promise<{ code: number | null }>(resolve => {
      let settled = false;
      child.once("error", () => { if (!settled) { settled = true; spawnFailed = true; resolve({ code: null }); } });
      child.once("close", code => { if (!settled) { settled = true; resolve({ code }); } });
    });
    if (termination) await termination;
    if (timer) clearTimeout(timer);
    signal?.removeEventListener("abort", abort);
    if (spawnFailed) {
      await record("spawn_failed", { exitCode: result.code, durationMs: now() - started, isError: true, reasonCode: "PROCESS_CREATION_FAILED" });
      return { status: "spawn_failed", exitCode: result.code, stdout, stderr, durationMs: now() - started };
    }
    const status: BashExecutionResult["status"] = cancelled ? "cancelled" : timedOut ? "timed_out" : "completed";
    await record(status, { exitCode: result.code, durationMs: now() - started, isError: status !== "completed" || result.code !== 0, terminalOutcome: status });
    return { status, exitCode: result.code, stdout, stderr, durationMs: now() - started };
  }
}
