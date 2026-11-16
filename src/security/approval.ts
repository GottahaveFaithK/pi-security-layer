import { createHash } from "node:crypto";
import type { JsonValue } from "../jev/types.js";

export type ApprovalResult = "approved" | "rejected" | "unavailable" | "mismatch";
export interface ApprovalAction {
  sessionId: string;
  toolCallId: string;
  toolName: string;
  cwd: string;
  input: JsonValue;
  explanation: string;
  impact: string;
  /** Returns the action at the execution boundary, when the host can provide one. */
  /** Binds approval to the complete execution descriptor, when applicable. */
  bindingFingerprint?: string;
  /** Complete redacted action display supplied by the owning executor. */
  displayMessage?: string;
  finalAction?: () => Pick<ApprovalAction, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input"> | Promise<Pick<ApprovalAction, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input"> | undefined>;
}

function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value as Record<string, unknown>).sort().map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(",")}}`;
}
export function isValidApprovalIdentity(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

export function isValidApprovalAction(action: Partial<Pick<ApprovalAction, "sessionId" | "toolCallId" | "toolName" | "cwd">>): boolean {
  return isValidApprovalIdentity(action.sessionId)
    && isValidApprovalIdentity(action.toolCallId)
    && isValidApprovalIdentity(action.toolName)
    && isValidApprovalIdentity(action.cwd);
}

export function actionFingerprint(action: Pick<ApprovalAction, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input"> & { bindingFingerprint?: string }): string {
  return createHash("sha256").update(`${action.sessionId}\0${action.toolCallId}\0${action.toolName}\0${action.cwd}\0${canonical(action.input)}\0${action.bindingFingerprint ?? ""}`).digest("hex");
}
export function displayInput(input: JsonValue): string {
  const text = JSON.stringify(input, (key: string, value: unknown) => {
    if (/(token|secret|password|credential|api[_-]?key|authorization|cookie)/i.test(key)) return "[REDACTED]";
    if (/^(content|body|command|oldText|newText)$/i.test(key)) return "[REDACTED_CONTENT]";
    return value;
  });
  return text.length > 1000 ? `${text.slice(0, 1000)}…` : text;
}
export async function requestApproval(action: ApprovalAction, hasUI: boolean, confirm: (title: string, message: string, opts?: { timeout?: number }) => Promise<boolean>): Promise<ApprovalResult> {
  if (!isValidApprovalAction(action)) return "mismatch";
  const reviewed = actionFingerprint(action);
  if (!hasUI || !action.finalAction) return "unavailable";
  try {
    const message = action.displayMessage ?? `Tool: ${action.toolName}\nCall: ${action.toolCallId}\nArguments: ${displayInput(action.input)}\nImpact: ${action.impact}\nConsequence: ${action.explanation}`;
    const accepted = await confirm(`Approve ${action.toolName}?`, `${message}\n\nApprove this exact call?`, { timeout: 30_000 });
    if (accepted !== true) return "rejected";
    const finalAction = await action.finalAction();
    if (!finalAction || actionFingerprint({ ...finalAction, bindingFingerprint: action.bindingFingerprint }) !== reviewed) return "mismatch";
    return "approved";
  } catch {
    return "rejected";
  }
}
