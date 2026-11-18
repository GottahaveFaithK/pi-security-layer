import { createHash } from "node:crypto";
import type { JsonValue } from "../jev/types.js";

export type ApprovalMode = "once" | "scope";
export type ApprovalResult = "approved" | "rejected" | "unavailable" | "mismatch";
export interface ApprovalChoice { mode: ApprovalMode | "deny"; }
export function isValidApprovalChoice(value: unknown): value is ApprovalChoice {
  return typeof value === "object" && value !== null && "mode" in value
    && ((value as { mode?: unknown }).mode === "once"
      || (value as { mode?: unknown }).mode === "scope"
      || (value as { mode?: unknown }).mode === "deny");
}
export interface ApprovalAction {
  sessionId: string;
  taskId?: string;
  toolCallId: string;
  toolName: string;
  cwd: string;
  input: JsonValue;
  explanation: string;
  impact: string;
  bindingFingerprint?: string;
  displayMessage?: string;
  /** Explicit preview shown before the user chooses a reusable scope. */
  scopePreview?: string;
  finalAction?: () => Pick<ApprovalAction, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input"> | Promise<Pick<ApprovalAction, "sessionId" | "toolCallId" | "toolName" | "cwd" | "input"> | undefined>;
}
function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value as Record<string, unknown>).sort().map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(",")}}`;
}
export function isValidApprovalIdentity(value: unknown): value is string { return typeof value === "string" && value.trim().length > 0; }
export function isValidApprovalAction(action: Partial<Pick<ApprovalAction, "sessionId" | "toolCallId" | "toolName" | "cwd">>): boolean {
  return isValidApprovalIdentity(action.sessionId) && isValidApprovalIdentity(action.toolCallId) && isValidApprovalIdentity(action.toolName) && isValidApprovalIdentity(action.cwd);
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
export async function requestApproval(
  action: ApprovalAction,
  hasUI: boolean,
  choose: (title: string, message: string, opts?: { timeout?: number }) => Promise<unknown>,
): Promise<{ result: ApprovalResult; mode?: ApprovalMode }> {
  if (!isValidApprovalAction(action)) return { result: "mismatch" };
  const reviewed = actionFingerprint(action);
  if (!hasUI || !action.finalAction) return { result: "unavailable" };
  try {
    const message = action.displayMessage ?? `Tool: ${action.toolName}\nCall: ${action.toolCallId}\nArguments: ${displayInput(action.input)}\nImpact: ${action.impact}\nConsequence: ${action.explanation}`;
    const scopePreview = action.scopePreview ? `\n\nReusable approval scope preview:\n${action.scopePreview}` : "";
    const choice = await choose(`Authorize ${action.toolName}`, `${message}${scopePreview}\n\nChoose: Approve once, Approve scope, or Deny.`, { timeout: 30_000 });
    if (!isValidApprovalChoice(choice) || choice.mode === "deny") return { result: "rejected" };
    const finalAction = await action.finalAction();
    if (!finalAction || actionFingerprint({ ...finalAction, bindingFingerprint: action.bindingFingerprint }) !== reviewed) return { result: "mismatch" };
    return { result: "approved", mode: choice.mode };
  } catch { return { result: "rejected" }; }
}
