import { createHash } from "node:crypto";
import type { JsonValue } from "../jev/types.js";

export type ApprovalResult = "approved" | "rejected" | "unavailable" | "mismatch";
export interface ApprovalAction {
  toolCallId: string;
  toolName: string;
  input: JsonValue;
  explanation: string;
  impact: string;
  /** Returns the action at the execution boundary, when the host can provide one. */
  finalAction?: () => Pick<ApprovalAction, "toolCallId" | "toolName" | "input"> | Promise<Pick<ApprovalAction, "toolCallId" | "toolName" | "input"> | undefined>;
}

function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value as Record<string, unknown>).sort().map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(",")}}`;
}
export function actionFingerprint(action: Pick<ApprovalAction, "toolCallId" | "toolName" | "input">): string {
  return createHash("sha256").update(`${action.toolCallId}\0${action.toolName}\0${canonical(action.input)}`).digest("hex");
}
export function displayInput(input: JsonValue): string {
  const text = JSON.stringify(input, (key: string, value: unknown) => {
    if (/(token|secret|password|credential|api[_-]?key|authorization|cookie)/i.test(key)) return "[REDACTED]";
    if (/^(content|body|command)$/i.test(key)) return "[REDACTED_CONTENT]";
    return value;
  });
  return text.length > 1000 ? `${text.slice(0, 1000)}…` : text;
}
export async function requestApproval(action: ApprovalAction, hasUI: boolean, confirm: (title: string, message: string, opts?: { timeout?: number }) => Promise<boolean>): Promise<ApprovalResult> {
  const reviewed = actionFingerprint(action);
  if (!hasUI || !action.finalAction) return "unavailable";
  try {
    const accepted = await confirm(`Approve ${action.toolName}?`, `Tool: ${action.toolName}\nCall: ${action.toolCallId}\nArguments: ${displayInput(action.input)}\nImpact: ${action.impact}\nConsequence: ${action.explanation}\n\nApprove this exact call?`, { timeout: 30_000 });
    if (accepted !== true) return "rejected";
    const finalAction = await action.finalAction();
    if (!finalAction || actionFingerprint(finalAction) !== reviewed) return "mismatch";
    return "approved";
  } catch {
    return "rejected";
  }
}
