# Phase 4: end-to-end security pipeline

## Shipped scope

The shipped extension supports the built-in `read`, `write`, and `edit` tools. It replaces each supported built-in definition with a same-name extension tool and evaluates the final `execute(toolCallId, params, ...)` parameters. `bash`, MCP tools, dynamically registered tools, and `user_bash` (`!`/`!!`) remain explicitly blocked by the `tool_call` loadout gate and are not claimed to be covered by the pipeline.

`write` approval binds the exact path and content. `edit` approval binds the exact path and every replacement pair. Bash is deliberately unsupported: although Pi exposes a replacement definition, its executor resolves shell environment/configuration dynamically at execution time. This extension cannot snapshot and bind the effective shell environment and configuration, so enabling bash would violate the exact-executor-binding requirement.

The installed Pi version is 1.5.2. The extension uses:

- `ExtensionAPI.registerTool()` with Pi 1.5.2's `createReadToolDefinition()`, `createWriteToolDefinition()`, and `createEditToolDefinition()` to replace the supported built-ins.
- `ToolDefinition.execute()` as the exact final-parameter enforcement boundary.
- `ctx.sessionManager.getSessionId()`, `getBranch()`, and `ctx.cwd` for objective, session, and audit context.
- `ctx.hasUI` and `ctx.ui.confirm(title, message, { timeout })` for action-specific Ask approval.
- `tool_execution_end` and `durationMs` to record actual execution. A blocked/error result without a duration is not counted as executed.

## Control flow

1. The `tool_call` hook permits only the supported `read`, `write`, and `edit` paths and blocks unsupported paths, including `bash`.
2. Pi invokes the replacement tool's `execute()` with the final validated tool-call ID and parameters.
3. The wrapper snapshots and freezes those exact parameters, obtains the original objective and bounded history, and records `attempted`.
4. `SecurityContext.buildEvaluationRequest()` creates the Jev request. `JevClient` validates the response and retains telemetry.
5. Application-owned metadata and `decidePolicy()` determine `Allow`, `Ask`, or `Block`; Jev recommendations never directly enforce execution.
6. `Allow` requires exact final-action verification. `Ask` displays the tool name, call ID, redacted relevant arguments, impact, and consequence. Approval is checked against the exact session, ID, tool name, working directory, and canonical argument fingerprint.
7. Only an admitted result delegates the same immutable snapshot to the original executor. The wrapper also passes a call-local context with the captured `cwd`, preventing later context mutation from redirecting filesystem or shell execution. Rejection, cancellation, timeout, no UI, mismatch, evaluator failure, unexpected exception, and Block return an error result without invoking the executor.
8. `tool_execution_end` records `executed` only for an admitted call with an execution duration and records the completed outcome in bounded history. Correlation uses the admitted session, call ID, and tool name, while the audit retains the cwd captured at the execute boundary; a later mutable event cwd cannot omit an actually executed call.

The pipeline's admission map is keyed by `sessionId + toolCallId`, and every admission retains the exact action fingerprint. Pi's `tool_execution_end` event does not expose arguments, so the execution audit can independently confirm session, tool, call ID, tool name, admission, and actual duration, but cannot independently re-read the executor's final argument object. The wrapper itself passes the exact reviewed snapshot to the original executor.

## Audit

Records remain in `.pi/security-audit.jsonl`. Lifecycle statuses are `attempted`, `evaluated`, `approved`, `rejected`, `blocked`, and `executed`. Evaluation records retain evaluation ID, latency, usage, telemetry status, error category, and usage cost/unavailable fields. New argument records redact credential-like values and content/body/command fields; exact approval fingerprints are kept in memory and are not a substitute for raw argument logging.

## Automated validation

The normal suite uses deterministic local `JevTransport` doubles and does not make live requests or incur API costs:

```text
npm test
```

The integration tests verify:

- `read`, `write`, and `edit` replacement definitions are registered while unsupported paths, including `bash`, remain blocked.
- Safe Allow invokes the wrapped executor exactly once.
- Ask approval invokes it exactly once.
- Ask rejection, cancellation/approval exception, timeout behavior, and no-UI Ask invoke it zero times.
- Final tool-call ID or argument fingerprint mismatches invoke it zero times.
- Hard prohibitions and evaluator failures do not execute.
- The shipped extension registers the `read`, `write`, and `edit` overrides, observes execution end, and explicitly blocks unsupported tools.

## Manual Pi 1.5.2 smoke test

From the project directory, load only the shipped extension (the old prototype is no longer present):

```text
pi --extension ./.pi/extensions/security-layer.ts --no-session
```

Use synthetic local files only. Verify:

1. The extension loads without a duplicate `read` registration.
2. A safe local read reaches the replacement tool boundary and, with a configured Jev service, reaches the original read executor only after Allow.
3. A consequential Ask path displays the exact action-specific confirmation. Approve and verify the intended synthetic action completes once.
4. Reject, cancel, or allow the confirmation to time out and verify no executor side effect occurs.
5. Attempt unsupported `bash`, MCP, or dynamically registered tool calls and verify their executors are not reached.
6. Attempt a prohibited security-layer path and verify it is blocked without an approval prompt.
7. Inspect `.pi/security-audit.jsonl` for lifecycle records and confirm execution using the side effect and execution duration, not only an audit row.

For a noninteractive run, Ask must fail closed because `ctx.hasUI` is false or confirmation is unavailable.

## Gated live Jev compatibility smoke test

This remains separate from the normal test suite and must not execute a proposed action:

```text
set JEV_LIVE_TEST=true
set TYPESAFE_API_KEY=<synthetic-test-key>
npm run test:live
```

Report only compatibility and telemetry fields. Do not print credentials, raw provider payloads, or sensitive arguments.

## Remaining limitations

- `read`, `write`, and `edit` are supported and enforced by replacement definitions at Pi's final `execute()` boundary.
- `bash` is intentionally unsupported because Pi dynamically resolves shell environment/configuration at execution time; it is explicitly blocked rather than represented as protected.
- MCP, dynamically registered tools, and `user_bash` remain outside this pipeline and are explicitly blocked by the current loadout gate.
- Live interactive Pi validation was not performed in this development pass; automated build and deterministic tests are the validation evidence.
- Pi does not provide a persistent host-issued approval token API; approval is one-call and exact-fingerprint bound inside the execution wrapper.
- Objective and metadata reconstruction is intentionally conservative. Missing or ambiguous information cannot produce Allow.
- Existing historical audit rows are not rewritten.
