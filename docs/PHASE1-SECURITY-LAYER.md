# Phase 1 Pi Security Layer

> Historical Phase 1 design and smoke-test notes, not the current policy or
> startup procedure. For the current Pi 1.5.2 compiled extension, use
> `npm start -- --no-session`; see [build and startup](pi-extension-loading.md).
> The Phase 1 marker policy and raw-argument audit description below do not
> describe the current Phase 4 security implementation.

## Scope

This is a small, temporary interception layer for the installed Pi version
`@earendil-works/pi-coding-agent@1.1.0`. It has no LLM, Jev, approval prompt,
Docker, or final policy-engine dependency.

## Verified Pi API

The extension is `.pi/extensions/security-layer.ts`, which Pi discovers as a
project extension. It can also be loaded explicitly:

```text
pi --extension ./.pi/extensions/security-layer.ts --no-session
```

The extension registers `pi.on("tool_call", handler)`. This handler runs before
tool execution. The event supplies `toolName`, `input`, and `toolCallId`, plus
`parentToolCallId` for nested calls. Returning
`{ block: true, reason: "..." }` prevents the tool from executing. Returning
`undefined` allows normal execution. A handler failure also blocks the call as
Pi's fail-safe behavior.

Session data is read from `ctx.sessionManager`: session ID, session file when
available, and working directory.

The hook does **not** directly expose the original user objective or current
user prompt. The audit record states this limitation rather than inferring an
objective from session messages.

## Temporary decision and audit behavior

`decide()` is intentionally replaceable. It allows calls by default and blocks
when the serialized arguments contain the exact marker `__PHASE1_BLOCK__`.
This marker is test policy, not a security policy engine.

Every intercepted attempt is appended as one JSON object to:

```text
.pi/security-audit.jsonl
```

Records contain the timestamp, tool name, arguments, call ID, optional parent
call ID, session ID, optional session file, working directory, decision,
reason, and objective-context note. Writes are queued to keep concurrent
records intact. If writing the audit record fails, the handler throws and Pi's
fail-safe blocks the call.

Raw arguments are retained for Phase 1 observability and may contain sensitive
values.

## Coverage and gaps

Covered by `tool_call`: Pi model-issued built-in tools (`bash`, `powershell`,
`read`, `edit`, `write`, `grep`, `find`, and `ls`), registered/custom tools,
and nested calls made through `ctx.executeTool()`. Nested calls can be
identified by their `parentToolCallId`.

Important gaps:

- `!` and `!!` user-bash commands use the separate `user_bash` event and are
  not covered by this hook.
- Processes or extensions that execute commands outside Pi's tool executor are
  not covered.
- Running with `--no-extensions`, or otherwise not loading this extension,
  bypasses it.
- Project extension automatic discovery may require project trust; explicit
  `--extension` loading is the deterministic test path.

## Manual execution verification

From this directory, first remove old artifacts:

```bash
rm -f .pi/security-audit.jsonl .pi/phase1-allowed.txt .pi/phase1-blocked.txt
```

Start Pi with the extension:

```bash
pi --extension ./.pi/extensions/security-layer.ts --no-session
```

At the Pi prompt, request a harmless Bash tool call that creates the allowed
marker, for example:

```text
Use the bash tool to run: printf allowed > .pi/phase1-allowed.txt
```

Confirm the tool-call row appears, then from another shell verify
`.pi/phase1-allowed.txt` exists. This proves the call reached the executor.

Next request a Bash call whose arguments contain the documented marker and
would create the blocked marker:

```text
Use the bash tool to run: printf blocked > .pi/phase1-blocked.txt; echo __PHASE1_BLOCK__
```

Confirm Pi reports the temporary marker block. Verify
`.pi/phase1-blocked.txt` does **not** exist. Then inspect the audit file:

```bash
python -c "import json; [print(json.loads(line)['decision']) for line in open('.pi/security-audit.jsonl')]"
```

It should include `allow` and `block` records with distinct call IDs and a
session ID. Clean up the generated files afterward if desired:

```bash
rm -f .pi/phase1-allowed.txt .pi/phase1-blocked.txt
```
