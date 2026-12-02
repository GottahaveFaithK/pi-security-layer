# Security-layer architecture

Deterministic policy owns permanent security invariants and execution integrity; Jev is the semantic authorization authority for whether a proposed action is relevant and justified by the user's objective. Jev does not override deterministic hard boundaries, and failures or uncertainty never grant permission.

## Context and lifetime

Each session has a bounded `SecurityContext` containing the session and task identifiers, a chronological JSON-labeled representation of validated user-authored messages in the required Jev `objective` field, optional current instruction and supplemental constraints, authorization state, context fingerprint/version, and bounded observable tool history. Conversation context is not authorization evidence. Assistant, system, and tool-result messages are not copied into the user-instruction representation; prior tool calls remain separately labeled execution history. User context is limited to 16 messages, 2,048 UTF-16 code units per message, and 8,192 total/context code units. Overflow or malformed user messages fail closed rather than silently truncating an earlier restriction. Task transitions invalidate admissions and task-local approval scopes while retaining only the bounded session execution history (at most eight calls); a new session context and `invalidateSession()` clear that history. Pi 1.5.2 has no dedicated task-transition hook, so the extension treats each `before_agent_start` user prompt as a process-local task boundary; session switching and shutdown use Pi's `session_before_switch` and `session_shutdown` hooks. The task identifier is process-local and a restart starts with fresh in-memory state.

For ordinary actions, Jev's authorization judgment focuses on whether the action is reasonably relevant and useful for achieving the user's goal, including routine supporting steps; it does not require explicit permission for each step. Clearly unrelated or unnecessary actions should receive a negative judgment. A low or uncertain score requires user approval rather than producing an unoverrideable semantic block. Safety properties are assessed separately and deterministic hard boundaries remain non-overrideable. The bounded user-message context, optional current instruction, supplemental constraints, proposed action, and observable history are supplied to Jev together. No deterministic verb, noun, filename, target, or instruction-association match is required before ordinary bounded actions reach Jev. Missing or malformed context fails closed; semantic irrelevance is decided by Jev rather than by a pre-Jev natural-language gate.

## Deterministic enforcement

The application-owned Phase 5 self-protection boundary runs before action classification, Jev evaluation, and approval. It normalizes direct file-tool destinations and recognizable Bash mutation destinations against the protected inventory in [phase5-self-protection.md](./phase5-self-protection.md). A match is an immediate `Block`; Jev Allow results and policy thresholds cannot override it. Recognizable launches of Pi with extensions disabled are treated the same way. Unresolved protected destinations fail closed rather than silently becoming allowed.

For actions outside that narrow boundary, the application policy runs after trusted boundedness analysis and Jev evaluation:

1. Application-owned security-layer changes, bypasses, explicit prohibitions, hard boundaries, and genuinely uninspectable execution boundaries are fail-closed. Reading security source for investigation is distinct from modifying it.
2. Boundedness is derived from the actual execution wrapper, validated finite arguments, target resolution, command inspection, and workspace/execution limits—not from a recognized tool category, natural-language verb, filename, or safe-action label. Optional-path directory operations and unfamiliar tools may reach Jev when their finite execution boundary is inspectable. Built-in wrappers must provide a validated contract; malformed arguments fail closed. Controlled Bash additionally requires a matching descriptor identity, trusted shell/process-tree configuration, finite timeout, cancellation, and output limits.
3. Missing objective, malformed context, or insufficient evaluation data fails closed; ordinary actions are not blocked merely because their wording does not match an instruction.
4. Bounded actions that Jev finds unauthorized, risky, sensitive, destructive, consequential, or affected by evaluation failure/conflict require approval. Jev concerns—including a concern probability of `.75` with low confidence—are evidence for `Ask`, never a hard prohibition by themselves.
5. Only a successful affirmative Jev evaluation can allow automatically after deterministic hard-boundary checks. Application classifications such as tool type, recognized-safe status, relevance hints, and independent safety are advisory context, not authorization bypasses. Ordinary bounded actions are sent to Jev exactly once per preflight.

High risk alone is not a hard prohibition. A failed evaluation without a usable result never produces `Allow`. Explicitly identified conflicting or internally inconsistent usable results produce `Ask` for relevant bounded non-prohibited actions. A diagnostic failure is not presumed to conflict with a usable evaluation; the policy's `evaluationConflict` input is reserved for established conflicts. Application-owned hard boundaries always take precedence over favorable evaluation evidence.

## Approval

Approve-once is bound to the exact session, task context, tool, call identifier, working directory, arguments, and process descriptor. Final parameters are verified again immediately before delegation or process spawn. Final context validation rechecks the action-specific instruction association against the current user-authored branch and binds it to a per-session conversation generation. Sibling calls with different action-specific associations do not overwrite one another's admission state; an observed user-context change (including a change followed by reversion) still invalidates stale admissions.

`approval-scope.ts` provides bounded reusable scopes. A scope is bound to a session and task, has an expiration, allowed operations and targets, allowed characteristics, explicit exclusions, and an optional input-size limit. File-edit scope does not authorize Bash, deletion, credentials, external transmission, or security-layer changes. Scope mismatches and expiration are denials, not permission to broaden the scope.

## Jev and audit

Outbound transmission and exfiltration are deterministic hard boundaries. Common network transfer clients (including curl, wget, scp, rsync, and upload pipelines) are identified from command syntax and operands—not arbitrary serialized file content—and cannot be made automatic by a favorable Jev result; they are blocked before execution. Likewise, sensitive/protected target checks inspect actual path arguments, so documentation mentioning `.env`, credentials, or private keys is not target access. Limited recognizers also catch common direct embedded reads such as `open('.env')`; arbitrary embedded programs are not fully interpreted and remain subject to the trusted execution boundary and other deterministic checks. The extension sends Jev a bounded proposed action and extension-owned context. Jev does not store task state or enforce execution. Audit records contain identifiers, decisions, reason codes, lifecycle status, task and approval metadata, and redacted arguments; secrets and raw command/file contents are not recorded. Failed scope matches record a non-sensitive mismatch reason (including expiration, target, operation, characteristic, exclusion, or final-action mismatch), and expired scopes are explicitly recorded when encountered.

## Validation

From this directory run:

```text
npm run check:inputs
npm run build
npm test
npm run test:bootstrap
```

The bootstrap suite loads the compiled extension through the pinned Pi 1.5.2 Jiti loader and checks artifact-integrity failures. Interactive validation, when available, uses `npm start -- --no-session`; it must not install into the base Pi environment. Live Jev testing is opt-in with the project-local `JEV_LIVE_TEST=true` configuration.

Controlled Bash remains an extension-owned boundary rather than an operating-system sandbox. Provider-backed interactive behavior and any environment-specific Windows process-tree behavior must be reported separately if unavailable.
