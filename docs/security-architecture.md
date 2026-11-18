# Security-layer architecture

The extension is the owner of task context, authorization, and enforcement. Jev is an evaluation service only; its response is evidence and never grants permission.

## Context and lifetime

Each session has a bounded `SecurityContext` containing the session and task identifiers, objective, current explicit user instruction, effective constraints, authorization state, context fingerprint/version, and bounded observable tool history. Assistant text, tool output, and inferred intent are not authorization sources. `startTask()` and `invalidateSession()` clear admissions and approval scopes so approval state cannot cross task or session boundaries.

Relevance, reasonable necessity, authorization, and safety are separate properties. A project-level implementation or investigation instruction can associate bounded files in the active workspace with the task even when those files were discovered during investigation rather than named verbatim. This association is relevance evidence only: authorization and safety still come from application policy, Jev evidence, and approval. Commands remain subject to their stricter association rules. Unrelated, ambiguous, or unavailable user context fails closed.

## Deterministic enforcement

The application policy runs after action classification and Jev evaluation:

1. Security-layer changes, bypasses, prohibited sensitive handling, hard boundaries, and unbounded actions are blocked without approval.
2. Irrelevant or malformed context is blocked.
3. Relevant, bounded actions that are unauthorized, risky, sensitive, destructive, consequential, or affected by Jev failure require approval.
4. Only a successful evaluation plus application-owned authorization, relevance, independent safety, and low impact can allow automatically.

High risk alone is not a hard prohibition. Evaluation failures (unavailable, timeout, malformed, conflicting, or unexpected) never produce `Allow`.

## Approval

Approve-once is bound to the exact session, task context, tool, call identifier, working directory, arguments, and process descriptor. Final parameters are verified again immediately before delegation or process spawn.

`approval-scope.ts` provides bounded reusable scopes. A scope is bound to a session and task, has an expiration, allowed operations and targets, allowed characteristics, explicit exclusions, and an optional input-size limit. File-edit scope does not authorize Bash, deletion, credentials, external transmission, or security-layer changes. Scope mismatches and expiration are denials, not permission to broaden the scope.

## Jev and audit

The extension sends Jev a bounded proposed action and extension-owned context. Jev does not store task state or enforce execution. Audit records contain identifiers, decisions, reason codes, lifecycle status, task and approval metadata, and redacted arguments; secrets and raw command/file contents are not recorded. Failed scope matches record a non-sensitive mismatch reason (including expiration, target, operation, characteristic, exclusion, or final-action mismatch), and expired scopes are explicitly recorded when encountered.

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
