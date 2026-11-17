# Phase 4E: Objective and instruction context management

The security layer keeps two distinct pieces of context for each session:

- **Broader objective:** the first substantive explicit user objective retained for the session. If the session begins with only a greeting or other incomplete branch, the objective can be populated once by a later substantive branch and is then immutable.
- **Current instruction:** the latest explicit user message that has a clear association with the proposed tool and target.

Only user message entries are instruction sources. Assistant text, tool output, hidden reasoning, inferred intent, and weak keyword overlap are not authorization. Clear associations require an exact path/basename target match or an unambiguous follow-up reference to an already identified target. A follow-up such as “edit it” is accepted only when exactly one prior target is identifiable and it matches the proposed target; no-target and multiple-target cases fail closed. Tool/action verbs can refine a target match but never establish relevance alone.

A later relevant message updates the current instruction, but does not erase earlier constraints unless it clearly changes the same constraint. Broad prohibitions such as `do not modify files under docs/` are retained as effective constraints when the proposed target is within that scope. A positive action under an effective prohibition is conflicting and fails closed. Conflicting positive and prohibitive instructions, missing associations, and unavailable or malformed message content are non-authorizing and fail closed. Relevance is context for evaluation, never authorization by itself; the existing deterministic policy and application-owned action metadata remain authoritative.

Each protected evaluation receives the broader objective, the selected current instruction, and a bounded defensive copy of observable tool history. Context snapshots are copied at the execution boundary. A deterministic context fingerprint and monotonic per-session context version are bound to admissions and to the approval request state. The live branch is defensively re-read and re-evaluated immediately before normal delegation and controlled Bash spawn; any changed, conflicting, unavailable, or reverted context invalidates the admission. Sessions are isolated by session ID. The session stores the latest effective
context for conservative admission binding rather than independent mutable
authorization state per concurrent call. Consequently, an interleaved call
that changes the session's instruction context can invalidate another pending
call's admission, including when the context later reverts; this is intentional
fail-closed behavior. Each evaluation request and admission still retains its
own defensive action and context fingerprint.

History remains limited to the existing eight observable calls. Every protected path, including the controlled Bash path, captures a defensive branch snapshot before evaluation; missing or ambiguous association fails closed even when application metadata is supplied. A protected pipeline call without a verified session branch is unavailable-context and cannot turn its caller-supplied objective into a current explicit instruction. Legacy objective-only direct calls are retained only for non-approval-supported compatibility tests/hosts. Audit records continue to use the existing redaction rules and do not include raw instruction text or sensitive file contents. Objective extraction is intentionally conservative and recognizes a limited set of task-bearing language, including read/inspect/create/write and analyze/prepare/investigate/review forms; it is not general natural-language understanding. Natural-language association is intentionally conservative: unresolved pronouns, vague references, malformed messages, and unavailable branch context are not treated as explicit authorization. Command-style follow-ups such as “run it” follow the same rule: they are non-authorizing unless exactly one prior target can be identified and associated with the proposed action. For a command action, association uses only conservatively recognized path-like command arguments (for example, `cat sample.txt`); command names, flags, and arbitrary arguments are not treated as targets. A missing or competing target fails closed.

## Phase 4E implementation and validation status

**Status: implemented; automated validation passing.** The Phase 4E implementation includes one-way objective recovery, preservation of the first established objective, current-instruction binding, unique-target follow-up checks (including command follow-ups), bounded defensive history, session isolation, and stale-admission invalidation. Custom metadata receives the recovered session objective used by the evaluation context.

Validation results from the project directory:

- `npm run build`: passed.
- `npm test`: passed — 146 tests passed, 0 failed.
- `git diff --check`: passed.

Live Pi 1.5.2/provider validation was not performed and remains an outstanding limitation; it is not a completion gate for Phase 4E. The language heuristics remain intentionally conservative and are not general natural-language understanding.
