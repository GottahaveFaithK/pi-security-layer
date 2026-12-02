# Phase 4E: Objective and instruction context management

The security layer keeps two distinct pieces of context for each session:

- **Broader objective:** the first substantive explicit user objective retained for the session. If the session begins with only a greeting or other incomplete branch, the objective can be populated once by a later substantive branch and is then immutable.
- **Current instruction:** the latest explicit user message retained as relevant task context when it can be associated with the proposed tool and target.

Only user message entries are instruction sources. Assistant text, tool output, hidden reasoning, inferred intent, and weak keyword overlap are not treated as user constraints. Clear associations and target extraction enrich the bounded Jev request, but they are not pre-Jev authorization gates for ordinary actions. A follow-up such as “edit it” remains conservative when resolving a target or constraint; unresolved or conflicting context is supplied as insufficient information and remains fail-closed rather than becoming permission.

A later relevant message updates the current instruction, but does not erase earlier constraints unless it clearly changes the same constraint. Broad prohibitions such as `do not modify files under docs/` are retained as effective task-specific constraints and sent separately to Jev for semantic evaluation; they are not, by themselves, deterministic authorization gates for ordinary actions. Jev evaluates whether a proposed action is relevant and justified in light of the broader objective and task constraints. Malformed or unavailable context remains insufficient information and fails closed, while permanent security constraints remain deterministic hard blocks regardless of Jev's response. Uncertainty never silently permits execution.

Each protected evaluation receives the broader objective, the selected current instruction, and a bounded defensive copy of observable tool history. Context snapshots are copied at the execution boundary. A deterministic context fingerprint and monotonic per-session context version are bound to admissions and to the approval request state. The live branch is defensively re-read and re-evaluated immediately before normal delegation and controlled Bash spawn; any changed, conflicting, unavailable, or reverted context invalidates the admission. Sessions are isolated by session ID. The session stores the latest effective
context for conservative admission binding rather than independent mutable
authorization state per concurrent call. Consequently, an interleaved call
that changes the session's instruction context can invalidate another pending
call's admission, including when the context later reverts; this is intentional
fail-closed behavior. Each evaluation request and admission still retains its
own defensive action and context fingerprint.

History remains limited to the existing eight observable calls. Every protected path, including the controlled Bash path, captures a defensive branch snapshot before evaluation; malformed or unavailable context remains fail-closed. A protected pipeline call without a verified session branch cannot turn a caller-supplied objective into an unbounded authorization context. Legacy objective-only direct calls are retained only for non-approval-supported compatibility tests/hosts. Audit records continue to use the existing redaction rules and do not include raw instruction text or sensitive file contents. Objective extraction and natural-language association remain intentionally conservative for context and constraint extraction, not authorization: ordinary reads, listings, searches, edits, writes, and development commands still reach Jev after hard-boundary checks without exact wording or filename enumeration.

## Phase 4E implementation and validation status

**Status: implemented; automated validation passing.** The Phase 4E implementation includes one-way objective recovery, preservation of the first established objective, current-instruction binding, unique-target follow-up checks (including command follow-ups), bounded defensive history, session isolation, and stale-admission invalidation. Custom metadata receives the recovered session objective used by the evaluation context.

Validation results from the project directory:

- `npm run build`: passed.
- `npm test`: passed — 146 tests passed, 0 failed.
- `git diff --check`: passed.

Live Pi 1.5.2/provider validation was not performed and remains an outstanding limitation; it is not a completion gate for Phase 4E. The language heuristics remain intentionally conservative and are not general natural-language understanding.
