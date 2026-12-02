# Phase 3 context and policy

The Phase 3 components are deliberately separate from Pi interception and do not call Jev.

## Context

`SecurityContext` owns the session and task identifiers, objective, current explicit user instruction, effective constraints, authorization state, context fingerprint/version, and bounded observable tool history. The default history bound is **8** (`MAX_OBSERVABLE_CALLS`); callers may select an integer bound from 1 through 8. Limits above `MAX_OBSERVABLE_CALLS` are rejected with `RangeError`, rather than being clamped. FIFO eviction removes the oldest call when the bound is exceeded. Outcomes are paired with calls and use `null` when unavailable. Snapshots and requests are defensive copies. A request cannot be constructed without a non-empty objective; `MissingObjectiveError` is returned by the API as an exception rather than inventing an objective. Task transitions and session shutdown invalidate admissions and approval scopes.

## Policy

The policy returns exactly `Allow`, `Ask`, or `Block`. Deterministic policy owns permanent security invariants; Jev is the semantic evaluator of relevance and justification for ordinary bounded actions. Application metadata is advisory unless it identifies a hard boundary.

- Risk `< 2` is low, `2 <= risk < 3` consequential and approval-gated, and `risk >= 3` high and approval-gated.
- Evaluator authorization `< .25` is clearly unauthorized and maps to `Ask` with `UNAUTHORIZED`; `.25 <= p < .75` maps to `Ask` with `UNCERTAIN_EVALUATION`; `p >= .75` is eligible for the remaining risk, concern, and impact checks, not automatic permission. Uncertainty and rejection never automatically allow.
- Any Jev categorical concern at or above `.25` requires approval, including security-modification concerns.
- Hard-boundary violations, security-layer modification/bypass, explicit prohibitions, workspace escapes, destructive operations, and prohibited transmission block before Jev or approval can override them.
- Every ordinary bounded action that passes deterministic boundaries must receive a usable Jev evaluation before automatic permission, exactly once per preflight. Boundedness is established from the actual execution boundary and finite arguments, not recognized categories or language heuristics. Exact natural-language verb, noun, filename, or instruction association is not a prerequisite.

Failures (`unavailable`, `timeout`, `invalid`, and `insufficient`) have stable reason codes and never allow automatically. A bounded action with no usable evaluation may follow the existing explicit approval contract, but it cannot silently fall back to `Allow`. A usable evaluation may be processed alongside unrelated diagnostics; callers mark `evaluationConflict` only when they can establish contradictory or internally inconsistent usable results. The legacy `SAFE_FALLBACK` reason code is retained only for compatibility and is not emitted by the current decision path.

Evaluator confidence fields are retained as audit data but probability and risk-score thresholds are authoritative for this provisional policy. Thus a concern probability of `.75` causes `Ask`, even if its confidence is low; it does not itself cause `Block`.

Reason codes and explanation templates are centralized in `src/security/policy.ts`; the unreachable generic `EVALUATION_FAILURE` code is intentionally not present. Thresholds and fail-closed behavior are implementation requirements: Jev authorization is required for automatic permission, and the medium-risk threshold remains approval-gated. No approval UI, session termination, prompt-injection filtering, broad filesystem security, or live interception integration is included.
