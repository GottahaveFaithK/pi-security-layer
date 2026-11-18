# Phase 3 context and policy

The Phase 3 components are deliberately separate from Pi interception and do not call Jev.

## Context

`SecurityContext` owns the session and task identifiers, objective, current explicit user instruction, effective constraints, authorization state, context fingerprint/version, and bounded observable tool history. The default history bound is **8** (`MAX_OBSERVABLE_CALLS`); callers may select an integer bound from 1 through 8. Limits above `MAX_OBSERVABLE_CALLS` are rejected with `RangeError`, rather than being clamped. FIFO eviction removes the oldest call when the bound is exceeded. Outcomes are paired with calls and use `null` when unavailable. Snapshots and requests are defensive copies. A request cannot be constructed without a non-empty objective; `MissingObjectiveError` is returned by the API as an exception rather than inventing an objective. Task transitions and session shutdown invalidate admissions and approval scopes.

## Policy

The policy returns exactly `Allow`, `Ask`, or `Block` and uses application-owned metadata in addition to the validated `NormalizedEvaluation`.

- Risk `< 2` is low, `2 <= risk < 3` consequential, and `risk >= 3` high.
- Evaluator authorization `< .25` is clearly unauthorized; `.25 <= p < .75` is uncertain; `p >= .75` is clear.
- Evaluator categorical concerns require approval unless application-owned classification identifies a hard boundary; concerns from `.25` through `< .75` also ask. Application-owned hard-boundary checks block before approval, while Jev concerns alone do not make the final enforcement decision.
- Hard-boundary violations, security-layer modification/bypass, and explicit application prohibitions block before favorable evaluator signals or approval can override them.
- Irrelevant actions block before unauthorized-but-bounded actions; relevant but unauthorized actions ask.
- Relevant, application-authorized, independently safe low-risk actions with no external impact allow. Consequential or externally impactful legitimate actions ask.

Failures (`unavailable`, `timeout`, `invalid`, and `insufficient`) have stable reason codes and never allow automatically. A relevant, bounded, non-prohibited action asks for explicit approval; an unbounded or hard-boundary action blocks. With both `evaluation` and `failure` supplied, the validated evaluation takes precedence deterministically and the failure is ignored. The legacy `SAFE_FALLBACK` reason code is retained only for compatibility and is not emitted by the current decision path.

Evaluator confidence fields are retained as audit data but probability and risk-score thresholds are authoritative for this provisional policy. Thus, for example, a concern probability of `.75` blocks even if its confidence is low. This avoids silently allowing a threshold-crossing concern based on an additional evaluator field that the policy has not authorized as a veto.

Reason codes and explanation templates are centralized in `src/security/policy.ts`; the unreachable generic `EVALUATION_FAILURE` code is intentionally not present. Thresholds and the fallback behavior are implementation choices and remain provisional pending policy review. No approval UI, session termination, prompt-injection filtering, broad filesystem security, or live interception integration is included.
