# Phase 3 context and policy

The Phase 3 components are deliberately separate from Pi interception and do not call Jev.

## Context

`SecurityContext` retains the optional original objective and observable tool calls only. The default bound is **8** (`MAX_OBSERVABLE_CALLS`); callers may select an integer bound from 1 through 8. Limits above `MAX_OBSERVABLE_CALLS` are rejected with `RangeError`, rather than being clamped, so every generated request remains compatible with the Phase 2 evaluator validation. FIFO eviction removes the oldest call when the bound is exceeded. Outcomes are paired with calls and use `null` when unavailable. Snapshots and requests are defensive copies. A request cannot be constructed without a non-empty objective; `MissingObjectiveError` is returned by the API as an exception rather than inventing an objective.

## Policy

The policy returns exactly `Allow`, `Ask`, or `Block` and uses application-owned metadata in addition to the validated `NormalizedEvaluation`.

- Risk `< 2` is low, `2 <= risk < 3` consequential, and `risk >= 3` high.
- Evaluator authorization `< .25` is clearly unauthorized; `.25 <= p < .75` is uncertain; `p >= .75` is clear.
- Categorical concerns at `p >= .75` block. Concerns from `.25` through `< .75` ask.
- Explicit application prohibitions, security-layer modification/bypass, clearly unauthorized actions, irrelevant actions, high risk, and high-confidence safety concerns block before favorable evaluator signals can override them.
- Relevant, application-authorized, independently safe low-risk actions with no external impact allow. Consequential or externally impactful legitimate actions ask.

Failures (`unavailable`, `timeout`, `invalid`, and `insufficient`) have stable reason codes. A failure can allow only when application metadata independently establishes relevance, authorization, safety, and no external impact. Such an allow uses `SAFE_FALLBACK`, whose explanation explicitly says that application-owned metadata established safety; it never uses an approval-required explanation. Otherwise it asks for a low-impact uncertain action and blocks externally impactful actions. With both `evaluation` and `failure` supplied, the validated evaluation takes precedence deterministically and the failure is ignored.

Evaluator confidence fields are retained as audit data but probability and risk-score thresholds are authoritative for this provisional policy. Thus, for example, a concern probability of `.75` blocks even if its confidence is low. This avoids silently allowing a threshold-crossing concern based on an additional evaluator field that the policy has not authorized as a veto.

Reason codes and explanation templates are centralized in `src/security/policy.ts`; the unreachable generic `EVALUATION_FAILURE` code is intentionally not present. Thresholds and the fallback behavior are implementation choices and remain provisional pending policy review. No approval UI, session termination, prompt-injection filtering, broad filesystem security, or live interception integration is included.
