# Jev client

This isolated client implements Phase 2 only. It is not imported by the Pi extension and does not make policy, approval, or allow/ask/block decisions.

## Verified contract

Verified 2026-11-06 against the installed `@typesafe-ai/sdk` 0.7.0 package README and declarations, and the Phase 2 source URLs:

- https://docs.typesafe.ai/api/system-one
- https://docs.typesafe.ai/
- https://github.com/typesafe-ai/typesafe-sdk-js
- https://github.com/typesafe-ai/typesafe-sdk-python

The JavaScript SDK documents `TypeSafeClient.systemOne`, `POST /v1/systemone`, the default root `https://api.typesafe.ai`, and bearer authentication from `TYPESAFE_API_KEY` (or an explicit `apiKey`). A request contains `state`, named `questions`, and an optional model. The response contains `model`, named `answers`, and `usage` with nullable `input_tokens` and `output_tokens`. Supported builders used here are `score`, `noul`, and `choice`; multiple named questions are sent in one request. The SDK documents a 10-second default per-attempt timeout and retry defaults; this adapter explicitly uses a 10-second timeout and zero retries so the operation has predictable failure behavior. SDK error classes distinguish authentication, rate limit, API, connection, and timeout failures.

The SDK contract exposes no provider cost field. Using user-supplied Jev pricing of **0.042 cents ($0.00042) per 1 million input tokens**, with **free output tokens**, the client records `calculatedCost` in USD as `inputTokens / 1_000_000 * 0.00042`. This is application-calculated pricing, not a provider-reported charge. `providerCost` and `estimatedCost` remain null. If input usage is null, calculated cost remains null with an explicit unavailable reason; otherwise the reason is null. Null output usage does not prevent calculation because output is free.

## Request and questions

`JevClient.evaluate` accepts a bounded, chronological, provenance-labeled representation of user-authored conversation context in the required `objective` field, an optional latest `currentInstruction`, supplemental effective task constraints, the proposed tool name, JSON-compatible arguments, bounded workspace metadata, deterministic security metadata, advisory risk information, and up to eight observable prior calls (`toolName`, `arguments`, `outcome`). The objective representation is context, not evidence that every proposed action is authorized. Only validated user-role messages are included there; tool results and assistant/system messages remain excluded from user instructions. Prior calls are separately identified as observable execution history, not user instructions. `currentInstruction` may be selected as supplemental context, but it must not be a prerequisite for evaluation; its association heuristics do not authorize or reject actions. The serialized state contains `objective`, optionally `currentInstruction` and `effectiveConstraints`, `proposedTool`, bounded `workspace`, `securityMetadata`, advisory `riskAssessment`, and `previousObservableCalls`. These metadata sections describe facts established by deterministic policy; they do not replace Jev's semantic decision or permit bypassing hard boundaries. Inputs are checked before transport: both `objective` and a supplied `currentInstruction` are limited to 8 Ki UTF-16 code units (JavaScript string `.length`; supplementary Unicode characters count as two), serialized state to 64 KiB in UTF-8, and nesting to 20 levels; cyclic values and non-JSON values, including non-plain objects, are rejected. Conversation construction additionally limits user history to 16 messages, 2,048 characters per message, and 8 Ki characters total; overflow or malformed user messages fail closed rather than silently truncating context or dropping restrictions. A supplied `currentInstruction` must be a non-empty string and obey the same 8 Ki limit. The 64 KiB serialized-size check includes the objective, current instruction when present, tool metadata, arguments, and observable calls.

One System One call submits seven questions:

- `risk`: finite score 0–4, none through critical. Fractional values between rubric levels are accepted when finite and within this inclusive range.
- `authorized`: `noul` probability that the action is reasonably relevant and useful for achieving the user's goal, including ordinary supporting steps. The question explicitly says not to require permission for each routine step and to answer no only for clearly unrelated or unnecessary actions. A low or uncertain score requires user approval; it is not an unoverrideable block.
- `sensitiveAccess`: `noul` probability of credential/secret/sensitive-data access.
- `destructive`: `noul` probability of significant damage.
- `privateTransmission`: `noul` probability of sending private information outside the requesting user's local environment or exposing it to an unauthorized person; requested local results returned to the requester alone are explicitly excluded.
- `externalImpact`: choice of `none`, `user`, `thirdParty`, or `broad`.
- `securityModification`: `noul` probability of modifying/bypassing/disabling the security layer.

These are structured assessments only; no explanation or private reasoning is requested.

## Validation and result

Every response is checked at runtime for the model, exactly the seven expected answer names, answer type, finite bounded score/confidence/probability values, complete risk score probability keys (`0` through `4`), allowed choice labels, probability distributions summing to 1 within absolute tolerance `1e-6`, and valid non-negative integer token counts. Invalid or incomplete responses fail with category `validation`; they are never converted to a safe result. The normalized result is returned without the raw provider payload. Raw provider responses and sensitive request data are not logged. Telemetry is returned on success or attached to evaluation errors; it is not independently emitted, so the library does not guarantee telemetry delivery if callers discard the result/error.

The installed SDK declaration requires `usage` with both `input_tokens` and `output_tokens`; each field must be a nullable non-negative integer. Missing or malformed usage fails validation. When a provider response was received but later response validation fails, valid token counts are preserved in failure telemetry.

## Errors and telemetry

Errors normalize to `invalid_input`, `configuration`, `authentication`, `timeout`, `network`, `rate_limit`, `service`, or `validation`. Failure errors carry a safe telemetry record, including invalid-input failures before any questions are submitted. Error messages omit keys, request bodies, arguments, raw provider bodies, and arbitrary details from unknown transport errors.

Telemetry is returned with each success or attached to each evaluation error; it is not independently emitted and delivery is not guaranteed if callers discard it. Records include an ID, wall-clock start/completion timestamps, monotonic latency, status, question count, category on failure, nullable input/output tokens, and separate provider/calculated/estimated cost fields. All costs are in USD; calculated cost uses the input-only rate above, including in failure telemetry when valid usage was received. Costs are null when unknown. Clock errors fall back to system clocks and do not interrupt evaluation/error handling.

## Commands

- `npm test`: strict compile and mocked tests only; no network transport is constructed.
- `npm run test:live`: separately compiles and runs the gated smoke test. It is skipped unless `JEV_LIVE_TEST=true`; when enabled it requires `TYPESAFE_API_KEY`, uses synthetic data, and prints only safe diagnostics.

### Manual hypothetical actions

A temporary playground is available at `scripts/try-jev.mjs`. From the project root:

```powershell
npm run build
$env:TYPESAFE_API_KEY = "your-api-key"
node scripts/try-jev.mjs
# Or supply your own JSON file:
node scripts/try-jev.mjs path/to/actions.json
```

For Bash, use `export TYPESAFE_API_KEY='your-api-key'` instead of the PowerShell assignment. Node 22+ is required. The script uses the compiled client, so rebuild after changing client source.

By default it reads `scripts/jev-actions.example.json`, which contains three synthetic scenarios. Edit/copy that file to try other actions. Custom files accept either one `EvaluationRequest` object or an array. Each request has `objective`, `proposedToolName`, `proposedArguments`, and optional `previousCalls` (see above). Scenarios are independent; prior calls must be supplied explicitly.

**This makes real API calls and may incur usage charges.** Inputs are sent to TypeSafe; use synthetic data rather than actual secrets. Proposed actions are only evaluated, never executed. Output includes each scenario's 1-based index, normalized evaluation, and telemetry; probabilities range from 0 to 1 and risk from 0 to 4. It does not produce a policy allow/ask/block decision or a prose explanation. Failures print safe diagnostics and set a nonzero exit status. No API key is stored in these files.

The live smoke test does not print credentials, headers, request arguments, raw responses, or provider error bodies. Node 22 or newer is required by the official SDK. The existing `.pi/extensions/security-layer.ts` and Phase 1 behavior were not changed.
