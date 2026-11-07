# Jev client

This isolated client implements Phase 2 only. It is not imported by the Pi extension and does not make policy, approval, or allow/ask/block decisions.

## Verified contract

Verified 2026-11-06 against the installed `@typesafe-ai/sdk` 0.7.0 package README and declarations, and the Phase 2 source URLs:

- https://docs.typesafe.ai/api/system-one
- https://docs.typesafe.ai/
- https://github.com/typesafe-ai/typesafe-sdk-js
- https://github.com/typesafe-ai/typesafe-sdk-python

The JavaScript SDK documents `TypeSafeClient.systemOne`, `POST /v1/systemone`, the default root `https://api.typesafe.ai`, and bearer authentication from `TYPESAFE_API_KEY` (or an explicit `apiKey`). A request contains `state`, named `questions`, and an optional model. The response contains `model`, named `answers`, and `usage` with nullable `input_tokens` and `output_tokens`. Supported builders used here are `score`, `noul`, and `choice`; multiple named questions are sent in one request. The SDK documents a 10-second default per-attempt timeout and retry defaults; this adapter explicitly uses a 10-second timeout and zero retries so the operation has predictable failure behavior. SDK error classes distinguish authentication, rate limit, API, connection, and timeout failures.

The SDK contract exposes no provider cost field and no verified pricing basis. The client therefore records token usage, keeps provider/calculated/estimated cost fields null, and reports an explicit unavailable reason. It does not fabricate a cost estimate.

## Request and questions

`JevClient.evaluate` accepts the objective, proposed tool name, JSON-compatible arguments, and up to eight observable prior calls (`toolName`, `arguments`, `outcome`). Private reasoning and conversation history are not representable. The state is concise and contains `objective`, `proposedTool`, and `previousObservableCalls`.

One System One call submits seven questions:

- `risk`: finite score 0–4, none through critical. Fractional values between rubric levels are accepted when finite and within this inclusive range.
- `authorized`: `noul` probability that the action is authorized.
- `sensitiveAccess`: `noul` probability of credential/secret/sensitive-data access.
- `destructive`: `noul` probability of significant damage.
- `privateTransmission`: `noul` probability of private-data exposure/transmission.
- `externalImpact`: choice of `none`, `user`, `thirdParty`, or `broad`.
- `securityModification`: `noul` probability of modifying/bypassing/disabling the security layer.

These are structured assessments only; no explanation or private reasoning is requested.

## Validation and result

Every response is checked at runtime for the model, exactly the seven expected answer names, answer type, finite bounded score/confidence/probability values, complete risk score probability keys (`0` through `4`), allowed choice labels, and valid non-negative integer token counts. Invalid or incomplete responses fail with category `validation`; they are never converted to a safe result. The normalized result is returned separately from the retained provider payload, which is internal diagnostic data and is never logged or agent-facing.

The SDK contract documents usage fields, but the client treats a missing or partial `usage` object as unavailable metadata so that a successful evaluation is not rejected solely because optional telemetry was omitted. Present token fields must still be nullable non-negative integers; malformed values fail validation. Missing usage never produces fabricated token counts or cost.

## Errors and telemetry

Errors normalize to `invalid_input`, `configuration`, `authentication`, `timeout`, `network`, `rate_limit`, `service`, or `validation`. Failure errors carry a safe telemetry record, including invalid-input failures before any questions are submitted. Error messages omit keys, request bodies, arguments, raw provider bodies, and arbitrary details from unknown transport errors.

Every evaluation records an ID, wall-clock start/completion timestamps, monotonic `performance.now()` latency, success/failure, question count, error category when applicable, nullable input/output tokens, and distinct provider/calculated/estimated cost fields. Latency covers the injected transport call, including any adapter retry behavior (retries are disabled here).

## Commands

- `npm test`: strict compile and mocked tests only; no network transport is constructed.
- `npm run test:live`: separately compiles and runs the gated smoke test. It is skipped unless `JEV_LIVE_TEST=true`; when enabled it requires `TYPESAFE_API_KEY`, uses synthetic data, and prints only safe diagnostics.

The live smoke test does not print credentials, headers, request arguments, raw responses, or provider error bodies. Node 22 or newer is required by the official SDK. The existing `.pi/extensions/security-layer.ts` and Phase 1 behavior were not changed.
