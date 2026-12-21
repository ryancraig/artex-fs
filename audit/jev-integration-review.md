# Jev / System One integration review

Review date: 2026-11-03. Protocol basis: the official TypeSafe `https://api.typesafe.ai/openapi.json` (OpenAPI 3.1.0, API schema 0.2.0).

## Requests and configuration

- Uses a Bearer API key and submits `model`, `state`, and named `questions` through `POST /v1/systemone`. Intercept verdicts use a `choice` question with `allow / ask / deny` criteria.
- `GET /v1/models` returns `models[].name`, not OpenAI's `data[].id`. The model management page can load the models available to the account; the default alias is `jev-latest`.
- The Base URL may be the service root, `/v1`, or the full `/v1/systemone` address; only HTTP(S) is accepted, and query parameters and fragments are rejected.
- Uses the dedicated proxy from the configuration; an empty proxy means a direct connection, and the process proxy environment is not inherited. A Jev configuration can only be used as the intercept judge; it cannot be set as a chat or task model.

## Verdicts and failure handling

- Validates the type of `answers.decision`, the verdict value, the required confidence, and the three probability fields. Confidence and probabilities must be finite numbers in 0–1; an invalid response enters the existing retry/failure policy and is never treated as a valid allow.
- Results below the configured threshold are escalated to human approval; when the evidence is incomplete or truncated, a Jev `allow` becomes `ask`.
- HTTP errors, malformed responses, and cancellation/timeout count as call failures; production calls honor the judge's per-attempt timeout and retry configuration. The connection test and the model list query are limited to 30 seconds.
- Accounting uses the official `usage.input_tokens / output_tokens`; review records keep the input and configuration digests.

## Validation scope

Automated tests cover the native model list protocol, proxy, URL normalization, normal verdicts, abnormal responses, low confidence, evidence truncation, usage, and the wiring of the management endpoints; the frontend type check, static export, and existing frontend API regression tests are also part of release validation.

**No production service was called with a real Jev API key.** The virtual machine has no saved Jev profile, and the currently enabled judge is a different model. Protocol and mock-service tests cannot prove actual account permissions, balance, service reachability, or the accuracy of the model's verdicts; before production use, a Jev configuration must still be saved and the connection test and acceptance on business samples carried out.

This new version contains the Jev feature and the fixes above. The historical `v0.3.25` does not include the Jev integration; restoring the virtual machine to that version does not deploy the Jev feature.
