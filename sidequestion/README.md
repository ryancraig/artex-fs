# Lantern Side Questions

The `sidequestion` package runs read-only side questions against an immutable checkpoint of a main agent context.
Side questions do not run tools, do not change the main transcript, and do not share the main cancel signal.

## Architecture

- `capture.go` wraps `QueryDeps` and `llm.Provider` so each main model request publishes an immutable `Snapshot`.
- `request.go` trims history, keeps tool calls paired with tool results, and enforces the model input budget.
- `context.go` summarizes older side history and older snapshot turns in bounded chunks when the window fills up.
- `service.go` runs a single model call through `Service` without a tool loop.

## Limits

- Each side question allows at most 12 summary calls.
- Side output defaults to at most 8192 tokens.
- Set `LANTERN_BTW_MAX_OUTPUT_TOKENS` between 256 and 32768 to override the output cap.
- Each HTTP parent allows one active side question, and the server allows at most four concurrent side questions.
