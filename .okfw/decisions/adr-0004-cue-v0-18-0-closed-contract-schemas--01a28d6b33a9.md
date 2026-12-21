---
x-okfw-id: "01a28d6b-33a9-7f28-bdf3-ff8a12c5f263"
title: "ADR-0004: CUE v0.18.0 closed contract schemas"
type: "ADR"
tags:
  - "adr"
  - "cue"
  - "schema"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "Every JSON request, tool call, judge verdict, config file, and report passes CUE validation."
---

# ADR-0004: CUE v0.18.0 closed contract schemas


**Status:** Accepted
**Date:** 2026-12-19

## Context

ARTEX previously decoded JSON with raw `json.Unmarshal`, ignored errors in tool handlers, and allowed unknown fields across HTTP and MCP routes.

## Decision

- Pin `cuelang.org/go v0.18.0` (pure Go, `CGO_ENABLED=0`) to align with SSHadowForge.
- Store closed CUE definitions in `schema/` and embed them in the Go binary.
- Verify raw JSON through a single concurrency-safe `internal/schema.Validator` with `cue.Concrete(true)`.
- Return flattened per-path CUE errors to HTTP clients (`400 Bad Request`), MCP clients (`-32602`), and LLM agents for repair turns.

## Consequences

- Unknown keys and invalid enum values fail fast at every contract boundary.
- LLM tool and judge errors drive bounded self-repair instead of silent zero-values.

## Update 2026-12-21

- Each `/api` request body, each `/mcp` tool call and each built-in agent tool call now has a closed contract.
- A request with an unknown field gets status 400, and the error gives the path of the field. A body that is too large gets status 413.
- The CUE contract of a tool is the only source of its JSON Schema. Go code has no tool schema now. The providers and the MCP protocol accept only JSON Schema.
- When the verdict is not valid after two corrections, the judge does not permit the call. The `retry_count` of the judge now applies only to failed calls. When a call asks the model to correct its answer, its usage record has the status `repair`.
- `encoding/jsonschema` of CUE is experimental. The CUE version has a fixed value in `go.mod`, and a test compares the result with a stored file.
- A database keeps the tool schemas that it got at its first start. An operator can change them. The contract always checks the input.
- **Change that is not compatible:** a client that sends a different `Content-Type` than `application/json` gets status 400. For `curl -d`, add the header.
- The `tier` of an intent is not in the contract, because no code used it. Phase 5 adds it again with the profile selection.
- The unused credential contract is not in the repository now. It did not agree with the stored credential types.
- Each JSON result of an `/mcp` tool now has a closed contract. A field that is not in the contract, for example a secret, cannot go out. When a read tool gives an incorrect result, the client gets an error. A tool that already made its change gives its result, and the log shows the problem. An error could make the client do the change again.
- A contract test compares the main `/api` responses (health, version, error, tasks, scope policy, findings, report envelope) with their contracts. The other `/api` responses have no contract yet.
- `get_task_graph` on `/mcp` gave a summary of each linked task. A token for one company could read a linked task of a different company. Now the result has only the tasks that the token may see.
