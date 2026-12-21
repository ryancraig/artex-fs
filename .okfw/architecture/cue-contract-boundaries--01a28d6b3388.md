---
x-okfw-id: "01a28d6b-3388-74de-9cc3-8ccd90536d1c"
title: "CUE contract boundaries"
type: "Architecture"
tags:
  - "architecture"
  - "cue"
  - "schema"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "Every closed CUE schema that validates API, MCP, tool, judge, and report payloads."
---

# CUE contract boundaries


Lantern embeds closed CUE v0.18.0 schemas in `schema/` and validates JSON payloads in `internal/schema/`. Unknown fields fail validation.

## Contract map

| Schema file | Boundary | Purpose |
| --- | --- | --- |
| `schema/tools.cue` | Agent tools | Checks the input of each built-in tool before the tool runs. |
| `schema/answers.cue` | JSON answers of a model | Checks the judge verdict and the credentials that a model finds in a text. |
| `schema/requests.cue`, `schema/api.cue` | HTTP `/api/` routes | Checks each JSON request body. |
| `schema/api.cue` | `/mcp` JSON-RPC | Checks the JSON-RPC envelope and the arguments of each tool. |
| `schema/results.cue` | `/mcp` results | Checks the JSON result of each tool before it goes out. |
| `schema/responses.cue` | HTTP `/api/` responses | Contract tests compare the main responses with it. |
| `schema/config.cue` | `config.json` | Fails startup when configuration fields are invalid. |
| `schema/sarif.cue` | SARIF 2.1.0 export | Verifies every exported SARIF log against OASIS SARIF 2.1.0. |
| `schema/report.cue` | PentestReport export | Enforces the `lantern.infrashift.io/v1` envelope contract. |
| `schema/report.cue` | CI policy gate | Defines severity thresholds, proof levels, and timed suppressions. |
| `schema/report.cue` | Noise floor | Defines the findings that a report shows but the gate ignores. |
| `schema/report.cue` | Guard scope enforcer | Defines allowed and denied hosts, CIDRs, and ports. |
| `schema/report.cue` | Token run budget | Caps turns, tokens, and cost per intent and per task. |

## Rules

- `internal/modelanswer` reads each JSON answer of a model. When the answer is not valid, the model gets the exact error and can correct it two times. Then the call fails.
- A handler reads a JSON body only with `decodeBody` or `decodeOptionalBody`. Each call names a definition.
- The contract name of a tool comes from the tool name. For example, `list_facts` uses `#ListFactsInput`. The MCP tool `list_tasks` uses `#MCPListTasksInput`.
- `server/contracts_test.go` fails when a handler has no contract, or when no code uses a definition.
- Models and MCP clients can read only JSON Schema. `ToolSchema` makes it from the CUE contract, and each description comes from a CUE comment. Do not write a tool schema in Go.
- `internal/toolcontract` builds each tool. It sets the schema and checks the input.
- `server/testdata/tool_schemas.json` holds the text that the models see. To change it, change the contract and run the test with `UPDATE_TOOL_SCHEMAS=1`.
- Custom tools and external MCP servers have their own JSON Schema. The shell, file and web tools use the schema of the agent library. The CUE contracts do not apply to them.

Related: [ADR-0004](/decisions/adr-0004-cue-v0-18-0-closed-contract-schemas--01a28d6b33a9.md).
