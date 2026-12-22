---
x-okfw-id: "01a29a5e-7ea1-79b0-9ba2-a67b4218328e"
title: "ADR-0013: ACP on the MCP endpoint only"
type: "ADR"
tags:
  - "adr"
  - "security"
  - "acp"
x-okfw-created: "2026-12-21T14:50:13-06:00"
x-okfw-timestamp: "2026-12-21T14:50:13-06:00"
description: "ACP protects /mcp only: Lantern checks the Oathkeeper JWT and asks keto-cue for each tool."
---

# ADR-0013: ACP on the MCP endpoint only

**Status:** Accepted
**Date:** 2026-12-21

## Context

ADR-0010 added ACP mode for `/api` and `/mcp`. A review found that this mode did not agree with ACP:

- It sent a flat subject to keto-cue. ACP gives each permission to a subject set, such as `acp/agent:<id>`.
- Its overlay was a namespace file. ACP reads a catalog of APIs, MCP tools and capabilities.
- It read a `sid` claim. The JWT of Oathkeeper does not have this claim.
- On `/api`, most write routes needed only the `read_task` permission, and the caller named its own target in a header.
- `/mcp` did not use ACP.
- A bad JWKS or keto-cue answer stopped the server with an assertion.

## Decision

- ACP protects `/mcp` only. `/api` keeps the local operator login in each mode.
- With `LANTERN_AUTH_MODE=acp`, `/mcp` accepts only the JWT that Oathkeeper signs. Lantern checks the RS256 signature, the key ID, the issuer, the `aud` claim, the times, `act.sub`, `acp_env` and `acp_object`. For an unknown key ID, Lantern reads the JWKS again, at most one time each 30 seconds.
- For each tool, Lantern asks keto-cue for `acp/mcp_tool:<env>:lantern/<tool>#invoke` with the subject set `acp/agent:<act.sub>`. ACP gives this permission only when the Delegator also has the capability.
- `tools/list` shows only the permitted tools. `tools/call` refuses another tool with the JSON-RPC code -32001.
- A fault of the JWKS or of keto-cue refuses the request. Data from the network never goes to an assertion.
- The access tokens of Lantern do not work on `/mcp` in ACP mode.
- A task that an Agent starts keeps the Delegator (`sub`) and the Agent (`act.sub`). The audit log, the `PentestReport` and SARIF name them. Lantern does not record a session ID, because ACP does not send one.
- `deploy/acp/lantern-catalog.cue` is the catalog entry for a tooling ACP. It has the capabilities `lantern-mcp`, `lantern-read`, `lantern-create` and `lantern-control`.

## Settings

| Variable | Value |
| --- | --- |
| `LANTERN_AUTH_MODE` | `acp` |
| `ACP_OATHKEEPER_JWKS_URL` | The JWKS URL of Oathkeeper |
| `ACP_ISSUER` | The `iss` claim of the JWT |
| `ACP_AUDIENCE` | The `audience` of the catalog entry, `lantern` |
| `ACP_KETO_READ_URL` | The read API of keto-cue |
| `ACP_API_NAME` | The API name in the catalog. The default is `lantern`. |
| `LANTERN_ACP_AGENT_MAX_ACTIVE_TASKS` | The unfinished tasks that one Agent can have. The default is 5, and 0 is no limit. |
| `LANTERN_ACP_AGENT_MAX_TASKS_PER_HOUR` | The tasks that one Agent can start in one hour. The default is 20, and 0 is no limit. |

## Consequences

- An operator gives an Agent access to Lantern in the ACP catalog, not with a Lantern token.
- An Agent has no Lantern token, so the token limits do not apply. Lantern applies its own task limits to each Agent, by the `act.sub` that each task records. A deleted task still counts for its hour. Lantern has these limits since 2026-12-22.
- The isolation rule of ADR-0010 stays: never use the ACP of a stack that Lantern tests.

## Verification

On 2026-12-21, an end-to-end test ran Lantern behind the dev stack of ACP. The Delegator had `lantern-mcp`, `lantern-read` and `lantern-create`, but not `lantern-control`.

- `tools/list` showed the 10 read and create tools, and not the control tools.
- `spawn_task` made a task. The task and its `PentestReport` named the Delegator and the Agent.
- `pause_task` gave the code -32001, and the audit log kept the refusal.
- A request that did not go through Oathkeeper got status 401.
- After the orchestrator revoked the session, Oathkeeper refused the next request with status 403.

The `sub` claim is the identity ID of the person in Kratos, not an e-mail address. Reports show this ID as the Delegator.
