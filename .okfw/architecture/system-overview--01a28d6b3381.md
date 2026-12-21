---
x-okfw-id: "01a28d6b-3381-799a-b8ef-548c37949d85"
title: "System overview"
type: "Architecture"
tags:
  - "architecture"
  - "overview"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "The headless Lantern runtime, stores, agent loops, and API boundary."
---

# System overview


Lantern is a headless autonomous security test server written in Go. Operators and external agents control it through JSON HTTP API routes under `/api/` and the stateless JSON-RPC endpoint `/mcp`.

## Core components

- `cmd/lantern`: Starts the HTTP server, the traffic proxy, the task engine, and the optional TLS 1.3 listener.
- `cmd/lantern-gate`: Evaluates exported SARIF 2.1.0 and PentestReport files against a CUE policy gate.
- `server/`: Serves `/api/` and `/mcp`, enforces authentication and authorization, and manages task lifecycles.
- `agent/`: Runs the Goals, Planner, Worker, and Retester agents through the tool catalog.
- `schema/` and `internal/schema/`: Store and verify closed CUE v0.18.0 contracts.
- `guard/` and `intercept/`: Evaluate PreToolUse scope rules, command rules, and the LLM judge.
- `traffic/`, `evidence/`, `replay/`, `oast/`: Record HTTP exchanges, bind evidence, compare identities, and capture callbacks.
- `report/`: Renders OASIS SARIF 2.1.0 logs, versioned PentestReport envelopes, Markdown, and CSV.

## Related decisions

- [ADR-0002](/decisions/adr-0002-remove-the-web-ui-and-serve-a-headless-api--01a28d6b339c.md)
- [ADR-0008](/decisions/adr-0008-headless-api-hardening--01a28d6b33c5.md)
- [ADR-0010](/decisions/adr-0010-opt-in-acp-authentication-and-isolation--01a28d6b33d4.md)
