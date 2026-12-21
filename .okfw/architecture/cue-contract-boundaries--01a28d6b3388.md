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
| `schema/tools.cue` | Agent write tools | Rejects bad enums, bad types, and unknown keys before store writes. |
| `schema/judge.cue` | Safety judge | Enforces the closed verdict object and comment format. |
| `schema/api.cue` | HTTP `/api/` routes | Validates mutation payloads. Only three routes use it now. |
| `schema/api.cue` | `/mcp` JSON-RPC | Validates JSON-RPC envelopes and tool parameters. |
| `schema/config.cue` | `config.json` | Fails startup when configuration fields are invalid. |
| `schema/credentials.cue` | Engagement credentials | Types password, JWT, SSH key, SSH cert, and mTLS client records. |
| `schema/sarif.cue` | SARIF 2.1.0 export | Verifies every exported SARIF log against OASIS SARIF 2.1.0. |
| `schema/report.cue` | PentestReport export | Enforces the `lantern.infrashift.io/v1` envelope contract. |
| `schema/report.cue` | CI policy gate | Defines severity thresholds, proof levels, and timed suppressions. |
| `schema/report.cue` | Guard scope enforcer | Defines allowed and denied hosts, CIDRs, and ports. |
| `schema/report.cue` | Token run budget | Caps turns, tokens, and cost per intent and per task. |

Related: [ADR-0004](/decisions/adr-0004-cue-v0-18-0-closed-contract-schemas--01a28d6b33a9.md).
