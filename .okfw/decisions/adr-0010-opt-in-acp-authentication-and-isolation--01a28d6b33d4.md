---
x-okfw-id: "01a28d6b-33d4-7c10-99e0-9f1f37f4bea0"
title: "ADR-0010: Opt-in ACP authentication and isolation"
type: "ADR"
tags:
  - "adr"
  - "acp"
  - "security"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "Lantern accepts Oathkeeper JWTs and keto-cue checks from a dedicated tooling ACP instance."
---

# ADR-0010: Opt-in ACP authentication and isolation


**Status:** Superseded in part by [ADR-0013](adr-0013-acp-on-the-mcp-endpoint-only--01a29a5e7ea1.md). The isolation rule stays.
**Date:** 2026-12-19

## Context

Autonomous agents and CI jobs need short-lived delegated identities and per-action authorization when they call Lantern `/api/` and `/mcp`.

## Decision

- Add an `internal/authz/` port with `standalone` mode and opt-in `acp` mode (`LANTERN_AUTH_MODE=acp`).
- In `acp` mode, verify only Oathkeeper-signed JWTs via JWKS, extract human `sub` and agent `act.sub`, and check `keto-cue` permissions with `deploy/acp/lantern-overlay.cue`.
- Stamp `(delegator, actor, session_id)` onto tasks, audit logs, PentestReport envelopes, and SARIF 2.1.0 invocations.
- Isolate failure domains: never front Lantern with the same ACP instance that runs inside the SSHadowForge stack under test.

## Consequences

- Operators can revoke sessions at once, use 60-second tokens, and keep full human-to-agent attribution without a circular trust link to the target stack.
