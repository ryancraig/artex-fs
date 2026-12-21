---
x-okfw-id: "01a28d6b-33ec-7c19-9011-5349bd159c80"
title: "SSHadowForge posture runbook"
type: "Guide"
tags:
  - "sshadowforge"
  - "runbook"
  - "security"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "How operators run headless Lantern against a Docker or Podman SSHadowForge stack."
---

# SSHadowForge posture runbook


This runbook describes how operators run headless Lantern against a local Docker or Podman SSHadowForge stack.

## Prerequisites

1. Start SSHadowForge and its target ACP stack with `zmake up RUNTIME=docker` or `RUNTIME=podman`.
2. Verify that Lantern uses standalone auth or a separate tooling ACP instance.
3. Set a strict CUE scope policy file for the lab network in `LANTERN_SCOPE_POLICY`.

## Procedure

1. Start Lantern with `docker-compose.safe.yml` and `docker-compose.sshadowforge.yml`.
2. Load test identities (`user-a`, `user-b`, `forge-machine`, and an `acp-agent` certificate) as typed credentials.
3. Launch a posture task with `skills/sshadowforge-posture/` through `/api/tasks` or `/mcp`.
4. Export results with `GET /api/exploration/findings/export?scope=all&format=sarif`.
5. Run `bin/lantern-gate` against the SARIF log and policy gate file.

## Verification

- `bin/lantern-gate` exits `0` when no blocking finding exists and `2` when a blocking finding fails the gate.
- Every exported SARIF 2.1.0 log validates against `schema/sarif.cue`.
