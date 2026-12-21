---
x-okfw-id: "01a28d6b-3394-7ba0-89e1-9b760d9aba5b"
title: "ADR-0001: Hard fork and clean-room hardening policy"
type: "ADR"
tags:
  - "adr"
  - "security"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "ARTEX-FS builds from audited source and enforces Infrashift quality gates."
---

# ADR-0001: Hard fork and clean-room hardening policy


**Status:** Accepted
**Date:** 2026-12-19

## Context

ARTEX-FS starts from FailSafe ARTEX v0.3.32-failsafe.3. Operators use it to test the security posture of SSHadowForge.

## Decision

- Build every binary and container image from audited source in this repository.
- Keep `selfupdate.Enabled = false` and never pull prebuilt upstream images.
- Enforce Infrashift quality gates (`zmake`, `semscope`, `lexiscope`, `okfw`, `golangci-lint`) on all new and refactored code.
- Keep `internal/englishguard` green across shipped files.

## Consequences

- Every change has a reproducible build and an audited source trail.
- New contracts live in dedicated packages (`schema/`, `internal/schema/`, `internal/authz/`).
