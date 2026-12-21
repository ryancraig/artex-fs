---
x-okfw-id: "01a28d6b-33a3-71ff-886e-ec2008ea44d6"
title: "ADR-0003: Build system and quality gates"
type: "ADR"
tags:
  - "adr"
  - "build"
  - "gates"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "zmake with ZMakefile is primary, Makefile keeps parity, and linters gate each change."
---

# ADR-0003: Build system and quality gates


**Status:** Accepted
**Date:** 2026-12-19

## Context

Infrashift repositories use `zmake` with `@target:` task syntax and keep GNU `Makefile` as a fallback.

## Decision

- Use `ZMakefile` with `@target:` syntax and four-space recipes as the primary build file.
- Mirror every target and `## ` help line in `Makefile` with legacy Make syntax.
- Never invoke `$(MAKE)` in recipes so dry-run checks remain deterministic.
- Verify parity with `scripts/check-make-parity.sh` in `zmake parity`.
- Gate each phase with `zmake check`.
- Start targets with `scripts/mk.sh` (2026-12-21). It uses `zmake`, and it uses GNU Make when the computer has no `zmake`.
- Compare the text of the two files in each run. If the computer has the two tools, also compare the dry runs. CI sets `PARITY_STRICT=1`, so the gate fails there without `zmake`.
- Install `zmake` from its release with `scripts/install-zmake.sh`. `tools.lock` has the version and the checksums.

## Consequences

- Both `zmake` and GNU `make` execute the exact same build, test, and lint commands.
