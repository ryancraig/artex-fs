---
x-okfw-id: "01a28d6b-33b7-7c5d-a31a-64d6f6d8ab50"
title: "ADR-0006: NASA Power of 10 Go adaptation and ratchet"
type: "ADR"
tags:
  - "adr"
  - "p10"
  - "lint"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "semscope checks NASA Power of 10 rules with a Go overlay and a clean-package ratchet."
---

# ADR-0006: NASA Power of 10 Go adaptation and ratchet


**Status:** Accepted
**Date:** 2026-12-19

## Context

The initial `semscope` baseline reports 1,564 non-R3 NASA Power of 10 errors across inherited Go packages.

## Decision

- Configure `.semscope.cue` to disable `NASA-P10-03` (Go heap memory rule) and enforce hard upper bounds on slices, queues, buffers, and request bodies instead.
- Enable `go_types: true` on `NASA-P10-07` so every dropped error fails the gate.
- Track clean packages in `.lint-clean` and require zero findings on every listed path.
- Write all new code in Phases 1 to 5 to zero findings and add each refactored legacy package to `.lint-clean` in Phase 6.

## Consequences

- New code never adds Power of 10 debt, and cleaned packages never regress.
