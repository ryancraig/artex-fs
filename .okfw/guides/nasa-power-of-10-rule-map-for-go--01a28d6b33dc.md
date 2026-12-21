---
x-okfw-id: "01a28d6b-33dc-7542-9da7-215c27e1eac8"
title: "NASA Power of 10 rule map for Go"
type: "Guide"
tags:
  - "p10"
  - "standards"
  - "lint"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "How semscope and golangci-lint apply each NASA Power of 10 rule to ARTEX-FS Go code."
---

# NASA Power of 10 rule map for Go


## Tool

`zmake semscope` runs `semscope` with the `nasa-p10` ruleset and `.semscope.cue`. `zmake golangci` runs `golangci-lint` with `.golangci.yml`.

## Rule map

| Rule | Setting | Go adaptation |
| --- | --- | --- |
| 01 no goto, no recursion | Error | Use bounded iterative loops. |
| 02 bounded loops | Error | Add a maximum count or context exit. |
| 03 no dynamic allocation | Disabled in `.semscope.cue` | Enforce explicit upper bounds on slices, buffers, queues, and bodies. |
| 04 functions of 60 lines or less | Error | Split long functions into focused helpers. |
| 05 assertion density | Error | Check preconditions and return errors instead of panics. |
| 06 smallest scope | Error | Avoid mutable package globals. |
| 07 check return values | Error (`go_types: true`) | Check every error in calls, defers, and goroutines. |
| 08 limited preprocessor | Error | Keep build tags minimal. |
| 09 pointer indirection | Error | Replace function-typed callback fields with small interfaces. |
| 10 zero warnings | Error | Fix linter issues instead of adding `//nolint`. |

## Ratchet

`.lint-clean` lists each clean package. `zmake semscope` and `zmake golangci` enforce zero findings on every listed path. Add each refactored package to `.lint-clean` in Phase 6.

Related: [ADR-0006](/decisions/adr-0006-nasa-power-of-10-go-adaptation-and-ratchet--01a28d6b33b7.md).
