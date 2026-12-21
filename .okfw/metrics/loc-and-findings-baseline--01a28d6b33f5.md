---
x-okfw-id: "01a28d6b-33f5-7096-a969-a9debe564fe8"
title: "LOC and findings baseline"
type: "Metric"
tags:
  - "metrics"
  - "loc"
  - "baseline"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "Line counts and lint findings at the start and after each phase."
---

# LOC and findings baseline


This note records the initial `semscope` and `lexiscope` baselines at commit `d97ca27` before Phase 1 changes.

## Baseline semscope findings (`nasa-p10`)

| Rule | Severity | Start (`d97ca27`) |
| --- | --- | ---: |
| `NASA-P10-01` no goto or recursion | error | 20 |
| `NASA-P10-02` bounded loops | error | 55 |
| `NASA-P10-03` no dynamic allocation | warning (adapted) | 1,480 |
| `NASA-P10-04` functions of 60 lines or less | error | 222 |
| `NASA-P10-05` assertion density | error | 2 |
| `NASA-P10-06` smallest scope | error | 201 |
| `NASA-P10-07` check return values | error | 835 |
| `NASA-P10-09` pointer indirection | error | 207 |
| `NASA-P10-10` zero warnings | error | 22 |
| Total non-R3 errors | error | 1,564 |

## Package error distribution at start

- `server/`: 731 errors
- `db/`: 290 errors
- `agent/`: 283 errors
- `intercept/`: 57 errors
- `internal/`: 48 errors
- `traffic/`: 35 errors
- Other 14 packages: 120 errors

## Baseline lexiscope findings (`ste-100`)

- Root and `docs/` Markdown files: 45 errors, 374 warnings (before `vocabulary.cue`).
- Leaf Go packages (`cmd`, `config`, `evidence`, `guard`, `intercept`, `oast`, `replay`, `report`): 42 errors, 267 warnings.
