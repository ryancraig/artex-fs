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

### Rule 5 (amended 2026-12-21)

Rule 5 asks for an average of two assertions in each function.
The code reached that average only with assertions that cannot fail. Examples are a check of a value right after the code sets it, and a `default` case that checks for a value of another case.
A review removed 51 of these. The real average of the clean paths then was 1.87.

- An assertion checks a condition that only a fault in the code can break. It never checks external input. For external input, the code returns or logs an error.
- In Go, `if err != nil { return ... }` does the recovery part of rule 5. A function reports the bad condition to its caller.
- semscope accepts only a whole number as the minimum. So `scripts/lint-semscope.sh` runs rule 5 with a minimum of 1.
- `.assert-floor` has a floor for each Go path in `.lint-clean`. `scripts/assert-floors.sh check` fails when a path falls below its own floor, or when a path has no floor.
- When a path joins `.lint-clean`, `scripts/assert-floors.sh add` writes its floor: its average at that time, cut to two decimals. A path that joins does not change the floor of another path.
- A commit can raise a floor when it adds real assertions. No commit lowers a floor.

### Phase 6 (2026-12-22)

- Each folder with Go files is in `.lint-clean`. The last one, `internal/refusal`, joined with a floor of 1.00.
- `scripts/lint-semscope.sh` fails when a folder with Go files is not in `.lint-clean`. So a new package cannot skip the gates.
- With `SEMSCOPE_ALL=1`, semscope scans each folder with Go files, with the rule 5 minimum of 1 and the floors.
- Both modes then scan each folder with Python files: `skills`, `eval`, `ci` and `tests`. Rule 5 does not apply to Python, because `python -O` removes each `assert` statement. The scripts report bad input with an error and an exit code. The other rules apply.
- With `DOC_LINT_ALL=1`, lexiscope scans the active documentation and each Go folder. Records stay out: the changelog, the audit reports, the record of the upstream imports and the code of conduct.

## Consequences

- New code never adds Power of 10 debt, and cleaned packages never regress.
- The assertion count shows real checks, and the checks in a clean path cannot decrease.
- A path with few assertions can join the gates. Its floor then shows where the code still needs real checks.
