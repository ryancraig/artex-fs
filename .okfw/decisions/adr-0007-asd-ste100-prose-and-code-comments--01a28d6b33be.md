---
x-okfw-id: "01a28d6b-33be-7a8c-8c9a-4360fede6cd3"
title: "ADR-0007: ASD-STE100 prose and code comments"
type: "ADR"
tags:
  - "adr"
  - "ste"
  - "docs"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "lexiscope checks documentation and Go comments against ASD-STE100 and vocabulary.cue."
---

# ADR-0007: ASD-STE100 prose and code comments


**Status:** Accepted
**Date:** 2026-12-19

## Context

Clear, unambiguous documentation and Go comments reduce operator errors and make prompts and tool descriptions more compact.

## Decision

- Run `lexiscope` with `--ruleset ste-100 --ruleset vocabulary.cue --fail-on note` in `zmake doc-lint`.
- Enforce ASD-STE100 on all `.okfw/` concepts, active docs, and Go comments in `.lint-clean`.
- Exclude immutable historical files (`audit/`, `README.upstream.md`, `CHANGELOG.md`, `LICENSE`) and generated `index.md` files.
- Add words to `vocabulary.cue` only for project concepts, tools, or standards.

## Consequences

- All new documentation, wiki entries, and refactored comments stay short, active, and consistent.
