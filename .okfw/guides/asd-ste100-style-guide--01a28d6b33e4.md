---
x-okfw-id: "01a28d6b-33e4-7ae4-b043-d1646d54fa49"
title: "ASD-STE100 style guide"
type: "Guide"
tags:
  - "ste"
  - "docs"
  - "standards"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "The ASD-STE100 rules for ARTEX-FS documents and code comments, and the lexiscope gate."
---

# ASD-STE100 style guide


## Rules

- Write a procedure sentence with a maximum of 20 words.
- Write a description sentence with a maximum of 25 words.
- Write one instruction in each sentence.
- Use the active voice.
- Use the same term for the same concept each time.
- Start a Go doc comment with the identifier name.

## Tool

`zmake doc-lint` runs `lexiscope` with `--ruleset ste-100 --ruleset vocabulary.cue --fail-on note`. It checks `.okfw/` concepts and every clean path in `.lint-clean`.

## Vocabulary

Add a term to `vocabulary.cue` only when it names a project concept, a tool, or a standard. Rewrite other prose.

Related: [ADR-0007](/decisions/adr-0007-asd-ste100-prose-and-code-comments--01a28d6b33be.md).
