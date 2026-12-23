---
x-okfw-id: "01a28d6b-33cd-7456-8338-62c035c97d74"
title: "ADR-0009: Token efficiency and run budgets"
type: "ADR"
tags:
  - "adr"
  - "tokens"
  - "agents"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "Stable prompt prefixes, scoped subgraphs, tiered models, and CUE budgets cut token burn."
---

# ADR-0009: Token efficiency and run budgets


**Status:** Accepted
**Date:** 2026-12-19

## Context

Per-second timestamps in system prompts bust LLM prompt caches, full graph dumps repeat across every worker, and unbounded turns waste budget.

## Decision

- Keep static system prompts and tool schemas byte-identical across runs; move timestamps out of static prefixes.
- Send workers a one-hop scoped subgraph instead of the full graph, and skip idle LLM heartbeat wake-ups.
- Route mechanical tasks (compaction, auto-title, judge, recon) to lower-cost models via an intent `tier` field.
- Enforce CUE `#RunBudget` limits, target-and-error-class loop checks, compact tool output caps, and opt-in severity gating for the prose Reporter.

## Consequences

- Prompt cache hit rates rise and workers focus tokens on high-value exploitation and verification.
