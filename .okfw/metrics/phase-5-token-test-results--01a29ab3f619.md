---
x-okfw-id: "01a29ab3-f619-71af-a56f-2626325e9fb0"
title: "Phase 5 token test results"
type: "Metric"
tags:
  - "metrics"
  - "tokens"
  - "testing"
x-okfw-created: "2026-12-21T16:23:34-06:00"
x-okfw-timestamp: "2026-12-21T16:23:34-06:00"
description: "The token test set of phase 5 and its results."
---

# Phase 5 token test results

This note records the token test set of phase 5 and its results.

## Test set

- `eval/target/app.py` is a local shop app with four planted issues: CWE-79 (XSS), CWE-89 (SQL), CWE-639 (orders of other users) and CWE-22 (path traversal). With `--fixed`, the app has none of them. So each finding on it is a false positive.
- `eval/truth.json` lists the planted issues.
- `eval/run.py` starts the app and Lantern, runs one task, and pauses it at its cost limit. It keeps a ledger and refuses a run that can take the total spend past its limit.

## Results

Each cost is the list price of the recorded tokens. Before commit `fix(llmrec)` of 2026-12-22, Lantern gave cached tokens the full input price too, and it recorded up to 6 times the list price. The table gives the corrected cost. The Anthropic Console shows the real bill.

| Date | Run | Code | Stop | Seconds | Planted issues found | Other findings | Cache-read share | Cache-write tokens | Cost (USD) |
| --- | --- | --- | --- | ---: | --- | --- | ---: | ---: | ---: |
| 2026-12-21 | App with issues | before refusal handling | refusal | n/a | none | none | n/a | n/a | about 0.03 |
| 2026-12-22 | Refusal check, two runs | refusal handling | refusal (`cyber`) | 6 | none | none | 0% | 3,926 | 0.010 each |
| 2026-12-22 | Refusal check, approved workspace | refusal handling | cost limit | 26 | 1 of 4 | none | 61% | 94,348 | 0.288 |
| 2026-12-22 | Baseline, app with issues | before the cache fix | cost limit | 61 | 3 of 4 (no SQL injection) | 1, real | 53% | 384,296 | 1.162 |
| 2026-12-22 | App with issues | cache fix `3e47dd8` | task done | 74 | 4 of 4 | 1, real | 78% | 211,250 | 0.801 |
| 2026-12-22 | Fixed app | cache fix `3e47dd8` | task done | 97 | none (no false positive) | 1, real | 86% | 111,379 | 0.501 |

All runs used `claude-sonnet-5-5` at effort `medium`, with 2 workers. The "other" finding of each run is the login form with no lockout. The test app has this issue in both forms, so it is not a false positive.

The baseline stopped at its cost limit, and the run script read the cost with the old formula. So the baseline stopped at 1.16 USD of list price, not at 3 USD.

## Before and after

The cache fix gave a cache breakpoint to the static system prompt. Before the fix, each planner round and each new worker wrote the tools and the system prompt to the cache again.

| Measure | Before | After |
| --- | ---: | ---: |
| Issues found (of 4) | 3, stopped by the cost limit | 4, task done |
| False positives on the fixed app | not measured | 0 |
| Input tokens | 821,257 | 943,791 |
| Cache-write tokens | 384,296 | 211,250 |
| Cache-read share of input | 53% | 78% |
| Cost (USD) | 1.162 | 0.801 |

After the fix, the task did more work, finished on its own and cost 31% less. Cache writes are now the largest cost: 0.53 of the 0.80 USD. One run of each kind shows only large differences.
