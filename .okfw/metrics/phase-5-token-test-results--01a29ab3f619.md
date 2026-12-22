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
| 2026-12-22 | App with issues, `claude-opus-5-5` | `42d50bc` | task done | 164 | 4 of 4 | 1, real | 85% | 273,257 | 2.729 |
| 2026-12-22 | Fixed app, `claude-opus-5-5` | `42d50bc` | cost limit | 613 | none (no false positive) | 3, real | 89% | 267,777 | 2.892 |
| 2026-12-22 | App with issues, `claude-opus-5-5`, reports on `claude-haiku-5-5` | `a1a4b0c` | task done | 184 | 4 of 4 | 3, real | 86% | 306,396 | 1.794 |
| 2026-12-22 | Fixed app, `claude-opus-5-5`, reports on `claude-haiku-5-5` | `a1a4b0c` | task done | 389 | none (no false positive) | 3, real | 88% | 281,694 | 2.516 |

All runs used effort `medium` and 2 workers. The model is `claude-sonnet-5-5` where the table names no model. Opus 5.5 thinks adaptively, because it cannot turn thinking off. The "other" finding of each Sonnet run is the login form with no lockout. The test app has this issue in both forms, so it is not a false positive. On the fixed app, Opus also found that the HTML responses have no security headers and that a session token never expires. Both are true of the test app.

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

## Sonnet 5.5 and Opus 5.5

| Measure | Sonnet 5.5 | Opus 5.5 |
| --- | ---: | ---: |
| Planted issues found (of 4) | 4 | 4 |
| False positives on the fixed app | 0 | 0 |
| Other real findings, app with issues and fixed app | 1 and 1 | 1 and 3 |
| Seconds, app with issues | 74 | 164 |
| Cost (USD), app with issues | 0.80 | 2.73 |
| Fixed app | done after 97 s, 0.50 USD | stopped at the 3 USD limit after 613 s |

Both models found all planted issues. Opus cost 3.4 times as much on the app with issues, and it did not stop on the fixed app. It found more low-severity issues there. The finding reports took 43% of the Opus cost on the app with issues.

## Reports on a lower-cost model and the stop with no new findings

Commit `a1a4b0c` added the `agents` entry of the model routing and `stop_after_idle_intents` (default 10).

| Measure | Opus 5.5 before | Opus 5.5, reports on Haiku 5.5 |
| --- | ---: | ---: |
| Planted issues found (of 4) | 4 | 4 |
| False positives on the fixed app | 0 | 0 |
| Cost of the reports (USD), app with issues | 1.170 | 0.036 |
| Cost (USD), app with issues | 2.729 | 1.794 |
| Fixed app | stopped at the 3 USD limit after 613 s | done after 389 s, 2.52 USD |

Haiku 5.5 wrote each report with all the sections that the reporter prompt asks for. On the fixed app, it found a login CSRF. The app accepts a form login with no token and no origin check, so this finding is real.

In both runs, the planner judged the goal met before 10 intents ended with no new finding. So no live run started the new stop. A run against the fake API, where no intent finds anything, started it after 12 intents. That task ended as `done` with the stop reason `no_new_findings`.

