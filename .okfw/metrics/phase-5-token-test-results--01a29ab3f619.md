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


## The three settings that stay off

On 2026-12-22, eight runs on `claude-sonnet-5-5` measured the settings that ADR-0014 keeps off. Each setting had one run on each app, next to a new baseline on the same binary (`a1a4b0c`). The options of `eval/run.py` are `--scoped-overview`, `--tool-output-chars` and `--low-cost-routes`.

- **Scoped overview:** `LANTERN_WORKER_SCOPED_OVERVIEW=1`.
- **Tool output 10k:** a budget file with `tool_output_chars` 10000. The file also sets `max_turns_per_intent` to 200. A worker with no budget file has no turn limit, but a budget file sets a limit of 30 turns by default.
- **Routing:** `claude-haiku-5-5` for the reporter agent, the `recon` tier, compaction and titles. The planner, the safety judge and the `exploit` and `verify` tiers stay on Sonnet.

| Run | App | Stop | Seconds | Planted issues found | Other findings | Cache-read share | Cache-write tokens | Worker cost (USD) | Cost (USD) |
| --- | --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: |
| Baseline | issues | task done | 67 | 4 of 4 | 1, real | 78% | 230,534 | 0.300 | 0.844 |
| Baseline | fixed | task done | 102 | none (no false positive) | 1, real | 86% | 127,678 | 0.353 | 0.559 |
| Scoped overview | issues | task done | 64 | 4 of 4 | 1, real | 83% | 177,919 | 0.209 | 0.719 |
| Scoped overview | fixed | task done | 97 | none (no false positive) | 1, real | 89% | 104,837 | 0.281 | 0.530 |
| Tool output 10k | issues | task done | 66 | 4 of 4 | none | 78% | 189,377 | 0.274 | 0.693 |
| Tool output 10k | fixed | task done | 74 | none (no false positive) | 1, real | 89% | 87,337 | 0.226 | 0.424 |
| Routing | issues | task done | 69 | 4 of 4 | 1, real | 80% | 240,484 | 0.228 | 0.422 |
| Routing | fixed | timeout | 1810 | none (no false positive) | none | 84% | 273,136 | 0.595 | 1.016 |

The "other" finding is the login form with no lockout, as in the earlier runs.

| Measure | Scoped overview | Tool output 10k | Routing |
| --- | ---: | ---: | ---: |
| Cost against the baseline, app with issues | -15% | -18% | -50% |
| Cost against the baseline, fixed app | -5% | -24% | +82% |
| Planted issues found | same | same | same |
| False positives | same | same | same |

- **Scoped overview:** the worker cost fell by 30% on the app with issues and by 20% on the fixed app. The run cost fell less, because the planner and the reports did not change.
- **Tool output 10k:** both runs cost less. The run with issues did not report the login with no lockout. That issue is not one of the planted issues.
- **Routing:** on the app with issues, the reports cost 0.023 USD on Haiku against 0.366 USD on Sonnet. Each run had one `recon` intent, and its worker made 6 and 9 calls on Haiku for less than 0.01 USD. No run compacted a conversation, so the compaction route did not run.
- **The routing run on the fixed app** found nothing and ran until the 30-minute limit. Its planner judged the app clean three times, but it did not mark the goal met and it did not add an intent. Each time, the task waited about 10 minutes for the heartbeat of the planner. Only 9 intents ended with no new finding, so the stop after 10 did not start. The planner ran on Sonnet, the same as in the other runs. So the routing is probably not the cause, but one run cannot show that.

In each run, the planner gave a `tier` to each intent with no change of its prompt: one `recon` intent and the others `exploit`.

Two baselines on the same configuration differ by about 5% (0.80 and 0.84 USD, 0.50 and 0.56 USD). Later baselines show more spread: refer to the section "The scoped overview and the tool output limit together". One run of each setting shows only large differences. The scoped overview and the lower tool output limit kept the issues found and the false positives the same. ADR-0014 requires this for a change of the default. Their savings are near the noise.

## Routing again, after the fix of stalled planner rounds

After a round that stalls the task, the engine now plans again at once. A second such round wraps up the task (BUG-010). One more routing run on the fixed app used this fix. Its planner prompt also describes `tier`.

| Run | App | Stop | Seconds | Planted issues found | Other findings | Cache-read share | Cache-write tokens | Cost (USD) |
| --- | --- | --- | ---: | --- | --- | ---: | ---: | ---: |
| Routing, before the fix | fixed | timeout | 1810 | none (no false positive) | none | 84% | 273,136 | 1.016 |
| Routing, after the fix | fixed | task done | 119 | none (no false positive) | 2, real | 85% | 172,840 | 0.533 |

The planner marked the goal met after 6 intents, so no round stalled and the new rule did not start. This run does not test the fix. The tests of `server` test it. The two other findings are the login with no lockout and a session token that never expires. Both are true of the test app.

Against the baseline on the fixed app (0.559 USD), the routing cost 5% less. On the app with issues, it cost 50% less, because the reports went to Haiku.

## Quality of the reports on Haiku 5.5

On 2026-12-22, four runs on the app with issues compared the finding reports of `claude-sonnet-5-5` and `claude-haiku-5-5`. Each model wrote the reports of two runs. The workers and the planner stayed on Sonnet. `eval/run.py` now waits until each finding has its report, and it saves the reports in the result file. Before this change, Lantern stopped while some reports were in progress.

| Reports on | Runs | Planted issues found | Report cost per run (USD) | Report length (characters) |
| --- | ---: | --- | --- | --- |
| Sonnet 5.5 | 2 | 4 of 4, two times | 0.397 and 0.305 | 2,245 to 4,024 |
| Haiku 5.5 | 2 | 4 of 4, two times | 0.021 and 0.027 | 5,667 to 8,496 |

An agent with no other context graded the 18 reports blind against the source of the test app. It did not know which model wrote a report. Each report has a score of 0 to 18.

| Measure | Sonnet 5.5 (9 reports) | Haiku 5.5 (9 reports) |
| --- | ---: | ---: |
| Mean score (of 18) | 17.2 | 15.1 |
| Accuracy (of 3) | 2.89 | 2.44 |
| Reproduction (of 3) | 2.89 | 2.89 |
| Evidence integrity (of 3) | 3.00 | 2.56 |
| Severity (of 2) | 2.00 | 1.89 |
| Remediation (of 3) | 2.44 | 2.33 |
| Structure (of 2) | 2.00 | 2.00 |
| Concision (of 2) | 2.00 | 1.00 |
| Factual errors | 5 | 18 |

In each group of reports for the same issue, a Haiku report never had the highest score. The steps of both models reproduce the issues. The Haiku reports are about twice as long, with repeated sections and steps that add nothing.

The most serious error is in a Haiku report on the SQL injection. It says that the attacker can read only the data of the products query. But a UNION query can read each table, also the `secrets` table. Other Haiku reports claim that other routes have the same defect, and that the app lets users register. They also contradict themselves about the session cookie. One Sonnet report and two Haiku reports on the path traversal invent a filter that the app does not have.

So Haiku 5.5 cuts the cost of the reports by more than 90%, but its reports have more errors. A report that understates the impact can make the owner of a system delay a fix.

## The scoped overview and the tool output limit together

On 2026-12-22, two runs on `claude-sonnet-5-5` used the scoped overview and a tool output limit of 10000 characters together. The budget file of these runs set `max_turns_per_intent` to 200, as in the runs of each setting alone. The script waited for the reports, as in the runs of the report check.

| Run | App | Stop | Seconds | Planted issues found | Other findings | Cache-read share | Worker cost (USD) | Report cost (USD) | Cost (USD) |
| --- | --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: |
| Both settings | issues | task done | 76 | 4 of 4 | none | 79% | 0.251 | 0.279 | 0.684 |
| Both settings | fixed | task done | 131 | none (no false positive) | 1, real | 90% | 0.313 | 0.077 | 0.563 |

Three runs on the app with issues use the usual settings with reports on Sonnet. They are the baseline and the two Sonnet runs of the report check.

| Measure | Usual settings, 3 runs | Both settings, 1 run |
| --- | --- | ---: |
| Cost (USD) | 0.676, 0.844 and 0.958 | 0.684 |
| Worker cost (USD) | 0.207, 0.300 and 0.368 | 0.251 |

The three runs with the usual settings differ by up to 42% in cost and 78% in worker cost. The baseline did not wait for its reports, so its cost is a little low. On the fixed app, both settings cost 0.563 USD, and the baseline cost 0.559 USD.

So the two settings did not decrease the issues found, and they did not increase the false positives. But the test set shows no decrease in cost that is larger than the difference between two runs with the usual settings. The test app is small. Few tool outputs are longer than 10000 characters, and the overview of a task with 4 to 6 intents is already short. A larger target is necessary to measure these settings.
