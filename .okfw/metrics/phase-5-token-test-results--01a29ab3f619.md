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

| Date | Run | Model | Result | Cost (USD) |
| --- | --- | --- | --- | ---: |
| 2026-12-21 | Baseline, app with issues | `claude-sonnet-5-5`, effort `medium` | The model declined the first two requests (planner and goals). The task did no work. | 0.052 |

The refusal category is not known: Lantern did not record `stop_details` before commit `643a3de`. Lantern now records it.

## Before and after

There is no baseline yet, so this table has no values. Two changes of phase 5 change the default behaviour: the cache of the conversation history and the refusal pause. The other changes stay off. They go on only after a baseline and a second run show two results. The issues found must not decrease. The false positives must not increase.

| Measure | Before | After |
| --- | ---: | ---: |
| Issues found (of 4) | n/a | n/a |
| False positives on the fixed app | n/a | n/a |
| Input tokens | n/a | n/a |
| Cache-read share of input | n/a | n/a |
| Cost (USD) | n/a | n/a |
