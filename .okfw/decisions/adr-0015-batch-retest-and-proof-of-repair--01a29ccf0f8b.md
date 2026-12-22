---
x-okfw-id: "01a29ccf-0f8b-7283-8063-c3ae5bfc8b97"
title: "ADR-0015: Batch retest and proof of repair"
type: "ADR"
tags:
  - "adr"
  - "retest"
  - "reports"
x-okfw-created: "2026-12-22T02:12:25-06:00"
x-okfw-timestamp: "2026-12-22T02:12:25-06:00"
description: "One call retests the open findings of a task, and a fixed verdict needs traffic that the retest recorded."
---

# ADR-0015: Batch retest and proof of repair

**Status:** Accepted
**Date:** 2026-12-22

## Context

A team fixes the findings of a task and then wants to know which fixes work. Before this decision, a person started one retest for each finding. The retest agent then gave a verdict of `fixed`, `reproduced` or `inconclusive`, and a `fixed` verdict closed the finding. The agent did not have to show traffic for this verdict. So a model could close a finding with only a text claim.

A second run of the full task is not a good alternative. A new run finds issues in a different order and with different words. A comparison of two runs then shows "new" and "fixed" findings that are only changes in the words.

The CI gate also could not see a retest. `PentestReport` had only a `retest_verdict` field, and SARIF had nothing. So a gate passed a finding with the status `fixed`, also when nobody had tested the fix.

## Decision

### One call retests the open findings of a task

- `POST /api/tasks/{id}/retests` and the MCP tool `retest_task_findings` start a batch. `GET /api/tasks/{id}/retests` and the MCP tool `list_task_retests` show the last retest of each finding.
- A batch takes each open finding of the task (`pending`, `in_progress` or `confirmed`), or the findings that the caller names. It has at most 50 findings. It skips a finding with a closed status, a finding of another task and a finding with an active retest. It tells why.
- A batch needs the scope of the task. Without a scope, or when the task reached its run budget, the call gets 409.
- At most 2 retests run at the same time on one Lantern. Before each retest starts, the batch checks the budget again. If the task reached its budget or the service stops, the batch stops the retests that did not start.
- Each retest charges its model use to the task of its finding, so the run budget of the task covers the retests.
- The caller can give `tested_version`, the version or build under test. Each retest of the batch keeps it, with the `batch_id`.
- In ACP mode, `retest_task_findings` needs the `lantern-control` capability, and `list_task_retests` needs `lantern-read`.

### A fixed verdict needs traffic that the retest recorded

- `record_finding_retest_result` has a new field `proof_traffic_ids`. The CUE contract and the store refuse a `fixed` verdict without at least one ID.
- For each ID, Lantern checks three things:
  1. The traffic store has the exchange.
  2. The proxy recorded it at or after the start of this retest. Old traffic is not proof.
  3. It goes to a host of the finding: the target of its location, or a host of its traffic evidence.
- The new tool `replay_finding_request` sends the original request of the finding again, through the recording proxy and the scope checks. It returns the status, a part of the body and the traffic ID. A replay costs no model tokens, so the retest prompt tells the agent to start with it. A replay is not possible when the finding has no traffic evidence or the store keeps the body only as a blob. Then the agent tests by hand with the traffic tools.
- A `reproduced` or `inconclusive` verdict can also give proof IDs. Lantern calls a retest *verified* when it completed with a verdict and has proof traffic.
- On start, Lantern updates the built-in retest prompt and the tool description, but only if nobody changed them.

### Reports and the gate show the retest

- `PentestReport` and SARIF carry `retest` for each finding: the verdict, `tested_at`, `tested_version`, the summary, `proof_traffic_ids` and `verified`. This replaces `retest_verdict`.
- `#PolicyGate` has a new rule `require_verified_fix` (default `false`). With this rule, a finding with the status `fixed` or `resolved` blocks the gate unless its last retest is a verified `fixed` verdict.
- `lantern-gate` reads the retest from both formats. A SARIF result that the triage status suppresses still reaches the policy when the rule applies.

## Consequences

- A model cannot close a finding with only a text claim. Each `fixed` verdict points to traffic that a person can read.
- A fix for a finding with no traffic evidence costs more tokens, because the agent must make the request itself.
- A host check can be too narrow for a finding that has no target and no traffic evidence. In that case Lantern accepts traffic to any host, and the scope of the task still applies.
- The proof check reads time in seconds. Traffic that the proxy recorded in the same second as the start of the retest counts as proof.
- Reports from before this decision have no `retest`, so `require_verified_fix` blocks each closed finding in them until a new retest runs.
