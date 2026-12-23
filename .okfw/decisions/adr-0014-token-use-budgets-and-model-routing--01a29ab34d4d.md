---
x-okfw-id: "01a29ab3-4d4d-7a73-a787-c05fca1208a0"
title: "ADR-0014: Token use, budgets and model routing"
type: "ADR"
tags:
  - "adr"
  - "tokens"
  - "agents"
x-okfw-created: "2026-12-21T16:22:51-06:00"
x-okfw-timestamp: "2026-12-21T16:22:51-06:00"
description: "Lantern caches Claude history, records cost, applies run budgets and routes tiers to LLM profiles."
---

# ADR-0014: Token use, budgets and model routing

**Status:** Accepted
**Date:** 2026-12-21

## Context

ADR-0009 set the aims for token use: stable prompt prefixes, a smaller worker overview, model tiers and run budgets. A review on 2026-12-21 found that most of it did not work:

- The built-in prompts did not use `{{.Now}}`, but Claude requests had no cache breakpoint on the conversation history. Each turn of a worker paid the full input price for its history again.
- The scoped worker overview removed keys that do not exist, so it did not become smaller.
- The run budget had limits for tokens, cost and tool output. No code applied them.
- An intent had no `tier` that selected an LLM profile.
- Current Claude models refused the requests of five roles, and Lantern did not record the cost of a call.

## Decision

- **Cache:** each Claude request asks for the automatic cache. So the next turn reads the conversation history from the cache. The system prompt keeps its own breakpoint. `{{.Now}}` stays in operator prompts only, rounded to the hour.
- **Cache, fixed on 2026-12-22:** the system prompt had no breakpoint when the agent had no MCP tools, and that is the usual case. The automatic cache writes an entry only at the end of a request. So each planner round and each new worker wrote the tools and the system prompt to the cache again. In the first baseline, 9 of 10 planner calls read nothing from the cache. Now the static part of the system prompt always has a breakpoint, and the intent of a worker follows it. A run against a fake API made 124 planner requests and 183 worker requests. All but the first of each had the cached prefix of an earlier request. Two workers that start at the same time cannot share an entry, because an entry is available only after the first response starts.
- **Cost:** each row of `llm_usage` has the list price of the call and the intent of a worker call. A declined call also has its refusal category and request ID.
- **Cost, fixed on 2026-12-22:** the model library gives `input_tokens` as the total input, and the cache reads and writes are parts of it. The cost formula and the token budgets counted those parts twice. So Lantern recorded up to 6 times the list price of a cached call. Now the full input price applies only to the uncached part, and the budget tokens are `input_tokens` less `cache_read`, plus `output_tokens`.
- **Refusal:** Lantern does not send a declined request again. It pauses the task with the reason `paused_by_refusal`.
- **Scoped overview:** with `LANTERN_WORKER_SCOPED_OVERVIEW`, a worker sees the intents of its own chain and of its assets, and their facts. Each list keeps 12 items and a count of the others. The setting stays off: refer to the defaults of 2026-12-22.
- **Budgets:** the engine reads the totals of a task and of an intent from `llm_usage`. Tokens are input, output and cache-write tokens. At `max_tokens_per_intent`, `max_task_tokens` or `max_cost_usd`, the worker cannot reach the target again and has six calls to record its results. A task over its limit claims no new intent, and pauses with the reason `paused_by_budget` when its work ends. Lantern reads the budget file again when it changes, so an operator can raise a limit and resume. A budget file that Lantern cannot read stops the task.
- **Turn limit (2026-12-22):** `max_turns_per_intent` had the default 30, and the default applied when a budget file did not set it. So a budget file for a cost limit or a tool output limit also limited each worker to 30 turns. Now the default is 0. A worker then keeps the turn limit of its agent, which is no limit when the agent sets none.
- **Search with no new findings (2026-12-22):** the planner prompt requires a new intent while a goal is open. So a task ended only when the model judged its goal met. On the fixed test app, Opus 5.5 never did, and it ran until its cost limit. Now `stop_after_idle_intents` limits the number of intents that end in a row with no new finding. The default is 10, and 0 turns the rule off. Before each planner round, the engine counts the intents that ended after the newest finding. At the limit, the task goes through the wrap-up of a timeout. The running work ends. Then the planner judges the goals one last time and adds no intent. The task then ends as `done` with the stop reason `no_new_findings`.
- **Stalled planner rounds (2026-12-22):** on the fixed test app, the planner judged the app clean three times. It did not mark the goal met and it added no intent. So no worker event woke it, and the task waited 10 minutes for the heartbeat each time. Now a round that ends with an open goal, no new intent and no open or running intent starts the next round at once. That round gets the prompt for a stalled search. When a second round in a row stalls, the task wraps up as for `stop_after_idle_intents`, with the stop reason `no_new_findings`. With `stop_after_idle_intents` 0, only the first stalled round starts the next round at once, and the heartbeat wakes the planner after that.
- **Tool output:** the worker gives `tool_output_chars` to the agent library, which writes a longer output to a file that the worker can read. The default stays at 30000 characters.
- **Routing:** `LANTERN_MODEL_ROUTING` names a file that CUE `#ModelRouting` checks. It maps the intent tiers `recon`, `exploit` and `verify`, compaction and titles to LLM profiles by name. A slot that a task pins to a profile keeps its pin. The safety judge does not move.
- **Agent routing (2026-12-22):** `agents` in the routing file maps the key of an agent to the profile of its conversations. For example, `{"agents":{"reporter":"low cost"}}` moves the finding reports to a lower-cost model. With Opus 5.5, the reports used 43% of the cost of the run with issues. The binding of the agent and the profile of a conversation come first. A name with no profile gives the usual profile and a log line.

With no budget file and no routing file, only the cache, the cost record and the refusal pause change the behaviour of Lantern.

- **Defaults (2026-12-22):** the token test set measured each setting on `claude-sonnet-5-5`. With no budget file and no routing file, Lantern does not change:
  - **Finding reports:** they stay on the profile of the task. An agent graded 18 reports blind against the source of the test app. The reports on `claude-haiku-5-5` had a mean score of 15.1 of 18 and 18 factual errors. The reports on Sonnet had 17.2 and 5 errors. The worst Haiku report understated the impact of an SQL injection. Haiku cut the cost of the reports by more than 90%. So `{"agents":{"reporter":"<profile>"}}` stays an option for an operator who accepts the risk.
  - **Recon tier, compaction and titles:** no default routing. Each run had one `recon` intent, and its calls on Haiku cost less than 0.01 USD. No run compacted a conversation, so the test set did not measure compaction.
  - **Scoped overview and `tool_output_chars`:** they stay off, and `tool_output_chars` stays at 30000. With the scoped overview and a limit of 10000 characters, the issues found and the false positives did not change. But on the app with issues, three runs with the usual settings cost 0.676 to 0.958 USD. The run with both settings cost 0.684 USD. So the test set showed no decrease in cost that is larger than the difference between two runs. The test app is too small for these settings. A larger target must measure them before they become defaults.

## Consequences

- An operator can limit the cost of a task and of one intent, and the limit is correct after a restart.
- An operator can run recon intents, compaction and titles on a model with a lower price.
- A change of the default behaviour ships only after the token test set shows two results. The issues found must not decrease. The false positives must not increase.
- On 2026-12-21, Claude Sonnet 5.5 declined the first two requests of the baseline run, so the test set had no results. On 2026-12-22, the test set measured each setting. No setting changes the default: refer to the defaults of 2026-12-22.
- The test set is one small app, and one run of a configuration can cost 40% more than another. A change of a default needs more than one run of each configuration.
- Refer to the note "Phase 5 token test results" in the metrics folder.
