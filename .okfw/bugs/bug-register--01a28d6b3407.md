---
x-okfw-id: "01a28d6b-3407-770f-9ae9-5d3a4e93dd23"
title: "Bug register"
type: "Register"
tags:
  - "bugs"
  - "quality"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "Known defects and regressions tracked across Lantern phases."
---

# Bug register


This register tracks bugs and regressions found during Lantern hardening and testing.

## Open bugs

| ID | Area | Summary | Status |
| --- | --- | --- | --- |
| BUG-001 | `Dockerfile.safe` | Runtime image omits `openssh-client` and `openssl`, so SSH and mTLS probes fail. | Closed (Phase 4) |
| BUG-002 | `config/config.go` | `config.Load()` ignores JSON parse errors and returns a zero struct. | Closed (Phase 2) |
| BUG-003 | `agent/tools.go` | Multiple tool handlers ignore `json.Unmarshal` errors instead of returning repair errors. | Closed (Phase 2) |
| BUG-004 | `agent/prompt.go` | Per-second `{{.Now}}` in system prompts breaks LLM prompt-cache reuse. | Closed: no built-in prompt uses `{{.Now}}`, and the value changes one time each hour. An operator prompt that uses it pays for the cache one time each hour, and the prompt editor tells the operator |
| BUG-005 | `db/assets.go` | `rootDomainOrSelf` used the apex result as a success flag, so each subdomain became its own root domain. | Closed |
| BUG-006 | `schema/tools.cue` | Four input definitions were ambiguous, so valid intents, facts, goals and constraints were refused. | Closed |
| BUG-007 | `server/finding_workflow.go` | Startup migrations used the server context, so a stop during startup left them incomplete. | Closed |
| BUG-008 | `server` tests | The test package did not compile, so its tests did not run. | Closed |
| BUG-009 | `agent/worker_overview.go` | `pruneWorkerOverview` removed keys that do not exist and tested for the wrong list type. It now keeps the intent chain and its assets. It stays off by default until the evaluation set measures it. | Fixed |
| BUG-010 | `server/engine.go` | A planner round that added no intent, with an open goal and no intent to run, left the task idle until the 10-minute heartbeat. The engine now plans again at once, and a second such round wraps up the task. | Fixed |
| BUG-011 | `schema/report.cue` | `max_turns_per_intent` had the default 30. So a budget file that set only other limits also limited each worker to 30 turns, and a worker with no budget file had no limit. The default is now 0, which keeps the limit of the worker agent. | Fixed |
| BUG-012 | `norma` agent library | Before each model call, the library adds a message with the date in the local time of the server. The message is the first message of the call, so on a new date each running conversation writes its full history to the cache again. The system prompt keeps its cache. | Open: the change is in the library |
| BUG-013 | `server` | `go test -race` found five data races. `inflightCounter` read a new counter without atomics while a worker added to it. The agent resolver and its flag were two plain fields. Four background services ran without a wait group, and a test replaced the server context while two of them read it. A test read the log buffer while other goroutines wrote to it. | Fixed |
| BUG-014 | `cmd/lantern/main.go` | When the TLS flags were not valid, `lantern` wrote the error but did not exit. `Close` waited for services that stop only when the server context ends, and the context was still live. The deferred function now cancels the context first. | Fixed |
