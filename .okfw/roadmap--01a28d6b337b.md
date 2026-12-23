---
x-okfw-id: "01a28d6b-337b-7973-996e-b81b9bc0fb78"
title: "Roadmap"
type: "Roadmap"
tags:
  - "roadmap"
  - "plan"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "The seven phases that harden Lantern for SSHadowForge posture checks."
---

# Roadmap


This roadmap tracks the seven phases that harden Lantern into a headless security test server for SSHadowForge.

## Phases

- [x] Phase 1: Initialize the OKF wiki, add ZMakefile and Makefile parity, remove the Web UI, and add the CUE v0.18.0 schema validator.
- [x] Phase 2: Harden the headless API, add opt-in ACP authentication and authorization, and wire CUE schemas into HTTP, MCP, tools, judge, and config.
- [x] Phase 3: Build OASIS SARIF 2.1.0 output, versioned PentestReport envelopes, CUE policy gates, suppressions, and the lantern-gate CLI.
- [x] Phase 4: Add openssh-client and openssl to the runtime image, add typed credentials, and add the SSHadowForge posture skill and compose overlay.
- [x] Phase 5: Enforce CUE scope guardrails, add fail-closed judge mode, and cut LLM token burn with stable caches, scoped subgraphs, and budgets.
- [x] Phase 6: Refactor legacy Go packages and documentation to pass semscope and lexiscope across the full repository.
- [x] Phase 7: Retest all open findings of a task in one call, put the verdicts in the reports, and accept `fixed` only with recorded traffic.

## Reopened work

A review on 2026-12-21 found that phases 2 and 5 were not complete. No item is open now. These items are complete:

- Each task needs a scope. The guard reads commands, browser tools and MCP tools, and the proxies check the same scope. Refer to ADR-0011.
- Requests identify Lantern by default. Refer to ADR-0012.
- Each `/api` request body and each built-in tool input has a closed CUE contract. Refer to ADR-0004.
- Each JSON result of an `/mcp` tool has a closed CUE contract, and a model can correct an incorrect JSON answer two times. Refer to ADR-0004.
- The fingerprint of a finding uses its structured location, and a serious finding must have proof. Refer to ADR-0005.
- All packages use one CUE validator, and `/mcp` refuses a request when it is not available.
- ACP protects `/mcp` only, with the real contract of Oathkeeper and keto-cue. Refer to ADR-0013.
- The engine applies the token and cost limits of the run budget, and the worker gives the tool output limit to the agent library. Refer to ADR-0014.
- An intent can have a `tier`, and `LANTERN_MODEL_ROUTING` maps tiers, compaction, titles and agent conversations to LLM profiles. Refer to ADR-0014.
- A task wraps up when a number of its intents end in a row with no new finding. Refer to ADR-0014.
- The scoped worker overview keeps the intent chain of the worker. Refer to ADR-0014.
- Claude requests cache the conversation history, each call records its cost, and a refusal pauses the task. Refer to ADR-0014.
- Each Go file passes semscope, lexiscope and golangci-lint, the tests of `server` included, and each path keeps its own assertion floor. Refer to ADR-0006.
- One call retests the open findings of a task, and a `fixed` verdict needs traffic that the retest recorded. Refer to ADR-0015.
- The token test set measured the scoped worker overview, a tool output limit of 10000 characters and the model routing. The finding reports stay on the main model, and the other settings stay off. Refer to ADR-0014 and the note "Phase 5 token test results".
- A planner round that stalls the task starts the next round at once (BUG-010). A budget file that sets no turn limit keeps the turn limit of the worker (BUG-011). Refer to ADR-0014.
- Each folder with Go files passes semscope, lexiscope and golangci-lint, and the gate fails for a Go folder that is not in `.lint-clean`. The full scans cover all Go code and the active documentation. Refer to ADR-0006.

## Links

- [System overview](/architecture/system-overview--01a28d6b3381.md)
- [LOC and findings baseline](/metrics/loc-and-findings-baseline--01a28d6b33f5.md)
- [Security and hardening register](/security/security-and-hardening-register--01a28d6b33fd.md)
