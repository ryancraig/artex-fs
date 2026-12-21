---
x-okfw-id: "01a28d6b-337b-7973-996e-b81b9bc0fb78"
title: "Roadmap"
type: "Roadmap"
tags:
  - "roadmap"
  - "plan"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "The six phases that harden Lantern for SSHadowForge posture checks."
---

# Roadmap


This roadmap tracks the seven phases that harden Lantern into a headless security test server for SSHadowForge.

## Phases

- [x] Phase 1: Initialize the OKF wiki, add ZMakefile and Makefile parity, remove the Web UI, and add the CUE v0.18.0 schema validator.
- [ ] Phase 2: Harden the headless API, add opt-in ACP authentication and authorization, and wire CUE schemas into HTTP, MCP, tools, judge, and config.
- [x] Phase 3: Build OASIS SARIF 2.1.0 output, versioned PentestReport envelopes, CUE policy gates, suppressions, and the lantern-gate CLI.
- [x] Phase 4: Add openssh-client and openssl to the runtime image, add typed credentials, and add the SSHadowForge posture skill and compose overlay.
- [ ] Phase 5: Enforce CUE scope guardrails, add fail-closed judge mode, and cut LLM token burn with stable caches, scoped subgraphs, and budgets.
- [ ] Phase 6: Refactor legacy Go packages and documentation to pass semscope and lexiscope across the full repository.
- [ ] Phase 7: Retest all open findings of a task in one call, put the verdicts in the reports, and accept `fixed` only with recorded traffic.

## Reopened work

A review on 2026-12-21 found that phases 2 and 5 were not complete. These items are open:

- The run budget has limits for tokens, cost and tool output, but nothing applies them.
- An intent has no `tier` that selects an LLM profile.
- The worker overview does not become smaller, because the code removes keys that do not exist.

These items are complete:

- Each task needs a scope. The guard reads commands, browser tools and MCP tools, and the proxies check the same scope. Refer to ADR-0011.
- Requests identify Lantern by default. Refer to ADR-0012.
- Each `/api` request body and each built-in tool input has a closed CUE contract. Refer to ADR-0004.
- Each JSON result of an `/mcp` tool has a closed CUE contract, and a model can correct an incorrect JSON answer two times. Refer to ADR-0004.
- The fingerprint of a finding uses its structured location, and a serious finding must have proof. Refer to ADR-0005.
- All packages use one CUE validator, and `/mcp` refuses a request when it is not available.
- ACP protects `/mcp` only, with the real contract of Oathkeeper and keto-cue. Refer to ADR-0013.

## Links

- [System overview](/architecture/system-overview--01a28d6b3381.md)
- [LOC and findings baseline](/metrics/loc-and-findings-baseline--01a28d6b33f5.md)
- [Security and hardening register](/security/security-and-hardening-register--01a28d6b33fd.md)
