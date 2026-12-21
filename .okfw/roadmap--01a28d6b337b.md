---
x-okfw-id: "01a28d6b-337b-7973-996e-b81b9bc0fb78"
title: "Roadmap"
type: "Roadmap"
tags:
  - "roadmap"
  - "plan"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "The six phases that harden ARTEX-FS for SSHadowForge posture checks."
---

# Roadmap


This roadmap tracks the six phases that harden ARTEX-FS into a headless security test server for SSHadowForge.

## Phases

- [x] Phase 1: Initialize the OKF wiki, add ZMakefile and Makefile parity, remove the Web UI, and add the CUE v0.18.0 schema validator.
- [x] Phase 2: Harden the headless API, add opt-in ACP authentication and authorization, and wire CUE schemas into HTTP, MCP, tools, judge, and config.
- [x] Phase 3: Build OASIS SARIF 2.1.0 output, versioned PentestReport envelopes, CUE policy gates, suppressions, and the artex-gate CLI.
- [x] Phase 4: Add openssh-client and openssl to the runtime image, add typed credentials, and add the SSHadowForge posture skill and compose overlay.
- [x] Phase 5: Enforce CUE scope guardrails, add fail-closed judge mode, and cut LLM token burn with stable caches, scoped subgraphs, and budgets.
- [ ] Phase 6: Refactor legacy Go packages and documentation to pass semscope and lexiscope across the full repository.

## Links

- [System overview](/architecture/system-overview--01a28d6b3381.md)
- [LOC and findings baseline](/metrics/loc-and-findings-baseline--01a28d6b33f5.md)
- [Security and hardening register](/security/security-and-hardening-register--01a28d6b33fd.md)
