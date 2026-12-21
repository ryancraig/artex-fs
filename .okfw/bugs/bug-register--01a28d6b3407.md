---
x-okfw-id: "01a28d6b-3407-770f-9ae9-5d3a4e93dd23"
title: "Bug register"
type: "Register"
tags:
  - "bugs"
  - "quality"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "Known defects and regressions tracked across ARTEX-FS phases."
---

# Bug register


This register tracks bugs and regressions found during ARTEX-FS hardening and testing.

## Open bugs

| ID | Area | Summary | Status |
| --- | --- | --- | --- |
| BUG-001 | `Dockerfile.safe` | Runtime image omits `openssh-client` and `openssl`, so SSH and mTLS probes fail. | Closed (Phase 4) |
| BUG-002 | `config/config.go` | `config.Load()` ignores JSON parse errors and returns a zero struct. | Closed (Phase 2) |
| BUG-003 | `agent/tools.go` | Multiple tool handlers ignore `json.Unmarshal` errors instead of returning repair errors. | Closed (Phase 2) |
| BUG-004 | `agent/prompt.go` | Per-second `{{.Now}}` in system prompts breaks LLM prompt-cache reuse. | Closed (Phase 5) |
