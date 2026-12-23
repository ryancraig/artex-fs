---
x-okfw-id: "01a29a14-b82a-78a4-a5b4-7f3ea8c95325"
title: "ADR-0012: Lantern identity in outbound requests"
type: "ADR"
tags:
  - "adr"
  - "security"
  - "http"
x-okfw-created: "2026-12-21T13:29:38-06:00"
x-okfw-timestamp: "2026-12-21T13:29:38-06:00"
description: "Requests identify Lantern by default, and a pool of browser values is an option."
---

# ADR-0012: Lantern identity in outbound requests

**Status:** Accepted
**Date:** 2026-12-21

## Context

Lantern sent a random browser User-Agent. The owner of a target could not identify the test in the logs.

## Decision

- Send `Lantern/<version> (authorized security test)` by default.
- Keep the pool of 20 browser values as an option. Set `LANTERN_HTTP_USER_AGENT_MODE=browser-pool` to use it.
- Let `LANTERN_HTTP_USER_AGENT` set one fixed value.
- Record the mode in the `PentestReport` and in SARIF.

## Consequences

- A firewall of the target can block Lantern by its name. Agree with the owner to permit it, or use the option.
- A report shows if a test used browser values.
