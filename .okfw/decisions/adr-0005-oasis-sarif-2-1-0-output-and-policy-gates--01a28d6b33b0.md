---
x-okfw-id: "01a28d6b-33b0-7bcd-ab72-5814cde00029"
title: "ADR-0005: OASIS SARIF 2.1.0 output and policy gates"
type: "ADR"
tags:
  - "adr"
  - "sarif"
  - "report"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "Lantern exports OASIS SARIF 2.1.0 logs, versioned report envelopes, and CUE policy gates."
---

# ADR-0005: OASIS SARIF 2.1.0 output and policy gates


**Status:** Accepted
**Date:** 2026-12-19

## Context

Markdown and CSV exports cannot gate CI pipelines or feed security tools and policy engines such as `garmr`.

## Decision

- Build OASIS SARIF 2.1.0 output in `report/sarif.go` and verify every document against `schema/sarif.cue`.
- Populate native SARIF `webRequest` and `webResponse` objects from bound traffic after credential header redaction.
- Share deterministic finding fingerprints through `internal/fingerprint` to match duplicate findings and populate SARIF `partialFingerprints`.
- Export a versioned JSON envelope with `apiVersion: "lantern.infrashift.io/v1"` and `kind: "PentestReport"`.
- Add `cmd/lantern-gate` to evaluate `#PolicyGate` and time-bounded `#Suppressions`. It exits `0` on pass and `2` on failure.

## Consequences

- Lantern reports compose directly with Vizzini reports, GitHub security alerts, and automated release gates.
