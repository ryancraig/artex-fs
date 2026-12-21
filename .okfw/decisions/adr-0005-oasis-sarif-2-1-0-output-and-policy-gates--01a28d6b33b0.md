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

## Update 2026-12-21

- `report_finding` must give a `location`: the CWE identifier of the weakness, the target, and for HTTP the method, the path and the parameter.
- The fingerprint uses this location. Before, a search in the text of the model found the endpoint, so new words could change the fingerprint. Then a suppression did not match, or the same finding occurred two times.
- An object identifier in a path becomes `{id}`: `/orders/17` and `/orders/42` give the same fingerprint. The database ID of an asset is not in the fingerprint, so a suppression also matches in a later task.
- A location with only a host name does not identify a finding. Then the fingerprint uses the text, as before.
- A finding from an older version has no location and keeps its fingerprint.
- **Known limit:** two models can select different CWE identifiers for the same weakness. Then the fingerprints are different.
- A critical or high finding must have evidence, a traffic reference, or a hint with traffic. If not, the tool refuses it and gives the cause to the agent.
- `#NoiseFloor` gives the findings that a report shows but the gate ignores. The default is a low finding with no evidence. The report has these findings in `filtered`. A rule cannot apply to a critical or high finding: use a suppression, which has a reason. Use `-noise-floor <file>` to give other rules to `lantern-gate`.
- `lantern-gate` had three defects, and each now has a test:
  - It did not read more than 10,000 results and could accept a report with a critical finding after that limit. Now it stops with an error.
  - It did not read the proof level of a SARIF result, so `min_poe_level: 2` accepted a critical finding with traffic.
  - It refused a report envelope that had only closed findings, but it accepted the same findings as SARIF.
