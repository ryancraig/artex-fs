# decisions

<!-- okfw:generated — maintained by okfw; edits here are overwritten -->

## Concepts

* [ADR-0001: Hard fork and clean-room hardening policy](adr-0001-hard-fork-and-clean-room-hardening-policy--01a28d6b3394.md) - Lantern builds from audited source and enforces Infrashift quality gates.
* [ADR-0002: Remove the Web UI and serve a headless API](adr-0002-remove-the-web-ui-and-serve-a-headless-api--01a28d6b339c.md) - Lantern removes the Next.js console and serves only the API and MCP endpoints.
* [ADR-0003: Build system and quality gates](adr-0003-build-system-and-quality-gates--01a28d6b33a3.md) - zmake with ZMakefile is primary, Makefile keeps parity, and linters gate each change.
* [ADR-0004: CUE v0.18.0 closed contract schemas](adr-0004-cue-v0-18-0-closed-contract-schemas--01a28d6b33a9.md) - Every JSON request, tool call, judge verdict, config file, and report passes CUE validation.
* [ADR-0005: OASIS SARIF 2.1.0 output and policy gates](adr-0005-oasis-sarif-2-1-0-output-and-policy-gates--01a28d6b33b0.md) - Lantern exports OASIS SARIF 2.1.0 logs, versioned report envelopes, and CUE policy gates.
* [ADR-0006: NASA Power of 10 Go adaptation and ratchet](adr-0006-nasa-power-of-10-go-adaptation-and-ratchet--01a28d6b33b7.md) - semscope checks NASA Power of 10 rules with a Go overlay and a clean-package ratchet.
* [ADR-0007: ASD-STE100 prose and code comments](adr-0007-asd-ste100-prose-and-code-comments--01a28d6b33be.md) - lexiscope checks documentation and Go comments against ASD-STE100 and vocabulary.cue.
* [ADR-0008: Headless API hardening](adr-0008-headless-api-hardening--01a28d6b33c5.md) - The API accepts Bearer headers only, rejects CORS, limits auth rates, and supports TLS 1.3 mTLS.
* [ADR-0009: Token efficiency and run budgets](adr-0009-token-efficiency-and-run-budgets--01a28d6b33cd.md) - Stable prompt prefixes, scoped subgraphs, tiered models, and CUE budgets cut token burn.
* [ADR-0010: Opt-in ACP authentication and isolation](adr-0010-opt-in-acp-authentication-and-isolation--01a28d6b33d4.md) - Lantern accepts Oathkeeper JWTs and keto-cue checks from a dedicated tooling ACP instance.
* [ADR-0011: Mandatory scope and network enforcement](adr-0011-mandatory-scope-and-network-enforcement--01a29a14b822.md) - Each task needs an approved scope, and Lantern checks it in tools, proxies, probes and firewall rules.
* [ADR-0012: Lantern identity in outbound requests](adr-0012-lantern-identity-in-outbound-requests--01a29a14b82a.md) - Requests identify Lantern by default, and a pool of browser values is an option.
* [ADR-0013: ACP on the MCP endpoint only](adr-0013-acp-on-the-mcp-endpoint-only--01a29a5e7ea1.md) - ACP protects /mcp only: Lantern checks the Oathkeeper JWT and asks keto-cue for each tool.
* [ADR-0014: Token use, budgets and model routing](adr-0014-token-use-budgets-and-model-routing--01a29ab34d4d.md) - Lantern caches Claude history, records cost, applies run budgets and routes tiers to LLM profiles.
* [ADR-0015: Batch retest and proof of repair](adr-0015-batch-retest-and-proof-of-repair--01a29ccf0f8b.md) - One call retests the open findings of a task, and a fixed verdict needs traffic that the retest recorded.

