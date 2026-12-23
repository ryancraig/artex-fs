---
x-okfw-id: "01a28d6b-33fd-7e6a-b1c5-55c683dd9f9e"
title: "Security and hardening register"
type: "Security"
tags:
  - "security"
  - "audit"
  - "hardening"
x-okfw-created: "2026-12-19T02:29:02-06:00"
x-okfw-timestamp: "2026-12-19T02:29:02-06:00"
description: "Tracked residual audit items and security controls in Lantern."
---

# Security and hardening register


This register tracks security controls and residual audit items from `audit/artex-v0.3.32-audit.md`.

## Tracked items

| Item | Risk | Planned fix | Status |
| --- | --- | --- | --- |
| Cookie and query-string JWT auth | CSRF and log token leaks | Remove cookies and `?token=`, accept Bearer header only (Phase 2). | Closed |
| Wildcard CORS on `/api/` | Browser cross-origin access | Remove CORS and reject foreign `Origin` headers (Phase 2). | Closed |
| Unbounded HTTP JSON bodies | Memory exhaustion | Enforce `http.MaxBytesReader` and CUE schemas globally (Phase 2). | Closed |
| Unthrottled login endpoint | Password brute force | Add per-IP auth rate limiter (Phase 2). | Closed |
| `.restore-pending` in `dataDir` | Worker can stage DB restore | Store HMAC-SHA256 in `keyDir` and verify on boot (Phase 2/5). | Closed |
| RCE-equivalent admin endpoints | Token escalation to host RCE | Gate behind `LANTERN_ALLOW_UNSAFE_ADMIN_ENDPOINTS=1` (Phase 2). | Closed |
| Missing technical scope guard | Worker drift outside target | Refuse a task without a scope. Check tools, proxies, Repeater and probes. Supply firewall rules (ADR-0011). | Closed |
| Fail-open LLM judge | Parse slip allows unsafe call | Add CUE `#JudgeVerdict` repair and `LANTERN_JUDGE_FAIL_CLOSED=1` (Phase 2/5). | Closed |
| Indirect prompt injection (`GHSA-9fqx-7xv3-gj58` / `CVE-2026-151911`) | Target HTML comments hijack agent | Wrap untrusted tool output in nonce-tagged `UNTRUSTED_OUTPUT` blocks and inject prompt boundary. | Closed |
| Workspace traversal and MITM CA key exposure (`CVE-2026-145661` / `CVE-2026-151920`) | Symlink escape or CA private key leak | Reject symlinks and `traffic/_ca` in `wsResolve` and set `0600` on CA key. | Closed |
| Custom HTTP tool SSRF (`CVE-2026-147688` / `GHSA-vfc2-m2rg-f8r3`) | Redirect or direct call to metadata IP | Check target and redirects against metadata blocklist, scope policy, and safe dialer. | Closed |
| Backup packer symlink race (`GHSA-mq67-2pqw-xhc6`) | Swapped symlink packs host secrets | Open files via `os.OpenRoot` and verify regular file descriptor mode. | Closed |
| Intercept fail-open and quote bypass (`CVE-2026-151926` / `CVE-2026-151928`) | Rule load error or quotes skip gate | Gate `ExecuteExtraTool`, fail closed on rule errors, and normalize shell quotes. | Closed |
| ACP routes with a weak permission check | Caller with read access can change data | Remove the ACP branch from `/api` and check each `/mcp` tool with keto-cue (ADR-0013). | Closed |
| Assertions on data from the network | A bad JWKS or keto-cue answer stops the server | Return an error in `internal/authz` (ADR-0013). | Closed |
| Random browser User-Agent by default | The target owner cannot identify the test | Identify Lantern by default, and keep the browser pool as an option (ADR-0012). | Closed |
| Linked tasks in `get_task_graph` | A token for one company reads a task of a different company | Give only the linked tasks that the token may see (ADR-0004). | Closed |
| `/mcp` results without a contract | A secret in a new field goes to an external agent | Check each JSON result with a closed contract (ADR-0004). | Closed |
| Silent limit in `lantern-gate` | A critical finding after 10,000 results passes the gate | Stop with an error (ADR-0005). | Closed |
| SARIF proof level in `lantern-gate` | A critical finding with traffic passes when `min_poe_level` is 2 | Read whole numbers from the CUE decoder (ADR-0005). | Closed |
