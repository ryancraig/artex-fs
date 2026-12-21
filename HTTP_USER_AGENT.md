# HTTP request identity review

This review covers the Go HTTP requests in the repository, the Python / JavaScript scripts, the install scripts, the frontend examples, and the WebFetch / WebSearch implementation of norma v0.4.3 as actually used. The scope includes case variants of User-Agent, request header construction, proxy forwarding, redirects, and the direct retry after a proxy failure.

## Handled

| Channel | Finding and handling |
|---|---|
| Built-in WebFetch | The SDK hard-codes `norma/0.4` on the first and the retried request. worker, planner, main, and chat use a local adapter through the unified session entry point; the SDK's tool schema, permissions, static resource limits, proxy, CA verification, and HTML / RECON output are kept. |
| Asset auto-enrichment | Removed `artex-enrich/1.0`; HTTP probes use the unified policy. |
| Egress connectivity probe | Additionally found `artex-egress-probe/1.0`; removed and wired to the unified policy. |
| Static collection / same-origin crawler templates | Removed `spa-api-recon` / `spa-api-recon spider` and stopped urllib from filling in its own default UA; the entry request, downloads, redirects, and retries share the same configuration. |
| HTTP custom tools | Had no ARTEX-specific UA before, but Go filled in a default when none was set. Now uses the unified policy; explicit request headers in the template take precedence. |
| Request repeater | Had no ARTEX-specific UA before. Now uses the unified policy; the user's explicit request headers (including an empty value) take precedence, keeping the original request's configurability. |
| Recording proxy | When forwarding a request without a UA, Go added its default client identifier. The explicit-omission semantics are now preserved, and the empty header used internally to suppress the default is not shown in recordings. A random or fixed UA already chosen by the client is kept. |
| GitHub self-update | Additionally found two uses of `artex-selfupdate`, shared by the version query and by the checksum and release package downloads. Both were removed; like other requests they use a random browser sample or an explicitly configured non-empty UA, without a default ARTEX name. |
| Frontend mock | `ARTEX-worker/1.0` was only example HTTP text and never sent a request; the line was deleted to avoid confusion. |

## Configuration

The default is a random UA pool: Go and the two standalone Python templates embed the same 20 complete browser UA samples, covering the standard desktop formats of Chrome / Edge / Firefox / Safari. A complete sample is chosen at random, repeats are allowed, no random versions are spliced together, and no AI service is called.

The samples were checked and updated on 2026-11-11, using the standard format of recent stable versions of the mainstream browsers:

| Browser | Version | Platform | Count |
|---|---|---|---|
| Chrome | 154 / 155 / 156 / 157 | Windows / macOS / Linux | 12 |
| Edge | 156 / 157 | Windows / macOS | 4 |
| Firefox | 159 | Windows / macOS / Linux | 3 |
| Safari | 27.1 | macOS | 1 |

The browsers' normal UA reduction fields are kept (such as Chrome's `0.0.0` and the frozen macOS version); no tool name, random device model, extension marker, or custom suffix is added. "Common" refers to the standard UA format of mainstream browsers; it does not mean that the share of these 20 entries on target sites was measured, and the browser type and version can still be read from the UA.

Format and version references:

- [Chromium UA Reduction](https://www.chromium.org/updates/ua-reduction/)
- [Chrome stable release log](https://chromereleases.googleblog.com/search/label/Stable%20updates)
- [Edge UA format](https://learn.microsoft.com/en-us/microsoft-edge/web-platform/user-agent-guidance)
- [Edge stable release notes](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-stable-channel)
- [Firefox UA format](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/User-Agent/Firefox)
- [Firefox 159 release notes](https://www.firefox.com/en-US/firefox/159.0/releasenotes/)
- [Safari 27.1 release notes](https://developer.apple.com/documentation/safari-release-notes/safari-27_1-release-notes)

- Go draws once per logical HTTP request; WebFetch draws again for every tool call, and redirects, proxied requests, and the direct retry after a failure reuse the same value.
- A Python script draws once per run, and the entry request, concurrent resource downloads, and retries reuse the same value; a standalone call to `fetch()` chooses separately on every call.
- A non-empty, valid `LANTERN_HTTP_USER_AGENT` overrides the random value; an empty, whitespace-only, or invalid value falls back to the random pool. Go uses the system cryptographic random source; if the random source fails, the first non-empty valid sample in the pool is kept.
- Python's `--user-agent VALUE` takes precedence over the environment variable, and `--user-agent ''` still omits the header explicitly; a UA provided explicitly by an HTTP custom tool / the repeater (including an empty value) takes precedence in the same way, keeping the original request's control.
- A fixed value accepts printable ASCII only, with leading and trailing spaces removed; control characters and non-ASCII values fall back to the random pool, which prevents header injection.

A Go service uses the new configuration after a restart; with Docker, set it in `.env` and rebuild the container. Python templates run directly inherit the environment variable of the same name. The agent OPSEC prompt was updated to match, so the old prompt does not conflict with the platform's random policy; on anomalies such as rate limiting the agent still stops and does not continue in the current direction by switching the UA.

UA randomization does not change TLS, cookies, or other browser characteristics along with it and cannot guarantee that the client is unidentifiable; a third-party egress proxy may also rewrite the request headers again.

## Other channels checked and boundaries

| Channel | Result |
|---|---|
| SDK web search | norma's DDGS backend carries a fixed Firefox 128 browser UA without an ARTEX / norma name; it is sent only to the search service, is a compatibility policy of the dependency, was not changed, and is not controlled by this environment variable. No ARTEX-specific UA was found for Brave / Tavily or DeepSeek search. |
| Browser automation / runtime_harvest.js | Uses the browser's request headers; runtime forwarding copies the captured request headers, with no hard-coded ARTEX UA. |
| LLM requests / model list / JEV | No hard-coded ARTEX UA was found; HTTP libraries, SDKs, service protocols, and user-defined identifiers may still be present, and the target-traffic configuration is not applied to them. |
| MCP HTTP / SSE | No ARTEX UA was found; explicit custom headers are kept. The initialization body still carries `clientInfo.name = artex`, which is the protocol's self-reported identity towards the MCP service the user configured; it is not changed here. |
| Webhook / notifications | No hard-coded ARTEX UA was found; user-defined headers and the client's default behavior are kept. |
| Install scripts | No ARTEX UA was found; the curl that fetches the Docker install script still uses its native identity. External commands and user-built scripts are not covered by this policy. |
| phpfinger | Its source is not in the repository, so the default cannot be verified; it has to be configured through `--user-agent` in the standalone tool. |

`X-Lantern-Auth` in server responses is still used by the frontend to detect the unauthenticated Basic Auth state. It is part of the site's own response protocol towards its visitors, not a request header sent to target sites. This change does not alter that protocol and does not promise to remove server-side page, API, TLS, or other traffic characteristics.

## Regression validation

- Go: checks the real on-the-wire HTTP headers, random sample selection / fixed-value override / explicit empty value, the proxy and the direct retry after a failure, redirects, CA trust, static resource limits, HTML / RECON parsing, agent session registration, custom tool / repeater overrides, the self-update query and download, and proxy recording.
- Python: a local HTTP server verifies default random / environment variable / CLI override / explicit empty value, invalid header values, redirects, cookie retention, and artifact generation; no real target is contacted.

Local commands:

```sh
go test ./internal/httpidentity ./internal/webfetch ./enrich ./agent ./selfupdate ./traffic
go test ./server -run 'TestProbe|TestRepeater|TestRunHTTPTool|TestHTTPTool|TestTargetHTTPIdentity' -count=1
go test -race ./internal/httpidentity ./internal/webfetch ./enrich ./traffic
python3 -m unittest discover -s skills/api-recon/scripts -p 'test_*.py' -v
```

The targeted regressions above, the Go race check, and the 3 Python tests all pass. The regression after the pool was extended also checks for exactly 20 distinct samples, per-entry selection, and that the samples of Go and the two Python templates are identical.

On 2026-11-11, `go test ./... -count=1 -p 1 -timeout 180s` was run against the project's local PostgreSQL in a newly created, separate test database, which was dropped afterwards. The full suite did not pass completely:

- `TestGraphOverviewExpandsAssociatedCompanyScope` and `TestCaptureApprovalLifecycle` in `agent`, and `TestInterceptApprovalFilters` and `TestSideTaskArchiveVersions` in `db`, fail; the same failures were reproduced in a separate copy of the original commit `17c2fc5` with another newly created test database.
- On the first run, 3 `server` cases reported `directory not empty` while cleaning up temporary directories: `TestInheritedActivityDetailAndRelationDeletion`, `TestTaskMetadataPatchReturnsRenameAndPin`, and `TestTaskMetadataPatchGlobalAssetSharing`; these are not UA assertion failures. When the full `server` suite was run again in a newly created isolated database, these 3 passed but `TestCoreTaskLifecyclePG` reported `expected goal nodes seeded, got 0`. The full `server` suite passes on the original commit; after the change the full `server` suite has still not produced an all-green result.
