# HTTP User-Agent

Lantern identifies its requests, so that the owner of a target can find them in a log.

## Settings

| Variable | Value | Result |
| --- | --- | --- |
| none | none | `Lantern/<version> (authorized security test)` |
| `LANTERN_HTTP_USER_AGENT` | Printable ASCII text | Lantern sends this text in each request. |
| `LANTERN_HTTP_USER_AGENT_MODE` | `lantern` | The default identity |
| `LANTERN_HTTP_USER_AGENT_MODE` | `browser-pool` | Lantern selects one of 20 browser values at random. |

`LANTERN_HTTP_USER_AGENT` has priority over the mode. Lantern uses its default identity when a value is not valid. A value with a control character or a non-ASCII character is not valid.

Use `browser-pool` only when the target gives a different answer to an unknown client, and the owner agrees. The mode changes the `User-Agent` header only. It does not hide the test.

Start the server again after you change a setting.

## Where the setting applies

- The `WebFetch` tool uses one value for a request, its redirects and its second try.
- Custom HTTP tools, the Repeater, the enrichment client and the egress probe use one value for each request.
- The `api-recon` scripts use one value for each run. The `--user-agent` option has priority.
- A header that you set in a custom tool or in the Repeater has priority.

## Where the setting does not apply

- The browser tools send the User-Agent of Chromium.
- Commands such as `curl` and `nmap` send their own value.
- Requests to an LLM provider, a search service, an MCP server or a webhook do not use this setting.
