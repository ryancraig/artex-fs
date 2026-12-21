# Out-of-band callbacks (OAST)

Some types of issue cause an effect only on a different system. Examples are blind SSRF, XXE, blind SQL injection and out-of-band commands.
To find these issues, an agent can get a callback token from Lantern.

This is **phase 1**: an HTTP callback listener. Lantern does not have DNS or SMTP listeners yet.
It does not support external providers (interactsh and similar), and it does not make findings from callbacks automatically.
A callback shows that the target sent the request. The agent must match the callback to the payload, and then record the finding.

## Turn on the feature

The feature is off by default.

```bash
export LANTERN_OAST=1
export LANTERN_OAST_PUBLIC_URL=https://oast.example.com   # tunnel / public endpoint
export LANTERN_OAST_ZONE=oast.example.com                  # optional host-style tokens
export LANTERN_OAST_BIND=127.0.0.1:8088                    # optional; loopback only
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `LANTERN_OAST` | off | `1`, `true`, `yes` or `on` starts the listener |
| `LANTERN_OAST_BIND` | `127.0.0.1:0` | The listener address. Lantern refuses a host that is not loopback. |
| `LANTERN_OAST_PUBLIC_URL` | empty | The absolute `http(s)` base URL of the operator's tunnel |
| `LANTERN_OAST_ZONE` | empty | A DNS zone. With it, Lantern also gives a `token.zone` host name. |

Without `LANTERN_OAST_PUBLIC_URL`, the callback URLs point to the loopback listener.
A target cannot get to a loopback address, so these URLs are only for local tests.
Use a tunnel or a port forward that you control to make the listener available. Lantern never listens on a public interface itself.

When you set `LANTERN_OAST_ZONE`, each token also has a `callback_host`, such as `abc234def567.oast.example.com`.
Lantern does not start a DNS server for this.
Point the wildcard `*.oast.example.com` to the same tunnel.

## Agent procedure

1. `oast_token` gives a token and a `callback_url`. It also gives a `callback_host` when you set a zone.
   A token is valid for 60 minutes by default, and for 24 hours at most.
2. Put the URL or the host in the payload that you test.
3. `oast_poll` shows the callbacks that the token received. To get only new callbacks, send `next_after_id` from the last poll.
4. Match the callback to the payload. Then record the fact or the finding with the usual graph tools.
   `oast_poll` only reads data. It does not make a finding.

## Storage and safety

- Lantern adds tokens to the `oast_tokens` table and callbacks to the `oast_interactions` table. It never changes a row after it writes it.
- A callback with an unknown or expired token, or one over the rate limit, gets a usual `200 ok` answer.
  Lantern does not keep it, so the tables do not fill with requests from unknown senders.
- Lantern keeps at most 64 KiB of each request body. The tool shows at most 8 KiB of each body. Lantern sends no callback data to other systems.
- The listener accepts at most 200 callbacks each second in total, and 20 each second for one token.
  On a loopback listener, a local flood can still use all of the total limit.
- The token is the key: each person or agent with the 60-bit random token can poll it.
  Each token belongs to the task that made it. Lantern refuses a tool call from a different task.

## Work for later

- DNS and SMTP listeners that only answer for their own zone and send nothing on.
- An `external` provider mode for systems that cannot accept traffic from outside.
- A finding with `poe_level=3` that Lantern makes automatically from a matched callback.
