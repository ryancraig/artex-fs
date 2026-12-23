# Lantern

Lantern finds security issues in systems that you have permission to test. It shows each issue with recorded evidence, so that defenders can see and repair it.

Lantern is a headless server. AI agents plan the work, run security tools and record what they find. You control it with an HTTP API or an MCP endpoint, and you get reports that a CI pipeline can check.

> **Authorized testing only.** Lantern runs shell commands, drives a browser and sends network traffic to its targets. Use it only on systems that you own, or with written permission from the owner.

## What Lantern is not

- It is not a stealth tool. It does not try to hide from defenders.
- It is not a red-team platform. It does not keep access to a target or move through a network without the approval of the operator.
- It does not replace a person. A security engineer must examine each result before you act on it.

## Quick start

You need Docker Engine with Compose v2, 5 GB of free disk and an API key for an LLM provider.

1. Copy the settings file and protect it:

   ```bash
   cp .env.safe.example .env.safe
   chmod 600 .env.safe
   ```

2. Open `.env.safe`. Set `POSTGRES_PASSWORD` and one LLM API key.
3. Start the stack:

   ```bash
   scripts/mk.sh up
   ```

4. Set the administrator password. The username is always `LANTERN`:

   ```bash
   curl -s http://127.0.0.1:8787/api/auth/init \
     -H 'Content-Type: application/json' -d '{"password":"<a long password>"}'
   ```

5. Sign in and keep the token:

   ```bash
   TOKEN=$(curl -s http://127.0.0.1:8787/api/auth/login \
     -H 'Content-Type: application/json' \
     -d '{"username":"LANTERN","password":"<your password>"}' | jq -r .token)
   ```

6. Create a task. The `scope` names the systems that you have permission to test. Lantern refuses a task that has no scope:

   ```bash
   curl -s http://127.0.0.1:8787/api/tasks -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"name":"staging check","goal":"Find access control issues in https://staging.example.com","scope":{"allowed_hosts":["staging.example.com"]}}'
   ```

7. Export the results:

   ```bash
   curl -s "http://127.0.0.1:8787/api/exploration/findings/export?scope=all&format=sarif" \
     -H "Authorization: Bearer $TOKEN" -o findings.sarif.json
   ```

Run `scripts/mk.sh down` to stop the stack. This command keeps the data.

## Scope

Each task needs a scope with an allowed host or CIDR range:

| Field | Contents |
| --- | --- |
| `allowed_hosts` | Host names. `*.example.com` permits each subdomain of `example.com` |
| `allowed_cidrs` | IP ranges |
| `allowed_ports` | Ports. An empty list permits each port |
| `denied_hosts`, `denied_cidrs` | Targets that the task must not use |

Set `LANTERN_SCOPE_POLICY` to a JSON file with the same fields to limit all tasks. If a task has its own scope, a target must agree with both. Use `PUT /api/tasks/{id}/scope-policy` to change the scope of a task.

Lantern checks the scope before each tool call, and also in the recording proxy, the Repeater and the asset probes. A script can hide a target from these checks. For firewall rules that a script cannot go around, set `LANTERN_EGRESS_CIDRS` and `LANTERN_EGRESS_HOSTS` in `.env.safe`, and start the stack with [docker-compose.restricted.yml](docker-compose.restricted.yml).

## How it works

1. The Goals agent changes the request of the operator into goals and limits.
2. The Planner reads the results and selects the next work items.
3. Workers do the work items at the same time. Each worker has its own directory.
4. The recording proxy keeps the HTTP traffic and links it to each finding.
5. The Retester does a second check of a finding.
6. Lantern writes the report.

| Path | Purpose |
| --- | --- |
| `cmd/lantern` | The server |
| `cmd/lantern-gate` | The CI gate for reports |
| `agent/` | The agents, prompts and tools |
| `server/` | The HTTP API, the MCP endpoint and the task engine |
| `schema/`, `internal/schema/` | The CUE contracts and their validator |
| `guard/`, `intercept/` | The scope checks, command rules and safety judge |
| `traffic/`, `evidence/`, `replay/`, `oast/` | The recorded traffic and the evidence |
| `report/` | The SARIF, JSON, Markdown and CSV reports |
| `db/` | The PostgreSQL store |

## Cost control

Two optional files control the use of the model. Lantern reads each file again when it changes.

- `LANTERN_RUN_BUDGET` names a run budget file. It sets limits for tokens and cost. It also sets `stop_after_idle_intents`: the task wraps up after this number of intents end in a row with no new finding. The default is 10, also with no file. Set 0 to turn the rule off.
- `LANTERN_MODEL_ROUTING` names a model routing file. It maps kinds of work to LLM profiles by name. For example, this file moves the finding reports to a lower-cost profile:

```json
{"agents": {"reporter": "low cost"}}
```

CUE `#RunBudget` and `#ModelRouting` in `schema/report.cue` check the two files. ADR-0014 gives the details.

## Reports and the CI gate

Lantern exports findings as SARIF 2.1.0, as a `PentestReport` JSON envelope, as Markdown and as CSV. `lantern-gate` reads a SARIF file or an envelope and applies a policy:

```bash
scripts/mk.sh build
bin/lantern-gate -input findings.sarif.json -policy policy.json -suppressions suppressions.json -noise-floor noise.json
```

The exit code is `0` when the policy passes and `2` when a finding fails it.

## Retest after a fix

When a team fixes the findings of a task, one call retests the open findings:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -d '{"tested_version":"v2.4.1"}' \
  http://127.0.0.1:8787/api/tasks/42/retests
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/tasks/42/retests
```

The MCP tools `retest_task_findings` and `list_task_retests` do the same. At most 2 retests run at the same time, and the run budget of the task covers them. Each retest first sends the original request again through the recording proxy. A `fixed` verdict needs the IDs of traffic that the retest recorded.

Reports show the last retest of each finding. With `"require_verified_fix": true` in the policy, `lantern-gate` blocks a finding with the status `fixed` or `resolved` unless a retest proved the fix with traffic. [ADR-0015](.okfw/decisions/adr-0015-batch-retest-and-proof-of-repair--01a29ccf0f8b.md) gives the rules.

## Build and test

```bash
scripts/mk.sh build    # compile the commands to bin/
scripts/mk.sh check    # run each gate that does not need a container
scripts/mk.sh test     # run each Go test with the race detector on its own database
```

The tests need a PostgreSQL server. Set `LANTERN_TEST_ADMIN_DSN` to the DSN of a user that can create databases. `scripts/mk.sh e2e` needs `LANTERN_PG_DSN`, an empty test database. `scripts/mk.sh help` lists all targets.

`scripts/mk.sh` uses [zmake](https://github.com/infrashift/zmake) and the `ZMakefile`. If zmake is not installed, it uses GNU Make and the `Makefile`. The two files have the same targets, and you can also run `zmake` or `make` directly. `scripts/install-zmake.sh ~/.local/bin` installs the version in `tools.lock`.

## Documentation

| Document | Contents |
| --- | --- |
| [SECURITY.md](SECURITY.md) | How to report a problem, how to deploy safely and the known risks |
| [CONTRIBUTING.md](CONTRIBUTING.md) | The rules and gates for a change |
| [HTTP_USER_AGENT.md](HTTP_USER_AGENT.md) | How Lantern identifies its requests |
| [docs/oast.md](docs/oast.md) | The optional callback listener |
| [docs/vulnerability-traffic-evidence.md](docs/vulnerability-traffic-evidence.md) | How traffic becomes evidence |
| [.okfw/](.okfw/index.md) | The decisions, the roadmap and the runbooks |
| [NOTICE.md](NOTICE.md), [UPSTREAM.md](UPSTREAM.md) | Where this code comes from |

## Data and secrets

- Keep `.env.safe` out of version control, with file mode `0600`.
- Back up the three volumes: `pgdata`, `lantern_data` and `lantern_key`.
- Recorded traffic and backups can contain passwords, cookies and tokens of the target. Protect them as you protect the target.

## License

Lantern is a derivative of ARTEX and FailSafe ARTEX. It has the [GNU Affero General Public License v3.0](LICENSE). [NOTICE.md](NOTICE.md) gives the origin and the changes.
