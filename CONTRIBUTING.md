# Contributing to FailSafe ARTEX

Thank you for contributing to FailSafe ARTEX. We welcome bug fixes, performance improvements, tests, and documentation updates that make ARTEX faster, safer to operate, and more effective for authorized security testing.

## Design Principles

1. **Preserve vulnerability-finding capability.** Security hardening must protect the operator and host without crippling authorized reconnaissance, exploitation verification, or pivoting.
2. **No backdoors or silent supply-chain drift.** Base images, Playwright packages, and the `api-recon` runtime are pinned explicitly. Never introduce prebuilt upstream ARTEX images, unpinned runtime installers, or remote self-update endpoints.
3. **English-only shipped source.** All shipped Go code, web console copy, prompts, tool descriptions, skills, and documentation must be in English. `go test ./internal/englishguard/...` enforces this; functional non-English matchers (e.g., provider error strings or target-site heuristics) require a justified entry in [`ci/english_allowlist.txt`](ci/english_allowlist.txt).
4. **Never commit local run artifacts or secrets.** Keep `.env.safe`, `config.json`, `data/`, keys, and engagement artifacts out of Git.

## Local Development & Verification

### Go Backend

```bash
# Static analysis
go vet ./...

# Unit tests (no database required for non-PG packages)
go test ./intercept/... ./llmhttp/... ./oast/... ./traffic/... ./internal/englishguard/... ./replay/...

# Full suite against a disposable PostgreSQL database
LANTERN_PG_DSN=postgres://artex:password@127.0.0.1:5432/artex_test?sslmode=disable go test ./...
```

### Web Console

```bash
cd web
npm ci --ignore-scripts
npx tsc --noEmit
npm run build:static
```

### Docker Image & Implant Verification

```bash
make build
make verify
```

## Submitting a Pull Request

1. Fork or branch from `main` with a focused scope — avoid mixing unrelated refactors or upstream syncs into feature/fix PRs.
2. Add focused tests covering any bug fix or new behavior.
3. Verify `go vet ./...`, `go test ./internal/englishguard/...`, and affected test suites pass.
4. Fill out the PR checklist honestly, noting any checks not run locally.
5. For upstream syncs from `RuoJi6/ARTEX`, follow [`UPSTREAM.md`](UPSTREAM.md) and include an audit report under [`audit/`](audit/).

## Reporting Security Issues

Do **not** open a public issue or PR for security vulnerabilities. Follow [`SECURITY.md`](SECURITY.md) for private disclosure.
