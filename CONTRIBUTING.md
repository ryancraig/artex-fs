# Contribute to Lantern

## Rules

1. **Sanctioned testing only.** Do not add a feature that hides Lantern from the owner of a target.
2. **Contracts are CUE.** Each JSON boundary has a closed definition in `schema/`. An unknown field is an error.
3. **Code obeys the NASA Power of 10 rules.** ADR-0006 in `.okfw/decisions` adapts the rules to Go.
4. **Documents and code comments obey ASD-STE100.** Add a word to `vocabulary.cue` only when it names a concept, a tool or a standard.
5. **The language is English.** `internal/englishguard` checks this. Put each exception, with its reason, in `ci/english_allowlist.txt`.
6. **No secrets in Git.** Keep `.env.safe`, `config.json`, `data/` and keys out of each commit.
7. **No prebuilt upstream images.** Pin each dependency.

## Make a change

1. Make a branch from `main`. Keep one subject in each branch.
2. Add tests for the change.
3. Run `scripts/mk.sh check` and `scripts/mk.sh test`. Both must pass. The `test` target needs a test PostgreSQL (see [Run the tests](#run-the-tests)). `scripts/install-tools.sh DIR` installs the gate tools at the versions of `tools.lock`, which CI also uses.
4. If you change `ZMakefile`, make the same change in `Makefile`. The `parity` gate compares them.
5. Record a design decision as an ADR in `.okfw/decisions`.
6. Open a pull request. Name each check that you did not run.

## Clean a file of a large package

The gates check each path in `.lint-clean`. A `.go` file can join before the rest of its package: `scripts/lint-go.sh` lints the package and counts only the listed files.
When you add a Go path to `.lint-clean`, run `scripts/assert-floors.sh add` to write its assertion floor in `.assert-floor` (ADR-0006).

## Run the tests

Some tests need PostgreSQL. `scripts/mk.sh test` gives each test its own database and process, and builds the tests with the race detector. It needs `psql` and an admin DSN, which can create databases:

```bash
LANTERN_TEST_ADMIN_DSN='postgres://user:password@127.0.0.1:5432/postgres?sslmode=disable' \
  scripts/mk.sh test
```

`TEST_JOBS` sets the number of tests that run at the same time (default 4). Do not run `go test ./...` on one shared database. The tests of different packages change the same rows, and some tests use state that earlier tests leave.

## Report a security problem

Do not open a public issue. Obey [SECURITY.md](SECURITY.md).
