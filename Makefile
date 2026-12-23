# Lantern gates for GNU Make. zmake is the primary tool: the ZMakefile
# declares the same targets in zmake syntax, and zmake reads it before this
# file. make parity proves that the two files agree.
#
# make parity runs `make -n` on each target. A recipe line that holds
# $(MAKE) runs even under -n, so no recipe calls $(MAKE). Use prerequisites.

.PHONY: help build test englishguard lint vet fix-check golangci semscope doc-lint shellcheck wiki parity vulncheck check image up down logs ps shell verify e2e clean

GO ?= go
GOLANGCI_LINT ?= golangci-lint
SHELLCHECK ?= shellcheck
SEMSCOPE ?= semscope
LEXISCOPE ?= lexiscope
OKFW ?= okfw
ZMAKE ?= zmake
GOVULNCHECK ?= $(GO) run golang.org/x/vuln/cmd/govulncheck@v1.1.4
HELP_FILE := ZMakefile
BIN_DIR := bin
CMDS := $(sort $(notdir $(wildcard cmd/*)))
IMAGE ?= infrashift/lantern:v0.1.0-dev
TEST_JOBS ?= 4
COMPOSE_BIN ?= docker compose
COMPOSE := $(COMPOSE_BIN) --env-file .env.safe -f docker-compose.safe.yml

## help: list the targets
help:
	@grep -E '^## ' $(HELP_FILE) | sed -e 's/^## /  /'

## build: compile each command in cmd/ to bin/
build:
	@mkdir -p $(BIN_DIR)
	@for c in $(CMDS); do echo "build $$c"; CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags="-buildid=" -o $(BIN_DIR)/$$c ./cmd/$$c || exit 1; done
	$(GO) build ./...

## test: run each Go test with the race detector on its own database (LANTERN_TEST_ADMIN_DSN)
test:
	@test -n "$(LANTERN_TEST_ADMIN_DSN)" || { echo "LANTERN_TEST_ADMIN_DSN is required (admin DSN of a test PostgreSQL)" >&2; exit 1; }
	python3 ci/go-tests-isolated.py --race --jobs $(TEST_JOBS)

## englishguard: verify English-only shipped source
englishguard:
	$(GO) test -v ./internal/englishguard/...

## lint: run go vet, go fix check, golangci-lint and shellcheck
lint: vet fix-check golangci shellcheck

## vet: run go vet
vet:
	$(GO) vet ./...

## fix-check: fail if go fix -diff shows a change
fix-check:
	@out="$$($(GO) fix -diff ./... 2>&1)"; if [ -n "$$out" ]; then echo "$$out"; echo "go fix -diff: apply the changes with go fix ./..."; exit 1; fi; echo "go fix -diff: no changes"

## golangci: run golangci-lint on clean packages
golangci:
	GOLANGCI_LINT="$(GOLANGCI_LINT)" scripts/lint-go.sh

## semscope: check clean Go code against NASA Power of 10 rules
semscope:
	SEMSCOPE="$(SEMSCOPE)" scripts/lint-semscope.sh

## doc-lint: check documentation and clean Go comments against ASD-STE100
doc-lint:
	LEXISCOPE="$(LEXISCOPE)" scripts/lint-docs.sh

## shellcheck: lint repository shell scripts
shellcheck:
	$(SHELLCHECK) -x scripts/*.sh deploy/egress/*.sh

## wiki: validate the OKF wiki schema and conformance
wiki:
	$(OKFW) validate --all
	$(OKFW) validate --okf

## parity: prove that Makefile and ZMakefile agree
parity:
	ZMAKE_CMD="$(ZMAKE)" scripts/check-make-parity.sh

## vulncheck: check dependencies against the Go vulnerability database
vulncheck:
	$(GOVULNCHECK) ./...

## check: run every gate that does not need a container runtime
check: build vet golangci semscope doc-lint wiki shellcheck parity englishguard

## image: build the hardened container image from source
image:
	docker build -f Dockerfile.safe -t $(IMAGE) .

## up: start the compose stack
up:
	$(COMPOSE) up -d --build

## down: stop the compose stack
down:
	$(COMPOSE) down

## logs: follow container logs
logs:
	$(COMPOSE) logs -f lantern

## ps: list compose container status
ps:
	$(COMPOSE) ps

## shell: open an isolated shell inside the container image
shell:
	docker run --rm -it --network none --entrypoint /bin/sh $(IMAGE)

## verify: verify container supply chain, binary markers, and runtime tools
verify:
	scripts/verify-image.sh $(IMAGE)

## e2e: run headless binary end-to-end tests against LANTERN_PG_DSN
e2e:
	@test -n "$(LANTERN_PG_DSN)" || { echo "LANTERN_PG_DSN is required (empty test database)" >&2; exit 1; }
	python3 ci/e2e_binary.py ./$(BIN_DIR)/lantern

## clean: remove build output
clean:
	rm -rf $(BIN_DIR)
