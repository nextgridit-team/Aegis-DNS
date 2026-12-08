# Aegis DNS — container-first build, test, lint and bench.
#
# The gate is what the CONTAINER says, not what the host says. Host `go` and host
# `golangci-lint` may be newer, older or absent; a host run is not evidence and is
# not accepted by the reviewer lane. Every target below runs `docker run --rm`
# against the pinned builder image with the repo bind-mounted at /src.
#
#   make gate     # gofmt + build + vet + test -race + golangci-lint, one container
#
# Pins (toolchain tag+digest, lint version, runtime base) live in make/vars.mk and
# nowhere else. Cache state lives in two named volumes:
#   $(GOMODCACHE_VOLUME) -> /go/pkg/mod   (module cache)
#   $(GOCACHE_VOLUME)    -> /go/cache     (go build cache + golangci-lint cache)
# so a second run re-downloads nothing and recompiles nothing it already built.
SHELL := /bin/bash

REPO := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
include $(REPO)/make/vars.mk

STATE_DIR := $(REPO)/.make-state
BUILDER_STAMP := $(STATE_DIR)/builder-image.stamp

# Set NETWORK=none to prove a run needs no network at all (see `make cache-proof`).
DOCKER_NET := $(if $(NETWORK),--network=$(NETWORK),)

DOCKER_RUN := docker run --rm $(DOCKER_NET) \
	-v $(REPO):/src \
	-v $(GOMODCACHE_VOLUME):/go/pkg/mod \
	-v $(GOCACHE_VOLUME):/go/cache

.PHONY: help pins bench build cache-clean cache-proof compose-build compose-smoke contract-fixture fmt gate hooks image image-runtime lint pins-env runtime-run test

.DEFAULT_GOAL := help

help: ## list targets
	@echo "Aegis DNS — container-first targets"
	@echo
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/' | sort
	@echo
	@echo "pins come from make/vars.mk; run 'make pins' to see them resolved."

pins: ## print the resolved pins (image tag+digest, lint version, volumes)
	@echo "GO_IMAGE:           $(GO_IMAGE)"
	@echo "GO_VERSION:         $(GO_VERSION)"
	@echo "LINT_IMAGE:         $(LINT_IMAGE)"
	@echo "LINT_VERSION:       $(LINT_VERSION)"
	@echo "RUNTIME_IMAGE:      $(RUNTIME_IMAGE)"
	@echo "BUILDER_TAG:        $(BUILDER_TAG)"
	@echo "RUNTIME_TAG:        $(RUNTIME_TAG)"
	@echo "GOMODCACHE_VOLUME:  $(GOMODCACHE_VOLUME)"
	@echo "GOCACHE_VOLUME:     $(GOCACHE_VOLUME)"
	@echo "BENCH_CPUSET:       $(BENCH_CPUSET)"
	@echo "BENCH_GOMAXPROCS:   $(BENCH_GOMAXPROCS)"
	@if docker image inspect $(BUILDER_TAG) >/dev/null 2>&1; then \
		docker image inspect --format 'BUILDER image id:   {{.Id}}' $(BUILDER_TAG); \
	else \
		echo "BUILDER image id:   (not built yet — run 'make image')"; \
	fi

# Rebuild only when the recipe or a pin changes; the tag carries the base digest,
# so a moved digest produces a new tag rather than a silent rebuild of the old one.
$(BUILDER_STAMP): $(REPO)/Dockerfile.build $(REPO)/make/vars.mk
	@mkdir -p $(STATE_DIR)
	cd $(REPO) && docker build \
		--build-arg GO_IMAGE=$(GO_IMAGE) \
		--build-arg LINT_IMAGE=$(LINT_IMAGE) \
		-f Dockerfile.build -t $(BUILDER_TAG) .
	@touch $@

image: $(BUILDER_STAMP) ## build the pinned builder image (go + golangci-lint)

# Shell-shaped pins, for scripts that must not re-derive them:
#   eval "$(make -s pins-env)"
pins-env: ## print the pins as KEY=value lines
	@echo "GO_IMAGE=$(GO_IMAGE)"
	@echo "LINT_IMAGE=$(LINT_IMAGE)"
	@echo "RUNTIME_IMAGE=$(RUNTIME_IMAGE)"

compose-build: ## build resolver/management/fixture images with the pinned build args
	GO_IMAGE=$(GO_IMAGE) RUNTIME_IMAGE=$(RUNTIME_IMAGE) \
		docker compose -f $(REPO)/docker-compose.yml build

bootstrap: ## start the shipped stack: admin token written to TOKEN_FILE (default ./admin.json)
	@bash $(REPO)/deploy/bootstrap.sh --token-file "$${TOKEN_FILE:-$(REPO)/admin.json}"

compose-smoke: ## run the compose stack and query it; the scripted transcript is developer-only
	@if [ -x $(REPO)/scripts/transcripts/deploy-drive.sh ]; then \
		bash $(REPO)/scripts/transcripts/deploy-drive.sh; \
	else \
		echo "compose-smoke: the scripted acceptance transcript is not part of the public tree."; \
		echo "Run the stack yourself, then query it:"; \
		echo "  docker compose -f docker-compose.yml -f deploy/smoke/compose.smoke.yml up --build -d"; \
		echo "  dig +short @127.0.0.1 -p $${AEGIS_DNS_PORT:-53} blocked.test"; \
		echo "  dig +short @127.0.0.1 -p $${AEGIS_DNS_PORT:-53} ok.test"; \
		exit 2; \
	fi

image-runtime: ## build the resolver (data plane) image with the pinned args
	cd $(REPO) && docker build \
		--build-arg GO_IMAGE=$(GO_IMAGE) \
		--build-arg RUNTIME_IMAGE=$(RUNTIME_IMAGE) \
		-f Dockerfile -t $(RUNTIME_TAG) .

binary: ## build the shipped binary with VCS stamping; OUT=<path> addresses the artefact
	@cd $(REPO) && set -e; \
		rev=$$(git rev-parse --short=12 HEAD); \
		out=$${OUT:-dist/aegis-dns-$$rev}; \
		case "$$out" in /*) ;; *) out="$(REPO)/$$out" ;; esac; \
		mkdir -p $$(dirname "$$out"); \
		tmp="$$out.$$$$.tmp"; \
		CGO_ENABLED=0 go build -trimpath -o "$$tmp" ./cmd/aegis-dns; \
		if ! mv -n "$$tmp" "$$out" 2>/dev/null || [ -e "$$tmp" ]; then \
			rm -f "$$tmp"; \
			echo "make binary: $$out already exists (another run owns it); pass OUT=<path>" >&2; \
			exit 2; \
		fi; \
		echo "wrote $$out"; \
		sha256sum "$$out"; \
		go version -m "$$out" | grep -E 'vcs.revision|vcs.modified'


build: image ## go build ./... in the container
	$(DOCKER_RUN) $(BUILDER_TAG) sh -c 'mkdir -p /tmp/bin && go build -o /tmp/bin/ ./... && echo "build ok: $$(go version)"'

test: image ## go test ./... -race -count=1 in the container
	$(DOCKER_RUN) $(BUILDER_TAG) go test ./... -race -count=1

lint: image ## golangci-lint run ./... in the container
	$(DOCKER_RUN) $(BUILDER_TAG) golangci-lint run ./...

bench: image ## policy benchmarks in the container (GOMAXPROCS/cpu quota recorded)
	$(DOCKER_RUN) --cpuset-cpus=$(BENCH_CPUSET) -e GOMAXPROCS=$(BENCH_GOMAXPROCS) \
		$(BUILDER_TAG) sh /src/scripts/bench.sh

fmt: image ## check gofmt -l is empty in the container
	$(DOCKER_RUN) $(BUILDER_TAG) sh -c 'out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "unformatted:"; echo "$$out"; exit 1; fi; echo "gofmt: clean"'

# Internal tree only. The exported tree ships docs/public-contract/{route-table,parity-audit}.json
# but not the contract document, the contract ledger or the parity audit, so this target cannot run
# there - which is why the drift guard is a gate step (regenerate to temp files, diff) rather than a
# test: a test in the exported tree would have no input. Host `go` is used for convenience; the
# gate's step is the authoritative regeneration because it runs in the pinned builder image.
#
# Both fixtures, one command: they are generated from documents that change together, and a
# regeneration that refreshed one and not the other is the drift the gate step exists to catch.
#
# The internal documents are addressed by ROLE, never by path: contractgen finds the three of them by
# file name under its -internal-docs directory, because a path into the internal tree is internal
# process vocabulary and this file ships (docs/building.md, "The published vocabulary check"). The
# generator decides the tree's mode, so the test for "is this an internal tree" is the same question
# the gate asks instead of a path this file would have to name: all three documents present, or
# none. A tree missing one of them fails here with the generator's own message naming the missing
# role, rather than being regenerated from half its inputs.
contract-fixture: ## regenerate the public fixtures (route table, parity audit, vocabulary ratchet)
	@mode=$$(go run ./cmd/contractgen -tree-mode) || exit 1; \
	if [ "$$mode" != "internal" ]; then \
		echo "contract-fixture: regenerates from the internal contract documents, which do not ship; the exported tree verifies docs/public-contract/*.json through 'make gate' instead."; \
		exit 1; \
	fi
	@go run ./cmd/contractgen -drift-out docs/public-contract
	@### The pin refuses to lose a pinned path it cannot see: deleting a shipped file and
	@### regenerating in the same change is how that deletion leaves no record. A deliberate
	@### removal names it here, so the name is in the diff: make contract-fixture VOCAB_DROP=docs/x.md
	@go run ./cmd/contractgen -vocab-out docs/public-contract/vocabulary-ratchet.json$(if $(VOCAB_DROP), -vocab-drop "$(VOCAB_DROP)")

gate: image ## THE gate: build+vet+test+lint+fmt in one container invocation
	@echo "gate image: $(BUILDER_TAG)"
	@echo "gate base:  $(GO_IMAGE)"
	@docker image inspect --format 'gate image id: {{.Id}}' $(BUILDER_TAG)
	@### The tracked-file list comes from the HOST, not from inside the container. In a linked
	@### worktree .git is a file naming an absolute path under the parent checkout, which the
	@### container never sees, so a git call inside /src cannot answer "is this file tracked" -
	@### and the lanes author in worktrees. The subject is the INDEX, not the HEAD commit:
	@### `git ls-files` is the set the next commit will carry, so a file staged and not yet
	@### committed is graded. The HEAD tree is what the previous commit checked, and a lane that
	@### stages then gates would get a green over a tree it had already changed.
	@### If the host has no repository the file stays empty and the gate reports an exported tree
	@### instead of pretending to have checked.
	@### The list is written as `git ls-files -z` writes it: NUL-terminated, with NO `tr`. A path may
	@### contain a newline, so `tr '\0' '\n'` split one tracked path into two and the gate graded
	@### neither of them ("204 of 205" over a committed file carrying every forbidden token).
	@TRACKED=$$(mktemp) && trap 'rm -f "$$TRACKED"' EXIT && \
		git -c safe.directory='*' ls-files -z 2>/dev/null > "$$TRACKED" || true; \
		IMG_ID=$$(docker image inspect --format '{{.Id}}' $(BUILDER_TAG)) && \
		GATE_IMAGE_ID=$$IMG_ID $(DOCKER_RUN) -v "$$TRACKED":/tmp/gate-tracked:ro \
		-e GATE_IMAGE_ID=$$IMG_ID -e GATE_TRACKED=/tmp/gate-tracked \
		$(BUILDER_TAG) sh /src/scripts/gate.sh

cache-proof: image ## build twice with the network off (second run must still pass)
	@echo "== run 1 (network on) =="
	@t0=$$(date +%s%N); $(DOCKER_RUN) $(BUILDER_TAG) \
		sh -c 'go build ./... && du -sh /go/pkg/mod /go/cache'; \
		printf 'run 1 wall: %ss\n' $$(( ($$(date +%s%N)-t0)/1000000 ))e-3
	@echo "== run 2 (network OFF: nothing may be fetched) =="
	@t0=$$(date +%s%N); $(DOCKER_RUN) --network=none $(BUILDER_TAG) \
		sh -c 'go build ./... && du -sh /go/pkg/mod /go/cache'; \
		printf 'run 2 wall: %ss\n' $$(( ($$(date +%s%N)-t0)/1000000 ))e-3
	@echo "volumes:"
	@docker volume inspect --format '  {{.Name}} {{.CreatedAt}}' \
		$(GOMODCACHE_VOLUME) $(GOCACHE_VOLUME)

runtime-run: image-runtime ## run the runtime image (placeholder exits EX_CONFIG today)
	-docker run --rm $(RUNTIME_TAG)

cache-clean: ## drop the named cache volumes
	-docker volume rm $(GOMODCACHE_VOLUME) $(GOCACHE_VOLUME)

