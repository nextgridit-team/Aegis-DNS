# Single source of truth for every toolchain pin used by the build.
#
# Nothing in this repository may hard-code a toolchain version or digest outside
# this file (ADR-0009). The Makefile passes these values to both Dockerfiles as
# --build-arg and into the gate/bench scripts, so a second copy would be a second
# truth.
#
# Why these exact pins (recorded 2026-12-06, ADR-0009):
#
#   GO_IMAGE   = golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5
#     * go.mod says `go 1.27.4`, and docker.io/library/golang:1.27.4 exists, so the
#       toolchain pin is exact — no nearest-minor fallback is in play.
#     * The digest above is the multi-arch index digest for tag 1.27.4 (Debian 13
#       "trixie" base, glibc, gcc present so `go test -race` can use cgo).
#       Platform-specific manifest for linux/amd64 is
#       sha256:e65b9442d27a8cbb2fde9128832d75154664528d8ab6b5b6e951800d613cc12a
#       (arm64 sha256:5bd30d78fe7788dc760abe3e3437434781b3164e50fadc24611fa7fbc0cfb6ba).
#       The index digest is pinned rather than the platform manifest so the same
#       pin is honest on both architectures; the image that actually runs is
#       printed by `make pins` and by the gate itself.
#     * Verified in the image: `go version` = go1.27.4 linux/amd64.
#
#   LINT_IMAGE = golangci/golangci-lint:v2.15.0@sha256:fbfcfd12a6f8d7f1b97b3362ca80fc2a244d46863148c73cb88e7793af96c481
#     * ADR-0001 pins golangci-lint v2.15.0. The official image is used only as a
#       source for the binary; it is COPYed into the builder image so the gate has
#       exactly one toolchain and the lint binary is never a host dependency.
#     * `golangci-lint --version` inside the image reports "2.15.0 built with
#       go1.27.0" — upstream's build toolchain, not ours; the *linter* version is
#       what ADR-0001 pins.
#
#   RUNTIME_IMAGE = gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872...
#     * ADR-0001: the binary is CGO_ENABLED=0 and "deployable from scratch", so the
#       runtime stage is a static, shell-less image (no libc beyond what a static
#       Go binary needs, no package manager, no shell to be talked into). distroless
#       static also carries ca-certificates and tzdata, which `scratch` does not, so
#       upstream TLS and log timestamps work without a second COPY.

GO_IMAGE          ?= golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5
GO_IMAGE_TAG      ?= golang:1.27.4
GO_VERSION        ?= 1.27.4
GO_DIGEST_SHORT   ?= 6c84d962396d

LINT_IMAGE        ?= golangci/golangci-lint:v2.15.0@sha256:fbfcfd12a6f8d7f1b97b3362ca80fc2a244d46863148c73cb88e7793af96c481
LINT_IMAGE_TAG    ?= golangci/golangci-lint:v2.15.0
LINT_VERSION      ?= 2.15.0

RUNTIME_IMAGE     ?= gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
RUNTIME_IMAGE_TAG ?= gcr.io/distroless/static-debian12:nonroot

# Image tags we produce. The builder tag carries the base digest so a stale local
# builder image cannot be mistaken for the pinned one.
BUILDER_TAG       ?= aegis-dns-build:$(GO_DIGEST_SHORT)
RUNTIME_TAG       ?= aegis-dns:dev

# Named volumes that survive between runs, so a second `make test` does not
# re-download the module graph and does not recompile the world.
GOMODCACHE_VOLUME ?= aegis-dns-gomodcache
GOCACHE_VOLUME    ?= aegis-dns-gocache

# Benchmark environment. Both lanes and CI must keep these identical, or the
# baseline-vs-policy comparison is between two different machines (ADR-0009).
BENCH_CPUSET      ?= 0-3
BENCH_GOMAXPROCS  ?= 4
