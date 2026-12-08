# Aegis DNS container images.
#
# One build stage, three shipped binaries, three final images:
#
#   resolver   cmd/aegis-dns   the data plane: UDP/TCP :53, reads the snapshot directory
#   control    cmd/aegisd      the management plane: REST /api/v1/ on :8080, plus aegisctl
#   fixture    deploy/fixture  the smoke transcript's hermetic feed origin + DNS upstream
#                              (build tag `smoke`; never part of a shipped deployment)
#
# The build stage is the SAME pinned builder base `make gate` uses (make/vars.mk), so what
# the gate validates and what ships are compiled by one Go version. ARG defaults are tags
# only, exactly as in Dockerfile.build: the authoritative tag+digest pin lives in
# make/vars.mk and `make compose-build` passes it. A bare `docker compose build` still
# works but is not pinned evidence — the build log line `FROM golang:1.27.4@sha256:...` is
# the proof the pin was applied.
#
# The final stage is distroless static (CGO_ENABLED=0; SQLite is
# modernc.org/sqlite, pure Go, so the management plane needs no libc either). It carries
# CA certificates and tzdata, and no shell: there is nothing inside these images for a
# compromised process to talk into.
#
# NETWORK: `go mod download` fetches the module graph on a cold cache. Every later build
# reuses it. With an empty module cache and no network this stage fails — that is the one
# network dependency, stated rather than discovered.
#
#   make image-runtime      resolver, pinned args (the default stage is the last one)
#   make compose-build      all three, pinned args
ARG GO_IMAGE=golang:1.27.4
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot

# --- build --------------------------------------------------------------------
FROM ${GO_IMAGE} AS build

# -buildvcs=false only because the container build context has no .git. A host build
# (make binary) keeps VCS stamping, so `go version -m` names the commit.
ENV CGO_ENABLED=0 \
    GOFLAGS=-buildvcs=false \
    GOMODCACHE=/go/pkg/mod \
    GOCACHE=/go/cache/go-build

WORKDIR /src

# Module graph first, on its own layer, so editing a .go file does not re-fetch it.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN set -eu; \
    mkdir -p /out; \
    for cmd in aegis-dns aegisd aegisctl; do \
        echo "building ./cmd/$cmd"; \
        go build -trimpath -ldflags '-s -w' -o "/out/$cmd" "./cmd/$cmd"; \
    done; \
    # The state directory is created HERE, owned by uid 65532, so a fresh named volume
    # mounted over /var/lib/aegis-dns inherits that ownership. Without this a non-root
    # aegisd cannot create its database, and the fix would be "run as root".
    mkdir -p /out/state/snapshots; \
    chown -R 65532:65532 /out/state; \
    ls -l /out

# --- smoke fixture ------------------------------------------------------------
# Test-only. Built with the `smoke` tag so `go build ./...` (and therefore the gate) does
# not link it into anything shipped.
FROM build AS fixture-build
RUN go build -tags smoke -trimpath -ldflags '-s -w' -o /out/aegis-fixture ./deploy/fixture

FROM ${RUNTIME_IMAGE} AS fixture
COPY --from=fixture-build /out/aegis-fixture /usr/local/bin/aegis-fixture
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/aegis-fixture"]

# --- control (management plane) -----------------------------------------------
FROM ${RUNTIME_IMAGE} AS control

COPY --from=build /out/aegisd /usr/local/bin/aegisd
# aegisctl ships beside the daemon: it is the in-container client the bootstrap uses, and
# it is what makes the one-time token issue arrive from 127.0.0.1 (the bootstrap path is
# loopback-only while no credential exists, so it cannot be reached through the published
# port — the caller's source address would be the docker bridge gateway).
COPY --from=build /out/aegisctl /usr/local/bin/aegisctl
COPY --from=build --chown=65532:65532 /out/state/ /var/lib/aegis-dns/

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/aegisd"]

# Readiness, not liveness. `aegisctl ready` exits 0 only when the store is
# migrated, a token is issuable and a generation is loadable, and 6 when the answer is "not
# yet". Docker reports the second as unhealthy; the /readyz body names the failing check,
# which is the difference the readyz/livez split exists to preserve. This image is
# therefore reported unhealthy until the first generation is published — deliberate, and
# A restart is not the answer to a stale policy; a fresh publish is.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/aegisctl", "ready"]

# --- resolver (data plane) ----------------------------------------------------
FROM ${RUNTIME_IMAGE} AS resolver

COPY --from=build /out/aegis-dns /usr/local/bin/aegis-dns
COPY deploy/config/resolver.json /etc/aegis/resolver.json
COPY --from=build --chown=65532:65532 /out/state/ /var/lib/aegis-dns/

USER nonroot:nonroot

# :53 as a non-root user needs NET_BIND_SERVICE; docker-compose.yml grants exactly that
# one capability and drops the rest.
ENTRYPOINT ["/usr/local/bin/aegis-dns"]
CMD ["-config", "/etc/aegis/resolver.json"]
