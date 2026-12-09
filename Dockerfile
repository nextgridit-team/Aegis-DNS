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

# The uid the processes run as, declared once. distroless `nonroot` is 65532, and every
# directory a named volume inherits its ownership from has to be chowned to exactly the uid the
# processes run as — `aegis-state` for the database and snapshots, `aegis-run` for the query-log
# socket. Written out literally at each COPY, one of those four numbers drifting is invisible
# until a volume is first mounted and `bind: permission denied` takes a deployment down, so the
# number (and the identity below) come from these two values.
ARG RUNTIME_UID=65532
ARG RUNTIME_GID=65532

# --- build --------------------------------------------------------------------
FROM ${GO_IMAGE} AS build

# Re-declared so this stage can use the global values; an ARG before the first FROM is only
# visible in FROM lines until a stage names it.
ARG RUNTIME_UID
ARG RUNTIME_GID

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
    # The state directory is created HERE, owned by the runtime uid, so a fresh named volume
    # mounted over /var/lib/aegis-dns inherits that ownership. Without this a non-root
    # aegisd cannot create its database, and the fix would be "run as root".
    mkdir -p /out/state/snapshots; \
    chown -R ${RUNTIME_UID}:${RUNTIME_GID} /out/state; \
    ls -l /out

# --- smoke fixture ------------------------------------------------------------
# Test-only. Built with the `smoke` tag so `go build ./...` (and therefore the gate) does
# not link it into anything shipped.
FROM build AS fixture-build
RUN go build -tags smoke -trimpath -ldflags '-s -w' -o /out/aegis-fixture ./deploy/fixture

FROM ${RUNTIME_IMAGE} AS fixture
ARG RUNTIME_UID
ARG RUNTIME_GID
COPY --from=fixture-build /out/aegis-fixture /usr/local/bin/aegis-fixture
USER ${RUNTIME_UID}:${RUNTIME_GID}
ENTRYPOINT ["/usr/local/bin/aegis-fixture"]

# --- control (management plane) -----------------------------------------------
FROM ${RUNTIME_IMAGE} AS control
ARG RUNTIME_UID
ARG RUNTIME_GID

COPY --from=build /out/aegisd /usr/local/bin/aegisd
# aegisctl ships beside the daemon: it is the in-container client the bootstrap uses, and
# it is what makes the one-time token issue arrive from 127.0.0.1 (the bootstrap path is
# loopback-only while no credential exists, so it cannot be reached through the published
# port — the caller's source address would be the docker bridge gateway).
COPY --from=build /out/aegisctl /usr/local/bin/aegisctl
COPY --from=build --chown=${RUNTIME_UID}:${RUNTIME_GID} /out/state/ /var/lib/aegis-dns/

# The run directory, owned by the runtime uid, for the same reason as the state directory
# above: `aegis-run` is a named volume with nothing to inherit ownership from, so Docker
# creates its mount point root:root 0755 and aegisd cannot bind the query-log
# socket in it — `bind: permission denied`, exit 1 on every start. An image directory owned
# by the runtime uid is what a fresh volume copies ownership from. The resolver carries the
# same COPY because either service may be the first to mount the volume, and whichever mounts first
# decides its ownership; the resolver itself only needs to write the socket inode, which its
# shared uid already allows.
COPY --chown=${RUNTIME_UID}:${RUNTIME_GID} deploy/emptydir/ /run/aegis/

# The resolver's own configuration, under the same path the resolver image uses. A policy may be
# scoped to a client tag, and a tag means nothing unless both processes agree on which tags exist
# and which client addresses carry them; taking that from one file rather than two keeps them
# agreeing by construction. Read-only, and worked out afresh by each process at start-up - this is
# an input, not state. Resolution does not depend on it: a resolver keeps answering from the last
# generation it published whether or not this image is running.
COPY deploy/config/resolver.json /etc/aegis/resolver.json

USER ${RUNTIME_UID}:${RUNTIME_GID}

ENTRYPOINT ["/usr/local/bin/aegisd"]

# Readiness, not liveness. `aegisctl ready` exits 0 only when the store is
# migrated, a token is issuable and a generation is loadable, and 6 when the answer is "not
# yet". Docker reports the second as unhealthy; the /readyz body names the failing check,
# which is the difference the readyz/livez split exists to preserve. This image is therefore
# reported unhealthy until the first generation is published — deliberate: a restart is not the
# answer to a stale policy, a fresh publish is. The packaging consequence is that
# `docker compose up --wait` on a fresh deployment exits 1 after its timeout, because --wait
# waits for healthy and aegisd is honestly not ready yet; docs/building.md gives the order that
# works (`up -d`, bootstrap, then `up --wait`). Fixing that by weakening the check would replace
# the one surface that says "this deployment cannot answer yet" with "the process exists".
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/aegisctl", "ready"]

# --- resolver (data plane) ----------------------------------------------------
FROM ${RUNTIME_IMAGE} AS resolver
ARG RUNTIME_UID
ARG RUNTIME_GID

COPY --from=build /out/aegis-dns /usr/local/bin/aegis-dns
COPY deploy/config/resolver.json /etc/aegis/resolver.json
COPY --from=build --chown=${RUNTIME_UID}:${RUNTIME_GID} /out/state/ /var/lib/aegis-dns/
# Same run directory as the control image, with the same owner: whichever service mounts
# `aegis-run` first populates a fresh volume's ownership from this path, and a root-owned
# one here would strand aegisd's bind. This process needs only to send to the socket inode.
COPY --chown=${RUNTIME_UID}:${RUNTIME_GID} deploy/emptydir/ /run/aegis/

USER ${RUNTIME_UID}:${RUNTIME_GID}

# :53 as a non-root user needs NET_BIND_SERVICE; docker-compose.yml grants exactly that
# one capability and drops the rest.
ENTRYPOINT ["/usr/local/bin/aegis-dns"]
CMD ["-config", "/etc/aegis/resolver.json"]