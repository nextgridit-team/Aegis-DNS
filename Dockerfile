# Aegis DNS runtime image (ADR-0009).
#
# Two stages, one toolchain: the build stage is the SAME pinned builder base that
# `make gate` uses (make/vars.mk), so what the gate validates and what ships are
# compiled by one Go version. The final stage is distroless static per ADR-0001
# (CGO_ENABLED=0, "deployable from scratch" — minus the two things `scratch` lacks
# that a resolver needs: CA certificates for upstream TLS and zoneinfo for logs).
#
# STATE OF THIS IMAGE TODAY: there is no `cmd/` in this tree yet, so there is no
# product to ship. The build stage therefore falls back to a placeholder binary
# that says exactly that and exits non-zero. It does not pretend to be a resolver,
# it does not listen on a port, and when `cmd/aegis-dns` appears the very same
# Dockerfile builds the real binary with no edits.
#
#   make image-runtime      # builds with the pinned args from make/vars.mk
#
# ARG defaults are tags only (same rule as Dockerfile.build): the authoritative
# tag+digest pin is make/vars.mk.
ARG GO_IMAGE=golang:1.27.4
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot

# --- build --------------------------------------------------------------------
FROM ${GO_IMAGE} AS build

# -buildvcs=false only because the container build context has no .git. A host build
# (make binary) keeps VCS stamping, so `go version -m` names the commit (D30(a)).
ENV CGO_ENABLED=0 \
    GOFLAGS=-buildvcs=false \
    GOMODCACHE=/go/pkg/mod \
    GOCACHE=/go/cache/go-build

WORKDIR /src
COPY . .

# The placeholder source is generated inside the build stage and never committed:
# a fake product in the repo would be the thing ADR-0009 forbids it from being.
RUN set -eu; \
    mkdir -p /out; \
    if [ -d cmd/aegis-dns ]; then \
        echo "building ./cmd/aegis-dns"; \
        go build -trimpath -ldflags '-s -w' -o /out/aegis-dns ./cmd/aegis-dns; \
    else \
        echo "no cmd/aegis-dns in this tree: building the ADR-0009 placeholder"; \
        mkdir -p /tmp/placeholder; \
        { \
          echo 'package main'; \
          echo ''; \
          echo 'import ("fmt"; "os")'; \
          echo ''; \
          echo 'const notice = `aegis-dns: PLACEHOLDER runtime image.'; \
          echo ''; \
          echo 'This tree has no cmd/aegis-dns, so this image contains no resolver. Nothing'; \
          echo 'is listening, nothing is enforced. See docs/adr/0009-container-first-builds.md'; \
          echo 'and docs/status.md (M1 listener: Not Started).`'; \
          echo ''; \
          echo 'func main() {'; \
          echo '  if len(os.Args) > 1 && (os.Args[1] == "-healthcheck" || os.Args[1] == "--healthcheck") {'; \
          echo '    fmt.Println("placeholder")'; \
          echo '    os.Exit(0)'; \
          echo '  }'; \
          echo '  fmt.Fprintln(os.Stderr, notice)'; \
          echo '  os.Exit(78) // EX_CONFIG: this image is not configured to serve anything'; \
          echo '}'; \
        } > /tmp/placeholder/main.go; \
        go build -trimpath -ldflags '-s -w' -o /out/aegis-dns /tmp/placeholder/main.go; \
    fi; \
    ls -l /out/aegis-dns

# --- runtime ------------------------------------------------------------------
FROM ${RUNTIME_IMAGE}

COPY --from=build /out/aegis-dns /usr/local/bin/aegis-dns

# distroless:nonroot already runs as uid 65532; stated so a reader does not have
# to go and check.
USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/aegis-dns"]
