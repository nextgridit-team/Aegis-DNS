# Building and testing Aegis DNS

Aegis DNS is a Go module. Builds and tests run in one pinned container, so the host toolchain
does not decide the result.

## `make gate` is the only accepted evidence

`make gate` runs, in one container: gofmt over the module's Go files, `go build ./...`,
`go vet ./...`, `go test ./... -race -count=1`, and `golangci-lint run ./...`. An internal checkout
also checks that the public route fixture is current; a public checkout cannot (see "Two tree
modes" below) and says so. A host `go test` or a green CI run of a different shape is not a
substitute. Add `-race` results only from this invocation.

## Two tree modes

The gate derives its mode from the files present and prints it at the top of the header and in
the environment block, so you can tell what it checked before reading any result:

    gate tree: internal (contract sources present; drift check enabled)
    gate tree: public  (docs/service-interfaces.md, docs/lanes/CONTRACT-VERSION.md and docs/lanes/PARITY-AUDIT.md absent; drift check NOT RUN)

An **internal** checkout carries the contract document and the engine contract ledger, so the
fixture can be regenerated and compared. A **public** checkout does not carry them, so
regeneration drift is not checked there - the gate says so explicitly rather than skipping
silently. Everything else runs in both modes.

A tree with exactly one of those two files is **partial**. The gate fails: a tree that carries
either source must carry both.

## The public route fixture

`docs/public-contract/route-table.json` is generated and normative. Each entry names a method,
path, minimum scopes, whether the route is public, and whether it is destructive; the file also
carries the contract version. `make gate` compares it with the router in both directions and with
`docs/openapi.json` in both directions, and requires scopes, public and destructive to agree for
every matched route. A route that exists on only one side fails the gate.

In an internal checkout, `make contract-fixture` regenerates the file from the contract sources
and the gate fails if the committed fixture differs from a fresh generation. `make contract-fixture`
is internal-only: the sources do not ship, so in a public checkout the target says so and exits
non-zero.

## Running the stack

The shipped deployment is `docker-compose.yml` (resolver on 53/udp + 53/tcp, management API on
8080, one named volume). The zero-interaction path is one command, and it writes an admin token
to a path you name rather than printing a default credential:

    make bootstrap TOKEN_FILE=./admin.json
    # equivalently: bash deploy/bootstrap.sh --token-file ./admin.json

`admin.json` is git-ignored, and it is a real credential: treat it like one. `deploy/config/resolver.json`
is the resolver config the image ships and its default upstream is `1.1.1.1:53`; change it before
you point a network at this deployment if that is not where you want your queries to go.

`make compose-smoke` runs the scripted acceptance transcript when that script is present in the
tree you have. In a public checkout it is not, so the target prints the manual path and exits
non-zero (2) rather than reporting success for work it did not do: bring up the stack with the
smoke override and query it yourself.

    docker compose -f docker-compose.yml -f deploy/smoke/compose.smoke.yml up --build -d
    dig +short @127.0.0.1 -p ${AEGIS_DNS_PORT:-53} blocked.test   # a policy rule answers NXDOMAIN
    dig +short @127.0.0.1 -p ${AEGIS_DNS_PORT:-53} ok.test        # forwarded to the stub: 192.0.2.7

That smoke override swaps the upstream for a local stub, so nothing leaves the host.

## Changing a route

Change all three artefacts together: the router table in `internal/api/routes.go`,
`docs/public-contract/route-table.json`, and `docs/openapi.json`. In a public checkout edit the
fixture by hand - there is nothing to regenerate it from - and let `make gate` check it. In an
internal checkout run `make contract-fixture` instead of editing it by hand. The gate fails on any
disagreement in either direction, including a changed scope, public flag or destructive flag.
