# Building and testing Aegis DNS

Aegis DNS is a Go module. Builds and tests run in one pinned container, so the host toolchain
does not decide the result.

## `make gate` is the only accepted evidence

`make gate` runs, in one container: gofmt over the module's Go files, `go build ./...`,
`go vet ./...`, `go test ./... -race -count=1`, the published vocabulary check (below), and
`golangci-lint run ./...`. An internal checkout
also checks that the public route fixture is current; a public checkout cannot (see "Two tree
modes" below) and says so. A host `go test` or a green CI run of a different shape is not a
substitute. Add `-race` results only from this invocation.

## Two tree modes

The gate derives its mode from the files present and prints it at the top of the header and in
the environment block, so you can tell what it checked before reading any result:

    gate tree: internal (contract sources present; drift check enabled)
    gate tree: public  (contract sources absent; drift check NOT RUN)

The public line names the sources by role rather than by path on purpose: this is a published
gate printing it, and those paths point at internal documents a public reader cannot have.

An **internal** checkout carries all three internal contract documents — the contract document, the
engine contract ledger and the parity audit the two public fixtures are generated from — so they can
be regenerated and compared. A **public** checkout carries none of them, so regeneration drift is
not checked there - the gate says so explicitly rather than skipping silently. Everything else runs
in both modes.

The three are all-or-none. A tree carrying one or two of them is **partial**, and the gate fails
before it picks a mode: a tree that carries any of the three must carry all three, because the parity
fixture is generated from the audit, and a fixture built from two of three inputs would grade a
document against half of itself. `contractgen -tree-mode` says which role is missing.

## The public route fixture

`docs/public-contract/route-table.json` is generated and normative. Each entry names a method,
path, minimum scopes, whether the route is public, and whether it is destructive; the file also
carries the contract version. `make gate` compares it with the router in both directions, and
compares its route set with `docs/openapi.json` in both directions, requiring scopes, public and
destructive to agree for every matched route. A route that exists on only one side fails the gate.
The conflict status the table records is compared one way, because the column means the name is
already held: a route the table marks must declare 409 in `docs/openapi.json`, while a 409 with
another cause — a reused idempotency key — is declared in the schema and deliberately left blank
in the table. A marked route is also driven over the live surface, so the mark is backed by a
refusal an operator can reproduce.

In an internal checkout, `make contract-fixture` regenerates both public fixtures from the contract
sources and the gate fails if either committed fixture differs from a fresh generation. The mode is
decided by asking the module's own generator (`go run ./cmd/contractgen -tree-mode`), not by this
script testing for paths: the three internal documents are addressed by role, and the generator
finds them by file name under `-internal-docs`, because a path into the internal tree written in a
shipped file is the very vocabulary the check below forbids. `make contract-fixture` is
internal-only: the sources do not ship, so in a public checkout the target says so and exits
non-zero, and the gate's drift step prints what is left unchecked by role rather than by path.

## The published vocabulary check

A published file carries no internal process vocabulary: a public reader cannot open a review
record, a lane log or an internal ledger, so a file that names one is citing a document they
cannot have. The gate enforces that in two rules over **one surface**, and the surface is stated
here because both rules must agree on what they grade.

The surface is **every tracked path**, minus an internal-only list that names each excluded path:
the internal contract documents, the decision records, the acceptance records, the status notes, the
team's git hook and the scripted acceptance transcript. Every other path ships, `docs/` included —
there is **no default exclusion**, so a new document under `docs/` is scanned the moment it exists
and has to be either clean or named in that list by hand. A directory is named there only where the
collection grows by round (the lane records, the acceptance records, the ADRs); a single document is
named as a document. The set itself is the **git index**, which is what the next commit will carry,
or under `make gate` the list the host hands the container — a linked worktree's git directory is
outside the container's mount, so the question is asked where it can be answered. That list is
`git ls-files -z` verbatim: one path per NUL, NUL-terminated, with no `tr` and no line splitting,
because git allows a newline in a path and a list split on newlines would grade two paths that are
not in the index instead of the one that is. That is the
repository's own answer to "what is in this tree": a new file joins the surface by existing, not by
being added to a list, and a hand-picked subset is exactly what let a planted token sit in
`Makefile` and pass.

The guard asserts that the scanned and excluded counts add up to the tracked set, prints both, and
prints the excluded side **by name, per entry** — a count alone cannot tell a new internal document
from a new shipped one, since both turn `203 of 203` into `203 of 204`. That partition assertion
cannot say *where* the line falls: it holds for any exclusion rule at all, including one widened to
`docs/`. So the second check is the pin: a path the ratchet pin records as shipped, that this tree
tracks and the exclusion did not read, fails the gate. Widening an entry over a shipped document
therefore fails and names the document, and widening one over a directory that carries no pinned
reference is visible in the printed excluded list. Nothing here reads an internal document or needs
one to exist, so the same surface is graded in both tree modes.

1. **Forbidden, with no allowance.** A review identifier (the `REVIEW-` prefix followed by a
   number), a lane-log name, or a reference into the internal lane directory fails the gate on a
   single hit. The failure names the file, the line and the token, and one run prints every hit
   rather than the first, because a gate that reports one violation per run costs a cycle per
   violation. There is no path exemption: the only files a reader would want exempt are internal
   documents, and they are not on the surface at all. The same rule has a second form for prose:
   a definite article in front of *ruling*, *reviewer*, *blocker* or *milestone* — any
   capitalisation, the plural, and any run of whitespace between the two words, a no-break space
   included — is a citation of this project's records inside a sentence, which no identifier pattern sees and which twenty-two
   shipped comments proved. The article is what carries the fault, so the indefinite form stays
   legal in the ordinary software sense; the boundary and the optional plural are what keep the
   rule from being fitted to the eight sentences it was mined from. Every byte of a shipped file is
   graded, so the same words in a string literal or a Markdown paragraph fail as they do in a
   comment. The two words must be adjacent on one line: `the (reviewer)`, `the **reviewer**` and a
   line break between them are separate constructions with their own meaning, and this rule does
   not claim them. The failure quotes the phrase it matched rather than a rule name, because the two
   words to change are what the author needs. It fails rather than ratchets, and the checker's own
   fixtures assemble the phrases at run time, because the checker ships inside the surface it
   grades. It is fitted to the register that was actually written and not to the idea of one: a
   paraphrase that reaches for the same citation without one of the four words — *the record*, *the
   round*, *the finding list* — passes, and adding a form to the list is the fix when one is seen.
   The same rule reads a second alphabet: **work-item labels**. A finding or a blocker was tracked
   under a capital N or B and a number, and a slab under *slab* and a number, so a shipped comment
   that names a finding ("is" and then a label) or a blocker (a failure message saying the fixture
   "no longer reproduces" one) cites a record a public reader cannot open — and a failure message is
   the worst place for one, because it appears when the reader has least context. The label is a
   capital N or B and one or two digits, or the word *slab* and a number; this document does not
   spell one, for the same reason the checker's own fixtures do not. An R-label is deliberately
   absent: no shipped file used one, and an R with a digit is a shape ordinary identifiers and
   register names take, so the rule would refuse a variable named that way. `Dnn` stays ratcheted,
   since the contract change log needs it. This arm
   grades **text only**: the surface walk reads every tracked path as bytes on purpose, and a letter
   and a digit fall out of compressed data by chance — the arm's first run refused a demo video
   thirty-one times for its entropy. A line is text when it is valid UTF-8 with no control character
   other than a tab.
   A **record number written as prose** is the same citation. Nine or ten shipped comments said
   "in review" and then a number, or named a number and then "said" — the identifier arm only ever
   saw the capital-and-hyphen spelling, so those went unseen through four review rounds, and a
   failure message is the worst place for one. The arm is the word (or its plural), any run of the
   separators a writer reaches for, then a three-digit number: `0[0-9]{2}` padded at any value,
   `1[0-9]{2}` or `20[0-9]` unpadded, since 100–209 is the range this project has used and a count
   in prose is two digits or a round number. A citation that lists several numbers is one finding
   and quotes them all, whether the writer joined them with punctuation or with the word that
   belongs between the last two, with or without the comma a careful writer puts before it. The
   cost is stated rather than hidden: a sentence that puts the word in front of "200 lines" is
   refused, because 200 is inside the range. A rule that cannot tell a count from a citation has to
   pick one.
2. **Ratcheted.** Ruling references (`Dnn`, `ADR-nnnn`) are usually a parenthesis after a sentence
   that already states the rule, and no grep can tell that from a citation the sentence depends on.
   So they are counted per file against `docs/public-contract/vocabulary-ratchet.json`: a count
   that rises fails, and a count that falls also fails until the pin is regenerated in the same
   change, so the lower number becomes the new floor.

`make contract-fixture` regenerates the pin; do not edit it by hand. The pin is a count, not an
allowance: a forbidden token is never counted, so the two rules cannot be played against each
other. Regenerating refuses to drop a pinned file that this tree no longer carries, because
regenerating in the same change is exactly how a shipped file's deletion would leave no record: a
deliberate removal has to name the file, `make contract-fixture VOCAB_DROP=<path>`, so the deletion
is in the diff a reviewer reads. A file that only lost references is a sweep, not a removal, and
needs no flag.

## Running the stack

The shipped deployment is `docker-compose.yml` (resolver on 53/udp + 53/tcp, management API on
8080, one named volume). The zero-interaction path is one command, and it writes an admin token
to a path you name rather than printing a default credential:

    make bootstrap TOKEN_FILE=./admin.json
    # equivalently: bash deploy/bootstrap.sh --token-file ./admin.json

`aegisd`'s healthcheck is readiness, not liveness: it reports unhealthy until the store is
migrated, a token is issuable and a generation is loadable. A fresh deployment is honestly
unhealthy until a first generation exists, so `docker compose up --wait` exits 1 after its
timeout — by design, not as a defect to work around. The order that converges:

    docker compose up -d
    make bootstrap TOKEN_FILE=./admin.json     # mints the admin token (no credential is baked in)
    # then, with that token: create a feed, sync it, and POST /api/v1/publish
    docker compose up --wait                   # now healthy means ready

Nothing is wrong if `--wait` times out before that publish: the `/readyz` body names the check
still failing, and a restart does not clear it because a restart is not the answer to a stale or
missing policy — a publish is. Weakening the check to "the process exists" would delete the only
surface that says this deployment cannot answer yet, so it stays.

`aegisd` takes its client vocabulary from the resolver's configuration file via
`-resolver-config`, and refuses to start when that file declares no clients.

`admin.json` is git-ignored, and it is a real credential: treat it like one. `deploy/config/resolver.json`
is the resolver config the image ships and its default upstream is `1.1.1.1:53`; change it before
you point a network at this deployment if that is not where you want your queries to go. The
resolver file's keys and defaults, client scopes and tags, and the approval path for a first policy
are the subject of `docs/runbooks/resolver-configuration.md`.

Retention is a `aegisd` setting, not a resolver one, and the shipped default keeps recorded
queries for 30 days and the audit log for ever. `docs/runbooks/retention.md` covers the windows,
what an unset audit window means, and why a pruned audit chain still verifies.

Detection is a `aegisd` setting too, and its pass runs beside the retention sweep, reading
the queries retention keeps. `docs/runbooks/detection.md` covers the bounds, the durable
cursor, what a restart replays, and what the `detection` status section reports.

The evidence intake is a `aegisd` surface on the same management plane: `POST /api/v1/evidence`
and the `evidence.submit` MCP tool take batches of records from an EDR, a firewall or a WAF
behind a fourth `evidence` scope that implies nothing. `docs/runbooks/evidence.md` covers the
record contract, the verdicts, the bounds, and what the intake does not promise.

`make compose-smoke` runs the scripted acceptance transcript when that script is present in the
tree you have. In a public checkout it is not, so the target prints the manual path and exits
non-zero (2) rather than reporting success for work it did not do: bring up the stack with the
smoke override and query it yourself.

    docker compose -f docker-compose.yml -f deploy/smoke/compose.smoke.yml up --build -d
    dig +short @127.0.0.1 -p ${AEGIS_DNS_PORT:-53} blocked.test   # a policy rule answers NXDOMAIN
    dig +short @127.0.0.1 -p ${AEGIS_DNS_PORT:-53} ok.test        # forwarded to the stub: 192.0.2.7

That smoke override swaps the upstream for a local stub, so nothing leaves the host.

`aegisd` can also serve MCP, off by default: `-mcp-addr` opens a Streamable HTTP listener of its
own and `-mcp-stdio` answers on stdin/stdout, with `AEGIS_MCP_TOKEN` naming the credential a
stdio session acts as. `docs/runbooks/mcp.md` shows enabling both and connecting a client.

`aegisd` also serves a read-only dashboard, off unless you name an address:

    aegisd -addr 127.0.0.1:8080 -snapshot-dir /var/lib/aegis -web-addr :8081
    aegisd -addr 127.0.0.1:8080 -snapshot-dir /var/lib/aegis -web-addr 0.0.0.0:8081

The first is the ordinary shape: an empty host is `127.0.0.1`, so the page is reachable only from
this machine. The second exposes it, deliberately.

The page shows the traffic figures, the most-blocked names, the first page of policies, the first
page of open findings — detector, domain, severity, the evidence that crossed with the examples
quoted, occurrences, span, newest first — and a live
event list. It reads through the application service layer, so what it shows and what
`/api/v1/stats` and `/api/v1/findings` answer come from the same calls. There is no credential of its own: blocked names,
policy text and finding fields are visible to anyone who can reach the listener, which is why the default host is
loopback once the flag is set, and why start-up logs a warning — level `WARN`, naming the
address you asked for rather than the form the kernel bound — when it reaches beyond this host. Bind it to `0.0.0.0` only behind
something that authenticates. With scripting off the figures and all three tables are still
complete; only the live list stops, and the page says so.

### Putting the dashboard behind a TLS proxy

"Behind something that authenticates" is a shape, not a caution, and this is the one that has
been exercised. The dashboard gets a listener of its own inside the deployment network, with no
host port; a proxy is the only member of that network allowed to reach it, and the proxy refuses
an unauthenticated request before it proxies anything.

In the `aegisd` service, add the flag and keep the port unpublished:

```yaml
  aegisd:
    command:
      - "-addr=0.0.0.0:8080"
      - "-db=/var/lib/aegis-dns/aegis.db"
      - "-snapshot-dir=/var/lib/aegis-dns/snapshots"
      - "-web-addr=0.0.0.0:8082"   # container network only: no ports: entry
```

The proxy publishes one TLS port and serves only the dashboard at that listener's root:

```nginx
server {
    listen 8443 ssl;
    ssl_certificate     /etc/tls/tls.crt;
    ssl_certificate_key /etc/tls/tls.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    auth_basic "Aegis DNS dashboard";
    auth_basic_user_file /etc/tls/htpasswd;   # apr1 or crypt() lines
    # Optional third gate: allow only the operator's networks, then deny the rest.
    # allow 10.0.0.0/24; deny all;

    location / {
        resolver 127.0.0.11 valid=10s ipv6=off;   # Docker's embedded DNS
        set $dashboard aegisd:8082;
        proxy_pass http://$dashboard;
        proxy_http_version 1.1;
        proxy_buffering off;      # the live list is a stream
        proxy_read_timeout 1h;    # a quiet platform must not look like a broken page
    }
}
```

Two details decide whether this works. The page's event stream is an absolute `/events` URL, so
serve the dashboard at the **root of its own listener** (as above) rather than under a path
prefix like `/dashboard/`, which would send the stream to the proxy's other routes. And if you add
a `Content-Security-Policy`, the page's only script is an inline `EventSource` bootstrap, so
`script-src` must permit it on that listener; the figures and both tables render without it.

Verify the three gates rather than assuming them:

```sh
curl -s -o /dev/null -w '%{http_code}\n'            https://HOST:8443/   # 401: no credentials
curl -s -o /dev/null -w '%{http_code}\n' -u u:p     https://HOST:8443/   # 200
curl -s -u u:p https://HOST:8443/ | grep -c 'blocked'                    # the page rendered
```

## Changing a route

Change all three artefacts together: the router table in `internal/api/routes.go`,
`docs/public-contract/route-table.json`, and `docs/openapi.json`. In a public checkout edit the
fixture by hand - there is nothing to regenerate it from - and let `make gate` check it. In an
internal checkout run `make contract-fixture` instead of editing it by hand. The gate fails on any
disagreement in either direction, including a changed scope, public flag or destructive flag.
