# Agent incident response — operator runbook

This runbook is for the operator who runs the drill and for the agent that follows it. It
describes the one command, the seven acceptance criteria the drill tries to evidence, the exact
report line that proves each one, and what to do when a leg fails. It is written against the
stack as it is: `make drill` starts a scratch `aegisd`, `aegis-dns` and a stub upstream on
loopback and drives the responder workflow against them. The drill is not part of `make gate`
because it spawns daemons; `make drill` is the supported way to run it, and the two direct
invocations below are for reading its output without the recipe around it.

## Criterion 1: what it needs, and what it now passes on

Criterion 1 asks the management plane to prove a block by observing the resolver's live rule
table. It could not pass while the service had no engine to probe with: `POST
/api/v1/policies/{id}/test` stamped `verified_blocking` only when `app.Deps.Engine` was set, the
only `EngineView` implementation lived on `*dns.Loader` in `cmd/aegis-dns`, and the two are
separate processes. In the composed stack a verification reported what the database held, and the
drill printed that as a failure rather than a pass:

```
[c1] FAIL criterion 1: policy pol_ace14540bd6d658df1ddd7bf1034940b stayed "accepted" with no
detail after 10s: nothing observed the policy, so the service has no engine to probe with …
```

That gap is closed: `aegisd` now asks the resolver over a datagram socket (`dns.verify_socket`,
`/run/aegis/verify.sock` by default) and stamps `verified_blocking` only from the answer it gets
back. On this stack the line reads:

```
[c1] verify enforcement=verified_blocking observed.rcode=3 generation=2 verified_at=… detail=""
```

A `c1` line that says `FAIL` is therefore a real finding about the stack you are running, not a
known property of the drill. The rest of this runbook quotes the run it was written from, and
that run passed.

## Quick start

You need Docker and `make`, and you run from the repository root. `make image` builds the pinned
builder image the drill runs in, and `make -s pins` prints its tag if you want it for a command of
your own.

Run:

```
make drill
```

A passing run ends with `drill: PASS 6/6 exercised criteria` and exits **0**.

It exits **0** when every exercised criterion passes, and the two statuses are worth keeping apart
when it does not: `make drill` exits **2**, and the `make: *** [Makefile:<line>: drill] Error 5`
line above it is make reporting that the recipe's command exited **5** — the drill's own "the
platform failed" status. The run is complete either way — every later phase runs after a failed
one — so the report is the evidence for every criterion the run exercised.

The command builds the four binaries (`aegisd`, `aegis-dns`, `aegisctl`, and `stub-upstream`
with the `proof` tag) into a temporary root inside the pinned builder container, starts a
scratch instance whose children each bind `127.0.0.1:0` on loopback, runs the workflow, and
stops every child in a deferred teardown. Measured on this stack: about eight seconds to build
warm and `wall=4.0s` to drill.

What it creates, all under one `mktemp -d` root that the recipe removes when it exits:

- the four binaries, under `bin/`;
- a state directory (`--state-dir`) holding the SQLite database, snapshots and per-child logs;
- one `run-*` directory per invocation under that state directory;
- five loopback listeners, every port chosen by the child that binds it: REST, the MCP
  sidecar's own HTTP address (the client speaks STDIO; the address is reported and checked,
  never dialled), DNS over UDP and DNS over TCP, and the stub upstream (UDP and TCP on one
  number).

### Reading the page the daemon serves beside its API

The drill does not start the dashboard, so nothing above reaches it. `aegisd` also serves a
read-only page, off unless an address is given with `-web-addr`; an empty host is loopback, so this
serves it on this machine only. The directory needs `snapshots` to exist before the daemon starts —
publishing locks it rather than creating it, so a run started without it serves the page fine and
fails later, at a distance, on the first publish.

```
install -d /tmp/aegis-page/snapshots
go build -o /tmp/aegis-page/ ./cmd/aegisd
/tmp/aegis-page/aegisd -addr 127.0.0.1:8080 -web-addr 127.0.0.1:8081 \
  -db /tmp/aegis-page/aegis.db -snapshot-dir /tmp/aegis-page/snapshots \
  -query-log-socket /tmp/aegis-page/q.sock
```

The build is the one `make drill` makes inside its own container for its scratch root; there is no
packaged `aegisd` on the host, so build it from the tree you are reading and have a Go toolchain on
the host, not only the Docker the rest of this document assumes. (The drill's own ports are chosen by
the children — see the next section — while the two here are fixed, so check they are free first.)

Expected, on stderr: `{"time":"…","level":"INFO","msg":"aegisd dashboard","addr":"127.0.0.1:8081"}`
— the time field is elided here and in the other lines quoted below. A stock run also logs a warning
about `/run/aegis/verify.sock` it cannot create unless it runs privileged; it concerns verification,
not the page, and the page is unaffected. `GET http://127.0.0.1:8081/` then answers 200 with no
credential. The body carries `Figures cover the
last 900 seconds`, both tables — the names blocked most and `Policies, first 50 by name` — and the
notice `Live events need scripting; the figures above do not.` With scripting off the figures and
both tables are still rendered; only the event list stops, and the page says so.

Three things the page is not. It is not audited: the page reads under a synthetic principal of its
own holding the read scope, so opening it leaves no audit entry, and an audit trail is what the rest
of this runbook is for. It is not authenticated: an address that reaches beyond this host logs
`WARN dashboard reachable beyond this host and carries no credential of its own`, because the page
shows blocked names and policy text to whoever can connect — put it behind an authenticating proxy
or leave it on loopback. And it is not a second source of truth: every figure on it comes from the
same `Stats` call `/api/v1/stats` answers with, so the two report one number at one instant rather
than two that agree by construction. `dropped` counts records the query-log handoff lost and is
cumulative, not windowed like the other three.

**Reversal:** stop the daemon and `rm -rf /tmp/aegis-page`. The page keeps nothing of its own; what
the directory holds is the database its own runs created — its size grows with what it records — the
snapshot files a publish writes under `snapshots/`, and the query-log socket.

### How the drill assigns addresses

The drill never reserves a port. Each child is handed `127.0.0.1:0`; its own bind chooses the
number with the kernel, and the drill reads the address back from the line the child writes
into its log. Reserving a port first — bind `:0`, close, hand the number over — is a
time-of-check/time-of-use race that the acceptance suite and the drill both refuse: a number
probed on TCP says nothing about the UDP port of the same number, and any number can be taken
between the probe's close and the child's bind. A helper of the old shape is refused by
one ast-based test, `TestNoHelperChoosesAPortForAChild`, which scans both directories that start
children (`test/acceptance`, `cmd/aegisctl`); a helper introduced in either one fails it, and the
failure message names the set it scanned.

| child | is handed | the drill reads |
| --- | --- | --- |
| `stub-upstream` | `-addr 127.0.0.1:0` | `stub upstream on 127.0.0.1:N` from `stub-upstream.log` |
| `aegisd` | `-addr 127.0.0.1:0` | `msg="aegisd serving" … addr=127.0.0.1:N` from `aegisd.log`, then builds its HTTP client on that address |
| `aegisd` MCP sidecar | `-addr 127.0.0.1:0` | the same `aegisd serving … addr=` line from `aegisd-mcp.log` |
| `aegis-dns` | both listeners `127.0.0.1:0` in `resolver.json` | `msg=serving … listeners=[udp tcp]` from `aegis-dns.log`; the listeners are reported in config order, so the first is the UDP address the drill queries and the second is TCP |

Readiness waits for that report with a 20 s deadline. A child that never reports fails the
drill by name — `drill: stub-upstream did not report the 1 address(es) it bound within 20s`
followed by the child's log path — so the drill never dials a guessed number. A child that exits
at once reads the same way from outside: the drill waits out the 20 s and prints the same line,
with the child's own error at the top of the log it names. A pinned
`--api-addr`, `--mcp-addr`, `--dns-addr` or `--upstream-addr` is used verbatim instead: it is
checked for being free before any child starts, and a child that then cannot bind it fails at
startup with its own log. There is no drill flag for the dashboard address, because the drill never
starts the page; `-web-addr` is `aegisd`'s own and is set only when the page is wanted.

What it leaves behind: nothing, and that is measured rather than assumed — see "What it leaves
on disk" for the numbers and for why `docker run --rm` is not what makes it true. `TMPDIR`
inside the builder image is `/go/cache/tmp` (`Dockerfile.build:37`), inside the *persistent*
`aegis-dns-gocache` volume, so a temp root there survives the container: the recipe's own trap
is what removes it, on success, on a run where a criterion fails, and on
interrupt. `DRILL_KEEP=1` is the debug switch — the root survives and both the drill and the
recipe print where it is. `1` is the only value that turns it on: `DRILL_KEEP=0` and an unset
variable both keep nothing, so a switch that is off can be written as off.

The report goes to stdout. `aegisctl drill --report FILE` also writes it to a file, and
`--keep` keeps the run directory after a *passing* run — or keeps the whole state directory,
naming it, when the drill created that directory itself.

## What it leaves on disk

The temp root lands in `TMPDIR`, which inside the builder image is `/go/cache/tmp`
(`Dockerfile.build:37`) — inside the **persistent** named volume `aegis-dns-gocache`.
`docker run --rm` discards the container's writable layer, not a named volume, so the recipe
carries its own `trap`; that trap, not `--rm`, is what makes a run leave nothing. `DRILL_KEEP=1`
is the debug switch: the root survives, and both the drill and the recipe print where it is.

- **`make drill`, any outcome — leaves nothing.** The last two lines of a failed run, in order:

  ```
  drill: teardown: kept /go/cache/tmp/tmp.TFXX5XTOjV/state/run-3286368277 (logs, config and database)
  drill: removed /go/cache/tmp/tmp.TFXX5XTOjV (binaries, database and logs)
  ```

  The `kept` line is the drill holding its run directory inside the temp root, so a failure is
  still diagnosable when the root is kept; the recipe's `removed` line is the root going away,
  which takes the run directory with it. Measured on this machine: the `tmp.*` entry set was
  unchanged before and after a run, and no `run-*` tree of a `make drill` run was left behind.

- **Interrupt (SIGINT/SIGTERM) — leaves nothing, but Ctrl-C on `make drill` does not stop the
  run at the phase in flight.** Docker forwards a signal sent to `make` to the container's
  PID 1, which is the recipe's `sh`; the shell defers its `trap "exit 130" INT TERM` until the
  foreground `aegisctl` exits. Measured twice in the builder container, sending SIGINT to the process
  group of `make drill` at t=3s and t=10s: the drill ran to its complete report and criteria table
  (`drill: FAIL (0 criteria with no evidence, 1 failed assertions) wall=11.959s` and
  `wall=11.935s`, against `11.926s`, `12.239s` and `12.467s` for three uninterrupted runs),
  the temp root was removed, and `/go/cache/tmp` gained no entry; make then printed
  `make: *** [Makefile:156: drill] Error 130`. Re-measured on the current tree, where the drill
  passes: the same signal at t=2s produced the complete table
  (`drill: PASS 6/6 exercised criteria wall=4.063s`), the root removed, and the same
  `Error 130`. Both measurements start from a built builder stamp, and a run that has to rebuild
  first behaves differently in a way worth knowing: the signal arrives while the recipe is still in
  its `docker build` line and the run dies there with no rows at all — a signal test that never
  reached the drill. Which line that is depends on the cache: with a cold build cache the run stops
  at `Makefile:64`, and with a warm one at `Makefile:156`, because the build returns before the
  signal lands. Either way the lesson is the same: build once, then measure the interrupt.
  A signal delivered to the `aegisctl` process
  itself does cut the run short: it cancels the context the phases watch (`signal.NotifyContext`
  at `cmd/aegisctl/drill.go`), so the run stops at the phase in flight, and a deferred teardown
  still stops every child. Measured in the builder container by sending SIGINT
  to the drill itself at t=2s: the run printed `[c1] FAIL criterion 1: context canceled`, then
  `drill: teardown: every port a child bound is free again (api/tcp=127.0.0.1:N
  dns/udp=127.0.0.1:N dns/tcp=127.0.0.1:N upstream/udp=127.0.0.1:N)`, then
  `drill: teardown: kept …/state/run-…` inside its temp root, and the recipe's `EXIT` trap
  removed that root: `drill: removed /go/cache/tmp/tmp.BDlQlxfZsr (binaries, database and logs)`.
  The drill exited 5, no child survived, and `/go/cache/tmp` gained no entry. `make drill`
  reports the drill's exit status on the recipe's first line — `make: *** [Makefile:156: drill]
  Error 5` for a failed run — and an interrupt of `make` itself as `Error 130` through that
  same trap.

- **`make drill DRILL_KEEP=1` — leaves the temp root, named twice.** The drill prints its kept
  run directory, then the recipe prints the root:
  `drill: kept /go/cache/tmp/tmp.4o9PeQ6g6n (DRILL_KEEP=1; remove it when done)`.
  Measured in the builder image after a run that passes: `du -sb` = `54722651` B (`du -sh` `53M`),
  and the four binaries are all of it — `bin/aegisd` `22907515` B, `bin/aegisctl` `14535216` B,
  `bin/aegis-dns` `10576672` B, `bin/stub-upstream` `6703248` B, which sum to `54722651` exactly.
  The total moves with the build, since it is four binaries and nothing else: read it as 53M and
  check the sum against the four figures rather than against this one. `state/` measures `0`: a
  passing run removes its `run-*` directory, so the kept root holds the binaries and an empty
  `state/`. Where a criterion fails, the run directory stays: one `run-*` holding `aegis.db`,
  `resolver.json`, `snapshots/`, and the logs the phases got as far as writing (`aegisd.log`,
  `aegis-dns.log`, `stub-upstream.log`, and `aegisd-mcp.log` once the MCP phase has started). No
  single figure describes its size, because what dominates it is whether the database still had a
  write-ahead log when the run stopped: a recorded failing run whose window held 52 entries kept
  `204191` B, the same command interrupted twice measured `169474` B in one run and `1290906` B in
  another, and the difference between those two is an `aegis.db-wal` the teardown never folded back
  into the database, not the entry count. So read any figure here as what one ending cost, not as
  what a failure costs, and check `du -sb` on the run directory you actually have. Removing the
  root is the operator's job. This is the only place
  the four built binaries live; `--keep` and `--state-dir` keep state, not binaries.

- **`aegisctl drill` run directly — leaves nothing unless you named a directory.** With no
  `--state-dir` the drill creates `aegis-drill-*` under `TMPDIR` itself and removes it on
  teardown, pass or fail, printing
  `drill: teardown: removed <dir> (state directory created by this run)`. Measured: `0`
  `aegis-drill-*` directories before and after a direct run that exited 5. With `--state-dir`
  the directory is the operator's, so it is never removed, and a failed run keeps its `run-*`
  inside it — `drill: teardown: kept <run-dir> (logs, config and database)`. That is the one case
  where a run leaves something behind, and it is a directory you named. `--keep` on a run whose
  state directory the drill created prints
  `drill: teardown: kept <state dir> (--keep; state directory created by this run)` and leaves
  that directory behind. It is not the 53M above. A kept `<state dir>/run-*` holds the database,
  `resolver.json`, five snapshots with their sidecars and four logs, and its `du -sb` total is
  mostly the path the run happened to use: the run directory is named nine times inside it — twice
  in `resolver.json`, three times in `aegisd.log`, twice in `aegis-dns.log` and twice in
  `aegisd-mcp.log` — so over twenty runs the fit is `total = 179762`–`179773` +
  `9 × len(run dir)` bytes. Measured: `179935` B from `--state-dir /tmp`, whose run directory is 19
  bytes, up to `180446` B from a 75-byte one. **The stable figure is the database**, not the directory:
  `aegis.db` measured exactly `172032` B in all twenty keep-runs — the header's page size is 4096
  (`10 00` at offset 16, big-endian) and the file is 42 pages — and that database holds the twenty entries the
  default path writes, fourteen of them inside the drill window. A run that waits out verification
  writes more entries (that is the count in the fifties above) and no database figure here was
  measured on one. What else differs between two runs is text of differing length: a timestamp's
  fractional part is seven, eight or nine digits (`.32558557Z` against `.194170443Z`); the loopback
  ports appear in `resolver.json` (the upstream only), in the resolver's serving line in
  `aegis-dns.log` and in `stub-upstream.log` (`127.0.0.1:53501` against `127.0.0.1:57368`); the
  migration durations in `aegisd.log` print in five, six or seven characters (`10.44ms` against
  `10.8ms`); and the five snapshots differ only in `written_at`, `compiled_at`, the `feed-` id, the
  `policy_id` and the content hash, their `.sources.json` sidecars being byte-identical. So compare
  the database and the row count, not the directory total. The 53M belongs to the recipe's temp root because that root
  carries the four built binaries (`54722651` B in the current builder image); `--keep` builds
  nothing, and a drill run against an already-built `aegisctl` keeps only that state directory.

- **A `TMPDIR` that is too deep fails at startup.** The drill puts `querylog.sock` under the run
  directory, and the kernel's `sockaddr_un` carries at most 107 bytes. With a `TMPDIR` deep
  enough to make that path 125 bytes, `aegisd` exited at once with
  `a path of 125 bytes is above the 107 bytes sockaddr_un carries` at the top of its log — the
  same rule, reported by the code that refuses the bind rather than paraphrased — and the
  drill reported the 20 s `did not report` timeout above. That is a pre-existing socket-path
  limit, not specific to this drill.

- **A passing run** behaves the same way on disk: the drill removes `run-*` and prints
  `drill: teardown: removed <run-dir>`, then the recipe removes the root —
  `drill: removed /go/cache/tmp/tmp.vgVK8TABpv (binaries, database and logs)`. Measured on the
  current tree: two runs of `make drill` each printed `drill: PASS 6/6 exercised criteria` and
  left no `tmp.*` behind. The kept path above is what a failing criterion leaves instead, so
  `DRILL_KEEP=1` is how you see the state directory of a run that fails.

- **Second run, same state directory and ports:** the leftover `run-*` directory is pruned at
  startup (`pruneRunDirs`), so the second invocation starts from the same state as the first.
  See "Reproducing the evidence".

A run directory inside a state directory you passed is the drill's litter in your directory:
removing it by hand is safe after you have read the logs; removing the whole state directory
resets the scratch instance.

## The walk, phase by phase

Each phase prints a line labelled with the criterion it evidences. The expected answer below is
the answer this tree measures; the reversal says how the effect is undone.

### setup — the scratch instance

```
[setup] stub upstream bound 127.0.0.1:<port> (read from its own report)
[setup] aegisd bound 127.0.0.1:<port> (read from its own report)
[setup] credentials minted respond=… admin=… admin=… read=… over REST
[setup] published empty generation=1 (readiness needs one loadable generation)
[setup] aegisd ready: {"status":"ready","checks":{…}}
[setup] resolver answering on 127.0.0.1:<port> via upstream 127.0.0.1:<port> (read from its own report)
[setup] bootstrap entry seq=6 predates the window (no credential existed to name)
```

Expected: four scoped credentials, one loadable generation, `ready`, and a resolver answering
through the stub. The three addresses are the ones the children reported binding (the MCP
sidecar's own line is printed just before c6). **Reversal:** stopping the drill is the reversal;
the scratch state is not meant to outlive the run.

### c1a — detect the spike

```
[c1] spike issued 40 queries for flare.drill.test in 2ms
[c1] detect stats window_seconds=60 total=41 blocked=0 query_log_rows_flare.drill.test=40 threshold=25 => spike
```

Expected: `Stats` names its window, counts the queries, and calls the spike — usually in `2ms` and
sometimes in `3ms`, so read the line, not the duration. **Reversal:** none;
reading statistics changes nothing.

### c1b — preview the impact

```
[c1] preview collateral_risk=false matched_queries=40 affected_clients=0 diff.added=1
```

Expected: `collateral_risk=false` with one added rule. `matched_queries` counts queries, not
distinct names: the drill's 40 identical queries for one name count 40. **Reversal:** a preview is a dry run and
changes nothing.

### c1c — create the temporary block

```
[c1] block policy=pol_… state=active ttl=2s expires_at=… by=drill-respond
[c1] blocked dns rcode=3 (NXDOMAIN) answers=[]
```

Expected: `state=active`, a positive TTL, and the name answering NXDOMAIN. **Reversal:** the TTL
leg (`c3`) is the reversal; at the deadline the name resolves again. Only an admin explicitly
removes it with the admin credential, which is an operator action the drill does not take.

Two credentials can reach this route, and the difference is the body: with a `ttl` the request is
the respond-scope path - the handler branches on that field alone, and the temporary path then
requires an `incident_id` - and it mints a policy that expires on its own
(`CreateTemporary`, `internal/app/policies.go:387`); without a `ttl` it is the admin path. The
drill uses the first, under the `respond` credential, which is why the block carries `by=drill-respond`
and needs no approval.

The schema's `403` text for this route - "the credential lacks the admin scope" - describes the
admin path, so read it as covering the body without a `ttl`. A respond credential with a `ttl` is
accepted; a respond credential without one is not.

### c1c-alt — contain the finding instead of writing the block

When the trigger is a stored finding, the block does not have to be written by hand.
`POST /api/v1/findings/{id}/containment/preview` (read scope) derives the candidate - one enforced
subdomains rule on the finding's domain, scoped to the finding's client - and returns the same
impact preview a hand-written spec gets; `POST /api/v1/findings/{id}/containment` makes it, taking
`ttl` and `reason` and nothing else. The scope field is the one choice the caller owns: empty is
the finding's client, and `"all"` - every client - must be named, because a block on everyone is
the most a containment can ever do and should look like a decision. The widened proposal is
previewed on its own blast radius, not the client's.

The containment is a temporary policy - same compile, same publish, same expiry sweep - carrying
one field the authoring route will not take: the finding it answers. The link is both ways, so the
drill of reading back what was done does not need the policy id kept by hand:
`GET /api/v1/findings/{id}/containment` returns every containment the finding has had, active or
expired, newest first, and the policy itself carries `finding_id`. Repeat calls are safe while one
is active - the existing policy comes back with `created=false`, never a second policy - and a
finding that cannot be scoped (no client, a client no binding declares, a deployment with no
client vocabulary) is refused with the same wording the scoped-policy path uses, rather than
widened to everyone. A closed finding is refused too: it is history, and containment responds to
open behaviour. The MCP tools are `findings.propose_containment`, `findings.contain` and
`findings.list_containment`.

**Reversal:** the TTL, exactly as for a hand-written temporary block; the containment expires on
its own and stays in the finding's history.

### c1d — verify enforcement

```
[c1] verify enforcement=verified_blocking observed.rcode=3 generation=2 verified_at=… detail=""
```

Expected: `verified_blocking` with the rcode the resolver returned for the name, and the
`generation` of the rule table it was observed against. The line's `enforcement=` is the response's
`state` field of the `EnforcementStatus` object in `docs/openapi.json`; the report renames nothing
else. A `FAIL` line here means the management
plane could not get that observation — the name resolves, but nothing confirmed the block from
the resolver's own table. **Reversal:** none; the test route is `read`.

### The scope boundary — one group blocked, the neighbour untouched

A temporary block can be aimed at one client group rather than at everyone. The scope can be written
in either of two places: `client_ids` on the policy body, or `clients` inside each rule. Both are
read, and they compose by intersection — a policy-level scope applies to every rule it carries, and
a rule's own `clients` narrows that rule further. Three of those combinations are refused at create,
before anything is stored: a `client_ids` entry no binding declares, a rule that shares no tag with
the policy's own scope, and a rule naming a tag no binding produces. The first answers
`invalid_argument (client_ids)` and names the ids the deployment really binds; the other two answer
`invalid_argument (rules[0].clients)`, the third quoting the tag and listing the tags the deployment
really binds. All three matter for the same reason: each would be a rule that can
never fire, and a stored policy the compiler will not read stops every later publish, not just this
one. Tags themselves come from the resolver's own client bindings; the management plane does not
invent them, so a tag it cannot find in them is a typo rather than a policy.

Both sides of the boundary have to be watched, or the block looks wider than it is. With a resolver
whose client list binds one source to `staff` and another to `guest`, and one rule carrying
`clients: ["staff"]`:

```
probe src=<staff source> udp name=<scoped name>  status=NXDOMAIN  answer=none
probe src=<staff source> tcp name=<scoped name>  status=NXDOMAIN  answer=none
probe src=<guest source> udp name=<scoped name>  status=NOERROR   answer=<upstream answer>
probe src=<guest source> tcp name=<scoped name>  status=NOERROR   answer=<upstream answer>
```

Expected: the affected group's name is refused on both transports and the unaffected group's is
answered on both, at the same moment. A block that refuses both is a block whose scope did not
apply; one that refuses neither is a block whose tag matches no source. **Reversal:** the TTL, as for
an unscoped block — the affected group resolves again after the dropping publication, and the
unaffected group's answers never changed.

Verification follows the same scope. The test route probes each tag a rule is scoped to, so a
rule-scoped temporary block verifies rather than reporting `allow` for a source it never covered;
the response names the tag it probed (`detail` reads `client tag <tag>`) and reports the rcode the
resolver returned for that tag. Treat a `verified_blocking` with no tag in its detail on a scoped
rule as a verification that did not answer the question you asked.

### c3 — expiry is real and announced once

```
[c3] expiry ttl=2s expires_at=… restored_at=… wall_after_expiry=234ms answer=192.0.2.7 rcode=0 probes=23
[c3] policy_test_after_expiry enforcement=failed observed.rcode=0 detail="flare.drill.test: engine returned allow (rule \"\")"
[c3] backlog frames=2 bytes=340
[c3] policy.expired count=1 policy=pol_… backlog_total_policy.expired=1 follow=0
```

`probes` and `wall_after_expiry` are per-run: measured `21`–`23` probes and `133`–`358` ms across
twenty runs. Both are artifacts of two intervals in the drill rather than properties of the
product: `probes` counts how many probes its 100 ms loop sent in the window
(`cmd/aegisctl/drill_phases.go:1147` increments the count, `:1148` sends the query, `:1158` sleeps
100 ms between attempts), which is why 21–23 probes take 2.14–2.36 s, and `wall_after_expiry`
measures from the expiry instant to the probe that saw the generation restored. Two intervals set
it, neither of them a deployment's: the drill ticks the expiry sweep every 250 ms (`-expiry-interval
250ms`, `cmd/aegisctl/drill.go:471`; the product default is one minute, `limits.expiry_sweep_interval`
in `internal/config/config.go:222`) and the restore loop polls every 100 ms. Those two together contribute
350 ms, and the eight milliseconds above that the slowest run shows is the publish and the probe
themselves - so read the figure as two intervals plus a publish, not as a ceiling the product
promises. Measured `133` ms at the fastest and `358` ms at the slowest; the
number to read is the rcode on the probe's line, not the duration.

Expected: the upstream answer returns (`rcode=0`), the block is gone from enforcement — after
expiry the probe observes the resolver allowing the name, which the report prints as
`enforcement=failed` with the engine's own detail — and `policy.expired` appears **exactly once**
in the bounded backlog (`?follow=0`). **Reversal:** this phase *is* the reversal.

### c4 — a revert rolls back the data plane, and it can refuse

The drill does not run this phase, because revert is admin-only and the drill stays inside the
responder's authority. A ruleset revert republishes the compiled set of an earlier generation as
a new generation. It does not touch the policy objects: a policy you created before the rollback
is still there, still active, and still compiled by the next ordinary publish. Feed entries behave
the same way: a feed's stored rules are compiled by the next publish whether or not you authored
them.

The guard asks the question the next publish will ask: **what would a publish compile?** A stored
source only blocks the rollback when at least one rule it wins the `(pattern, match)` contest with
is absent from the target generation. Two consequences follow, and both are deliberate:

- A source whose rule loses that contest to another active source is shadowed — publishing again
  produces no such rule — so it is not named and does not block.
- A rule whose content the target already carries is not a contradiction, however many sources
  produce it; publishing again produces exactly the target's content.

Only when a named source would re-assert a rule the target lacks is the rollback refused: the
next publish would write that rule, so the rollback would last only until somebody published. If
no such rule exists the rollback is accepted — it is durable, whether or not extra policies exist.

The refusal is a client error you can act on. It is HTTP **409** with `code:
"revert_blocked_by_policy"`; `blocked_by` names each blocking source by `kind` (`policy` or
`feed`), `id` and `name`, and lists every rule that source would re-assert with **every** field
that participates in the rule's identity: pattern, match, action, category, client scope, priority,
`not_before` and `not_after`. All eight are printed on every rule, including fields whose value is
the zero value — priority `0`, an empty `clients` array and a `null` time window are present, never
omitted. That is the completeness guarantee: two different rules can never serialise the same, so
a refusal always shows the difference that made it refuse. `detail` says so in one sentence, and
names the source and the generation. Nothing is published and the generation does not move. A
refusal means exactly one thing: **the named source would re-assert a rule the target generation
does not carry**, so the next publish would change the content back. It does not mean "a source
exists". A refused rollback is also a
denied `generation.revert` entry in the audit chain, with the same actor and object as a
successful one: the object is the generation you asked for. A successful entry's `reason` names
both generations — `published generation 5 with content from generation 4` — so the entry records
what you asked for (the object) and what was applied (the reason), and a revert whose content
came from an older generation is visible in the chain as exactly that.

Against the shipped compose stack:

```
docker compose up -d
export AEGIS_URL=http://127.0.0.1:8080
: "${AEGIS_TOKEN:?export AEGIS_TOKEN to an admin-scope token first}"
curl -sS -X POST "$AEGIS_URL/api/v1/publish/revert" \
  -H "Authorization: Bearer $AEGIS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"generation":7,"confirm":true}'
```

`AEGIS_TOKEN` is the admin-scope token `deploy/bootstrap.sh --token-file <path>` writes (mode
0600); export it into the shell you paste this into, and every command below reads it from there.
Nothing in this runbook prints or stores a token. The third line is a guard, not decoration: it
stops the block while the credential is unset instead of sending an empty one and letting the 401
read as a refusal.

```
{"type":"about:blank","title":"conflict","status":409,
 "detail":"revert to generation 7 refused: policy block-bad-actor (pol_…) would re-apply rules the generation does not carry, so the next publish would undo the rollback",
 "instance":"/api/v1/publish/revert","code":"revert_blocked_by_policy",
 "hint":"revoke each named policy with DELETE /api/v1/policies/{id}, then retry the revert; the next publish then cannot restore the removed rules",
 "blocked_by":[{"kind":"policy","id":"pol_…","name":"block-bad-actor",
   "rules":[{"pattern":"bad.example.com","match":"subdomains","action":"nxdomain",
             "category":"malware","clients":[],"priority":0,
             "not_before":null,"not_after":null}]}],
 "request_id":"req_…"}
```

A feed-held blocker looks the same except for `kind`, `id` (the feed id) and the remedy:

```
 "detail":"revert to generation 7 refused: feed block-bad-actor (3) would re-apply rules the generation does not carry, so the next publish would undo the rollback",
 "hint":"correct each named feed's source document and sync it again with POST /api/v1/feeds/{id}/sync, or unregister the feed with DELETE /api/v1/feeds/{id}; then retry the revert. An uncorrected feed re-asserts its rules when it next syncs.",
 "blocked_by":[{"kind":"feed","id":"3","name":"block-bad-actor",
   "rules":[{"pattern":"bad.example.com","match":"subdomains","action":"nxdomain",
             "category":"malware","clients":[],"priority":0,
             "not_before":null,"not_after":null}]}],
 "request_id":"req_…"}
```

The remedy differs by kind:

- **Policy** — revoke every policy the refusal named with `DELETE /api/v1/policies/{id}` and body
  `{"confirm": true}` (a bare DELETE without the body is refused 422), then retry the revert. A
  revoked policy is not compiled by the next publish, so the removed rule cannot return.
- **Feed** — remove the pattern from the feed's source document and sync it again with
  `POST /api/v1/feeds/{id}/sync`, or unregister the feed with `DELETE /api/v1/feeds/{id}`, then
  retry the revert. A feed keeps re-asserting its stored entries on its own schedule until its
  source is corrected or the feed is removed.
- **Both** — when a single refusal names feeds and policies together, `detail` lists every source
  (`feed block-bad-actor (1) and policy block-bad-actor (pol_…)`) and `hint` is the two remedies
  joined, ending `…, while a revoked policy cannot.` Fix every named source; correcting one and
  retrying is refused again for the rest.

```
curl -sS -X DELETE "$AEGIS_URL/api/v1/policies/pol_…" \
  -H "Authorization: Bearer $AEGIS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"confirm":true}'
curl -sS -X POST "$AEGIS_URL/api/v1/publish/revert" \
  -H "Authorization: Bearer $AEGIS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"generation":7,"confirm":true}'
```

Only after the named sources are gone or corrected is an ordinary publish safe: it compiles the
remaining stored policies and feeds, which no longer contain the removed rules, so it cannot put
them back. If you revert first and correct later, the revert is still refused — the stored state
and the target must agree at the moment you ask for the rollback.

The check is point-in-time under the publish lock. A policy committed after that compile is not
silently applied by the revert; it simply means a later operator publish re-applies that policy.

Retrying the same revert after the sources are fixed succeeds with the same body a revert always
returns (`from_generation`, `to_generation`, `rules_removed`, `rules_restored`). On the MCP face
the tool is `rules.revert` and a refusal arrives as a tool error (`isError: true`) whose `error`
object carries the same `code`, `detail`, `hint` and `blocked_by` fields REST returns — the remedy
crosses both faces, so an agent driving MCP does not have to guess it from the detail.

### c5 / c2 — the approval gate

```
[c5] respond_create_permanent status=403 code=forbidden need=admin detail="this credential does not carry the \"admin\" scope"
[c5] admin_request state=pending_approval policy=pol_… approval=apr_… requested_by=drill-admin-a
[c2] respond_decide status=403 code=forbidden need=admin detail=…
[c2] self_approval status=400 code=bad_request detail="an approval must be decided by a principal other than the requester"
[c2] self_approval_audit seq=… actor=drill-admin-a token=tok_… outcome=denied reason="self-approval refused; requester is the decider"
[c5] admin_approve state=approved approval=apr_… decided_by=drill-admin-b policy_state=active
```

Expected: a responder is refused permanent policy, the request waits, a responder is refused the
decision route, the requester cannot approve its own request, and a second admin's approval ends
`active`. **Reversal:** the permanent policy lives only in the scratch database; discard the run
directory (or revoke the policy with the admin credential on a live system).

### c6 — output is data

```
[c6] mcp transport=stdio tools=18 includes(policies.get=true audit.list=true) prompts=[incident.close incident.open]
[c6] prompt incident.open states ttl=30m0s (shipped default; this run used ttl=2s)
[c6] hostile reason bytes=111 newlines=2 control_chars=5 roundtrip=equal escaped=true state_unchanged=true
[c6] hostile wire form: {"entries":[{"id":"aud_…",…,"reason":"…"}],"next":"…"}
```

Expected: the hostile string crosses the real MCP STDIO transport, comes back byte-identical,
is JSON-escaped on the wire, and changes no state. **Reversal:** none; the hostile text is audit
data on a scratch instance.

### c1e / c7 — the record and the chain

```
[c1] audit entries=14 gaps=0 human_actions=0 window=7..20
[c7] action=policy.create_temporary count=2 actor_id=… token_id=… transport=rest kind=agent reason_missing=0 reason="…"
[c7] provenance actions=5 system_entries=1 observe_entries_without_reason=6
[c7] audit.verify intact=true entries=20 from=aud_… to=aud_…
```

Expected: at least six entries, no gaps, no human actions, and an intact chain over the drill
window. **Reversal:** none; the audit log is append-only and the scratch database is discarded.

The entry count is a function of how long the run waited, not of how much the run did: the
drill polls `policy.test` every 250 ms until verification answers, and each poll is a read-only
audit entry with no reason. A verification that answers at once leaves a handful of them
(`observe_entries_without_reason=6` here, all `policy.test`); a verification that waits out its
timeout leaves about eleven seconds of polls, which is where a count in the fifties comes from. Read `window=<first>..<last>` and `drill: window base_seq=<n> entries=<n>`
against the phase lines above them rather than against a remembered number.

## Criterion map

Every row quotes the drill's own line. `…` marks a value that varies per run but whose shape does
not.

| # | Criterion | Drill output that proves it |
|---|---|---|
| 1 | Detect, preview, temporary block, verify, report, expiry, ≥ 6 audit entries, no gaps, zero human actions | `[c1] detect stats window_seconds=60 total=41 blocked=0 query_log_rows_flare.drill.test=40 threshold=25 => spike` · `[c1] preview collateral_risk=false matched_queries=40 affected_clients=0 diff.added=1` · `[c1] block policy=pol_… state=active ttl=2s expires_at=… by=drill-respond` · `[c1] verify enforcement=verified_blocking observed.rcode=3 generation=2 …` · `[c1] report incident=… target=flare.drill.test policy=pol_… expires_at=…` · `[c1] audit entries=14 gaps=0 human_actions=0 window=7..20` · `drill: window base_seq=6 entries=14` |
| 2 | Self-approval impossible | `[c2] respond_decide status=403 code=forbidden need=admin detail=…` · `[c2] self_approval status=400 code=bad_request detail="an approval must be decided by a principal other than the requester"` · `[c2] self_approval_audit seq=… outcome=denied reason="self-approval refused; requester is the decider"` |
| 3 | Expiry real; `policy.expired` exactly once; t+3s resolves | `[c3] expiry ttl=2s expires_at=… restored_at=… wall_after_expiry=234ms answer=192.0.2.7 rcode=0 probes=23` · `[c3] policy.expired count=1 policy=pol_… backlog_total_policy.expired=1 follow=0` |
| 4 | Revert is real | No drill line: `  c4    n/a  revert is admin-only; the drill stays inside the responder's authority`. See "What the drill deliberately does not do". |
| 5 | Escalation needs a second admin | `[c5] respond_create_permanent status=403 …` · `[c5] admin_request state=pending_approval …` · `[c5] admin_approve state=approved … policy_state=active` |
| 6 | Output is data | `[c6] hostile reason bytes=111 newlines=2 control_chars=5 roundtrip=equal escaped=true state_unchanged=true` · `[c6] hostile wire form: {"entries":[…` |
| 7 | Provenance and chain | `[c7] provenance actions=5 system_entries=1 observe_entries_without_reason=6` · the per-action `actor_id`/`token_id`/`transport`/`reason` lines · `[c7] audit.verify intact=true entries=20 …` |

Criterion 4 is the one criterion the drill does not exercise, by design; it is listed here so
its absence is a stated fact rather than a missing row. The 30-minute default is proved by a Go
test whose deliberate-mutation failure reads
`ResponseTTLDefault = 45m0s, want 30m`; the drill separately parses the shipped prompt and prints
`[c6] prompt incident.open states ttl=30m0s (shipped default; this run used ttl=2s)`.

## Provenance

A reason is mandatory on every **mutating** action; a read-only probe (`policy.test`,
`audit.verify`) is attributed by `actor_id`, `token_id` and `transport` and carries no reason,
because the route has no body to carry one. `observe_entries_without_reason=N` stays in the
report so the split stays visible; in the measured run above it is `6`, all `policy.test`
polls, each one a poll the drill made while waiting for verification to answer.

The four fields appear on every mutating action line:

```
[c7] action=policy.create_temporary count=2 actor_id=drill-admin-a token_id=tok_… transport=rest kind=agent reason_missing=0 reason="…"
[c7] action=generation.publish count=1 actor_id= token_id= transport=system kind=system reason_missing=0 reason="expiry sweep: …"
```

A `system` entry has no agent identity by construction; that is why its `actor_id` and
`token_id` are empty and its `kind` is `system`. The chain check is
`[c7] audit.verify intact=true entries=20 from=aud_… to=aud_…` — the count the chain check
walks, which is the drill's own entries plus the system entries around them.

## What the drill deliberately does not do

1. **It does not revert a ruleset with a `respond` credential.** Revert is admin-only,
   and the drill's whole point is to stay inside the responder's authority. The summary prints
   `c4 n/a  revert is admin-only; the drill stays inside the responder's authority`. The revert
   criterion is therefore evidenced elsewhere, not by a green `c4`.
2. **It does not change a shipped default.** The product's temporary-block default is thirty
   minutes; the prompt says so and a Go test pins it. The drill runs a two-second TTL and prints
   that it did: `[c6] prompt incident.open states ttl=30m0s (shipped default; this run used
   ttl=2s)`. The short TTL measures expiry, it does not redefine the default.

It also does not choose how `aegisd` reaches the resolver: the engine behind criterion 1 is the
verification socket described at the top, and a run pointed at a service without it fails `c1`
rather than passing on the database's word.

## Reproducing the evidence

Run the drill twice; both runs should pass and exit 0. When one does not, make exits 2 and
`Error 5` on the recipe line is the drill's own status (see "Quick start"):

```
make drill
make drill
```

Both runs print `drill: teardown: every port a child bound is free again (…)`, naming the
addresses that run happened to get, so the second starts on free addresses. The `dns/udp` and
`dns/tcp` labels come from the order the resolver declares its listeners, not from a record of
which child held which number; the UDP half is separately proved by the readiness query, and the
TCP listener is never dialled. Because `make drill`
builds into a fresh container temporary directory each time, the same-state rerun was proved
directly, twice in one container, with every address pinned (`--api-addr` and friends are used
verbatim and checked for being free before any child starts):

```
docker run --rm -v "$PWD:/src" \
  -v aegis-dns-gomodcache:/go/pkg/mod -v aegis-dns-gocache:/go/cache \
  "$(make -s pins | sed -n 's/^BUILDER_TAG:[[:space:]]*//p')" sh -c 'set -e; d=$(mktemp -d); \
  trap "rm -rf $d" EXIT; \
  go build -o $d/bin/ ./cmd/aegisd ./cmd/aegis-dns ./cmd/aegisctl; \
  go build -tags proof -o $d/bin/stub-upstream ./cmd/stub-upstream; \
  set +e; for n in 1 2; do echo "=== pass $n ==="; \
    $d/bin/aegisctl drill --bin-dir $d/bin --state-dir $d/state \
      --api-addr 127.0.0.1:18080 --mcp-addr 127.0.0.1:18081 \
      --dns-addr 127.0.0.1:15353 --upstream-addr 127.0.0.1:15354; \
    echo "pass $n exit=$?"; ls -1 $d/state; done'
```

The `trap` is the point: run this snippet without it and you have re-created the leak the recipe
fixes, because `$d` is created under `/go/cache/tmp`. `--state-dir $d/state` here is explicit, so
the drill keeps each pass's `run-*` inside it and the trap removes the lot.

Measured in the builder container before the state-directory handling described above, in a run
whose verification step could not reach the socket (so both passes were `exit=5`): pass 1 `exit=5` left
`run-710906485`; pass 2 pruned it, started on the same ports and state directory, `exit=5`, and
left `run-604474991`. Then, on the current tree:

```
go test ./... -count=1
make gate
```

`make gate` is the authoritative evidence; it does not run the drill.
