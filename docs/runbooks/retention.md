# Retention and the audit chain — operator runbook

This runbook is for the operator who decides how long the deployment keeps what it records, and
for the reader who wants to know why pruning the audit log does not destroy the evidence in it.
It describes the three windows, what an absent one means, what a prune does to each table, and the
one request that shows what the deployment is actually doing.

Three facts hold the design together, and every section below is one of them:

- **A window is a promise, and an absent window is a promise too.** Recorded queries have a
  window by default; the audit log does not, because pruning the record of who changed what is a
  decision an operator makes. Findings always have a window, because a finding names a client, and
  a store that names clients does not keep them for ever.
- **A prune is bounded.** One pass removes at most one batch from one table, in one short
  transaction, and says whether that batch was full. A table with a month of backlog drains over
  several passes instead of holding the store for one long delete.
- **A pruned audit chain still verifies, and a truncated one does not.** The difference is a
  durable anchor that records where the chain now begins.

## The settings

The management plane is `aegisd`, and it takes these from flags with an environment form for each:

| flag | environment | default | meaning |
| --- | --- | --- | --- |
| `-retention-query-window` | `AEGIS_RETENTION_QUERY_WINDOW` | `720h` (30 days) | a recorded query older than this is removed |
| `-retention-audit-window` | `AEGIS_RETENTION_AUDIT_WINDOW` | `0` | how long an audit entry is kept; **`0` never prunes** |
| `-detection-finding-window` | `AEGIS_DETECTION_FINDING_WINDOW` | `720h` (30 days) | how long a **closed** finding is kept, counted from when it closed |
| `-retention-interval` | `AEGIS_RETENTION_INTERVAL` | `5m` | how often a pass runs, and so the rate a backlog drains at |
| `-retention-batch` | `AEGIS_RETENTION_BATCH` | `1000` | the most rows one pass removes from one table |

They are `aegisd` settings rather than resolver settings, because `aegisd` is the process that
prunes: the resolver neither records nor deletes, and a setting it cannot act on is a setting
that quietly does nothing.

A window is measured back from the moment the pass runs: a row stamped older than `now - window`
is due. The boundary is half-open on the old side — a row stamped exactly at the cutoff stays —
and every pass reports the oldest row it kept, so the boundary that was applied is visible rather
than inferred.

The audit window may be **longer** than the query window; that is the usual shape, because the
audit log records the queries and is meant to outlive them. It may not be **shorter**: start-up
refuses an audit window below the query window, naming the flag, because keeping the record of a
query for less time than the query itself leaves the record pointing at rows that are already
gone.

All four are validated at start-up, before the store is opened and before the first pass. A
malformed environment value is refused with the variable named, not silently replaced by the
default: a deployment that meant to keep the audit log for a year must not start on the default
and prune it.

## What an absent audit window means

`-retention-audit-window 0` — the default, and the state of a deployment that sets nothing —
means the audit log is **never pruned**. Nothing else in the deployment deletes from it.

The deployment says so rather than leaving it to be inferred: at start-up it publishes one event

    retention.disabled {"target":"audit_log","reason":"no audit window is configured: the audit log is retained and never pruned"}

once, not once per pass. That is deliberate. A per-tick event for a fact that never changes would
push the events that do change out of the retrieval window, and an operator reading "the audit
log has no window" every five minutes learns to ignore the event stream.

## What a prune does

Each pass runs per table and reports itself in four numbers: the rows removed, the oldest row
retained, whether the pass hit its batch limit, and how long the transaction took.

**The query log** loses its oldest rows past the cutoff, up to the batch size, oldest first. Rows
inside the window are untouched, and so are rows at it.

**The findings table** loses closed findings past the cutoff, counted from when each one closed —
not from when it was first seen, because a finding's life is the incident it names, and the
incident ends when the finding closes. A closed finding is immutable history, so there is no
reordering to respect: the pass removes the oldest due rows, up to the batch size. Open and
acknowledged findings are never due, whatever the window: the window decides when a record of a
finished incident may go, not when an operator's unread triage queue may go. Unlike the audit
window there is no zero that turns this prune off — a finding names a client, and a store that
names clients does not keep them for ever by default. The window's default equals the query
window, because a finding summarises query-log behaviour and is kept for the month the queries
it summarises are kept.

**The audit log** can only lose a **prefix**. The log is a hash chain — each row commits to the
previous row's hash — and its order is the entry sequence, so removing a row from the middle
leaves a gap no record can describe. The pass therefore removes the oldest contiguous run that is
due and stops at the first entry that is not. An entry inside the window whose timestamp is older
than its neighbours holds the prefix at itself until it too is due; that is the correct answer for
a chain, and it is why an out-of-order timestamp delays a prune rather than tearing the chain.

### Why the chain still verifies

Deleting the oldest entries leaves a first surviving row whose `prev_hash` names a row that no
longer exists. The naive ways to make that verify are both wrong:

- Verify from the empty hash and every pruned chain reports as broken, so the check punishes the
  operator for using the feature.
- Take the first surviving row's own `prev_hash` as the start and **every** truncated chain
  reports as intact, including one whose rows were deleted by hand with nothing recording it.
  That is a check that cannot fail, which is the same as no check.

So a prune writes a **durable anchor** in the same transaction as the deletion: the last removed
entry's sequence and hash, the cutoff applied, when the pass ran, and how many rows it removed.
The anchor is itself part of a chain — each anchor commits to the anchor before it and to the
entry it names — and the verifier requires the first surviving entry's `prev_hash` to equal the
newest anchor's entry hash.

That gives the chain two properties worth stating plainly:

- **It cannot be laundered by editing an anchor.** An anchor's digest covers its sequence, the
  entry hash it names, the cutoff that was applied, when the pass ran and how many rows it
  removed, plus the digest of the anchor before it — in a fixed order, so changing any of them
  fails the anchor chain at that anchor's own sequence, reported as `anchor:<seq>`. Its stored
  predecessor field is compared against the previous anchor's digest before the anchor's own
  digest is recomputed, so pointing it at a different anchor fails at that sequence too.
  Rewriting the newest anchor to name a different row makes it
  disagree with the first surviving entry, and that is reported at that entry.
- **It cannot be rolled back by deleting the newest anchor.** Removing the newest anchor makes the
  one before it the start; the first surviving entry then names a hash no surviving anchor
  carries, and the check fails at that entry. Deleting every anchor is the same case with an empty
  anchor set: as long as entries survive, the chain must then begin at genesis, which a pruned
  chain does not.

The boundary of that second claim is an **empty** chain. A log whose every row was pruned, and
whose anchors were then deleted, holds nothing left to compare: an empty `audit_log` with no
anchors verifies as `intact: true` with `start.kind: "genesis"`, which is exactly what a log that
has never been used reports. That is inherent rather than a gap in the check — a fresh log has to
verify, and an empty table is a fresh log to anything that reads only the tables. The anchor's
protection therefore applies to a chain that still has surviving rows: it is those rows' link back
past the prune that the anchor makes checkable. An operator who needs the history of a chain that
was emptied and then stripped of its anchors needs the copy taken before the window, not the
verifier.

An anchor is not a signature, and it is worth being exact about what it does not cover. An
attacker who can rewrite the whole database can recompute the entries and the anchors together,
exactly as they can recompute an unpruned chain — this is a tamper-evident log, not an uneditable
one. Nor does any of it cover the tail: deleting the newest entries leaves a shorter chain that
still verifies, because nothing after the last row commits to it. Both are properties of a hash
chain and are stated here rather than papered over.

A prune is atomic with its anchor: an interrupted pass does not leave a half-deleted chain. The
deletion, the anchor and the record of the pass are one transaction, so a store that cannot write
the anchor also cannot remove the entries it would have orphaned.

## Reading the state

The status read carries the retention section, so it is one request to see the policy in effect,
the oldest row each table still keeps, how many anchors the chain carries, and the last pass's
outcome per table:

    curl -s -H "Authorization: Bearer $TOKEN" \
      "http://${AEGIS_HOST:-127.0.0.1}:${AEGIS_API_PORT:-8080}/api/v1/status" \
      | jq .retention

    {
      "policy": {
        "query_window": 2592000000000000,
        "audit_window": 0,
        "sweep_interval": 300000000000,
        "batch_size": 1000,
        "audit_pruned": false
      },
      "query_oldest_at": "2026-11-08T09:14:00.123456Z",
      "audit_oldest_at": "2026-02-01T00:00:00.000001Z",
      "findings_oldest_at": "2026-11-20T18:02:00.000000Z",
      "audit_anchors": 0,
      "last_prune": [
        {"target":"query_log","cutoff":"…","pruned_at":"…","rows_deleted":1000,
         "oldest_retained_at":"…","more":true,"duration_ms":7,"outcome":"pruned"},
        {"target":"findings","cutoff":"…","pruned_at":"…","rows_deleted":0,
         "oldest_retained_at":"…","more":false,"duration_ms":2,"outcome":"pruned"}
      ]
    }

The `policy` durations are nanoseconds on the wire, as every duration in this API's policy objects
is. `duration_ms` is the exception and is named for its unit, because a prune pass is measured in
milliseconds; the query API's `elapsed_us` names its unit the same way. The one duration an
operator supplies rather than reads is a policy's `ttl`, and that is written as a duration string
(`"1h"`), not a count of anything.
`audit_pruned` says in a word which of the two meanings `audit_window: 0` carries, so a reader who
does not know the sentinel does not have to. `last_prune` holds at most one row per table — the most recent pass —
and `duration_ms` is the pass's own transaction time, the same number its `retention.pruned` event
carried.

`more` has one meaning for both tables: **the pass removed exactly its batch**, so a caller
should run another pass. It is worth being explicit about what it is not. It is not "rows remain
past the cutoff": on the audit log a due entry sitting behind a retained one is blocked by the
prefix rule, so rows can stay past the cutoff and asking again removes nothing while the retained
row stays — even though the pass that could not reach them may well report `more: true`, because
it filled its batch on the way. It is also not "there is definitely more to delete": a pass that removes
exactly its batch reports `more: true` even when it was the pass that emptied the table, because
the honest signal there is "the batch was full", not "look again and find nothing". The cost of
that answer is one bounded no-op pass; the alternative is a caller that has to count rows to know
whether it is done. Asking again on either answer is harmless: a pass with nothing to remove
deletes nothing and records nothing.

The chain itself is checked by the route it always was:

    curl -s -H "Authorization: Bearer $TOKEN" \
      "http://${AEGIS_HOST:-127.0.0.1}:${AEGIS_API_PORT:-8080}/api/v1/audit/verify" | jq

    {
      "from": "aud_…",
      "to": "aud_…",
      "entries": 128,
      "intact": true,
      "checked_at": "2026-12-08T12:00:03Z",
      "start": {"kind": "anchor", "seq": 512, "hash": "…",
                "pruned_at": "2026-12-08T11:55:00Z", "rows": 1000, "anchors": 1}
    }

`start.kind` answers "which chain did this check verify": `genesis` for a log that has never been
pruned, `anchor` for one that begins after a prune, with the anchor's sequence, entry hash and the
pass that wrote it, and `range` for a bounded check — a verify with `?from=<id>` — which reads only
the rows from that id onward and so makes no claim about the chain's head. A `range` start carries
no anchor identity — no `seq`, `hash` or `rows` — and says only that the rows it read agree with
each other; the link into the row
before the range is taken as given, because that row was not read. `"intact": true` with
`"kind": "anchor"` says the surviving rows are intact and that everything before the anchor is gone
by policy; it does not say those rows were never there.

A break is reported at a locatable place: an entry id for a broken entry link, `anchor:<seq>` for a
broken anchor link. A chain whose prefix was removed without an anchor fails at its first
surviving entry, because it does not start at genesis and has nothing naming its predecessor. With
no surviving entry there is nothing to fail — see the empty-chain boundary above.

## One runnable example, against the shipped stack

The windows below are minutes rather than days so the demonstration finishes inside a coffee
break. This is the shipped compose deployment; the only thing added is a retention setting.

    # 1. bring the stack up and mint the admin credential
    make bootstrap TOKEN_FILE=./admin.json
    export TOKEN="$(jq -r .token ./admin.json)"

    # 2. what the unconfigured deployment says it is doing
    curl -s -H "Authorization: Bearer $TOKEN" \
      "http://${AEGIS_HOST:-127.0.0.1}:${AEGIS_API_PORT:-8080}/api/v1/status" \
      | jq '.retention.policy'

Expected: `"query_window": 2592000000000000` (30 days), `"audit_window": 0`, and
`"audit_pruned": false`. The audit log is kept, and the deployment says so.

    # 3. keep both tables for one minute and let passes run every 15 seconds
    docker compose down
    AEGIS_RETENTION_QUERY_WINDOW=1m \
    AEGIS_RETENTION_AUDIT_WINDOW=1m \
    AEGIS_RETENTION_INTERVAL=15s \
      docker compose up -d

    # 4. wait past the window, then read what the passes did
    sleep 90
    curl -s -H "Authorization: Bearer $TOKEN" \
      "http://${AEGIS_HOST:-127.0.0.1}:${AEGIS_API_PORT:-8080}/api/v1/status" \
      | jq '.retention.audit_anchors, .retention.last_prune'

    # 5. the chain, and the start it was verified against
    curl -s -H "Authorization: Bearer $TOKEN" \
      "http://${AEGIS_HOST:-127.0.0.1}:${AEGIS_API_PORT:-8080}/api/v1/audit/verify" \
      | jq '{intact, entries, start}'

Expected once the entries minted at bootstrap are older than a minute: `audit_anchors` is at
least 1, `last_prune` carries an `audit_log` row with `"outcome": "pruned"` and a positive
`rows_deleted`, and the verify call reports `"intact": true` with `"kind": "anchor"` and the
anchor's `seq`. A run against a freshly bootstrapped stack looks like this:

    {"target":"audit_log","cutoff":"…","pruned_at":"…","rows_deleted":1,"more":false,
     "duration_ms":0,"outcome":"pruned"}

    {"intact":true,"entries":0,
     "start":{"kind":"anchor","seq":1,"hash":"…","pruned_at":"…","rows":1,"anchors":1}}

`entries: 0` is honest rather than alarming: the deployment had one audit entry and the pass
removed it, so the surviving chain is empty and the check says which anchor it starts from. Any
operation afterwards appends past the anchor — create a policy, or issue a token — and the next
verify reports one entry that still begins at `"kind": "anchor"` with the same `seq`.

`sleep 90` is what separates "the plumbing runs" from "a prune happened": a stack that has just
bootstrapped has entries seconds old. The counts are a demonstration, not a capacity figure.

Both windows are set in that step on purpose. `AEGIS_RETENTION_AUDIT_WINDOW=1m` alone is refused
at start-up — an audit window below the 30-day query default — and the container's log carries
the reason:

    aegisd: retention: the audit window 1m0s must be at least the query window 720h0m0s (-retention-audit-window): the audit log records the queries whose retention it outlives

**Reversal:** `docker compose down` stops the passes, and the next start without the variables
returns to the shipped windows. Rows a prune already removed are gone — a window is a deletion,
not a filter — so take a copy of the database before lowering a window on a deployment whose
history matters.

## When a pass reports a failure

`last_prune` records a pass that failed with `"outcome": "failed"`, zero deletions and the reason
in `detail`, and the same failure goes onto the event stream as

    retention.prune_failed {"target":"audit_log","cutoff":"…","error":"…"}

The two tables are independent: a failed audit pass does not stop the query pass, and the report
carries both. A failed pass deletes nothing — the deletion and its anchor are one transaction —
so a store that cannot write the anchor also cannot remove the entries it would have orphaned.
That is the property to check first when a pass keeps failing: the store is not writable, and the
reason is in the event, not in the table.

## Restoring into a clean instance

A backup is one file and it is smaller than the deployment it came from: it holds the policies, the
credentials, the audit chain, the feed definitions and the recorded queries, and it holds nothing
else. The published generation is a set of files in the snapshot directory, and the token pepper is
a flag. A restore that forgets either produces an instance that starts, answers, and answers
*wrongly*, so the procedure below carries all three and then checks the answers.

What follows was measured with the published management and resolver images of the same release:
`ghcr.io/nextgridit-team/aegis-dns-management@sha256:46902920ff530546f3af825ac81a1969ae4d02e3b4afc5cce5b77f1483e08af2`
and `ghcr.io/nextgridit-team/aegis-dns-resolver@sha256:3e8e83324a32f443280684222e6e7736f32ea62a28b661a259407fb150cb792f`
(the images tagged `sha-9572872800afeb4d42049276e721fe0d9d36893f`). The copy and the restore were run
by that image's own `aegisctl`, and the daemon was that image, started with `--user "$(id -u):$(id -g)"`
over a mounted state directory.

### Take the copy

`store backup` uses `VACUUM INTO`, so it runs against the live database without stopping
`aegisd`, and the copy it writes is consistent as of the moment it ran. The build in this tree
creates the copy `0600` regardless of the process umask: it carries every credential digest and the
whole audit chain. The published image used for the rehearsal below predates that change and wrote
the copy `0644`, so check the mode on a release before you rely on it.

    aegisctl store backup --db /var/lib/aegis/aegis.db --to /srv/backup/aegis-2026-12-09.db

    {"db":"/var/lib/aegis/aegis.db","backup":"/srv/backup/aegis-2026-12-09.db","bytes":180224}

Check the copy before you need it. The verdict is the answer and the exit status follows it, so
`store check && store restore` stops at the check when the copy is bad:

    $ aegisctl store check --db /srv/backup/aegis-2026-12-09.db
    {"db":"/srv/backup/aegis-2026-12-09.db","integrity":"ok","tokens":3,"policies":3,"queries":0,"audit":9}

`integrity` is SQLite's own `PRAGMA integrity_check`, not a row count: `"ok"` means every page and
index in the copy agrees with the schema. `tokens`, `policies`, `queries` and `audit` are the counts
a reader can compare against the deployment the copy came from. The copy in the rehearsal came from
a store that had been upgraded from schema 8 to 9, and it carried three credentials, three policies
and a nine-entry audit chain.

### Put it back

The target is a directory that holds nothing. `store restore` writes the database through a
temporary file and a rename, and it creates the file `0600`; the directory should be `0700` and
owned by the user `aegisd` runs as.

    install -d -m 0700 /var/lib/aegis-new /var/lib/aegis-new/snap
    aegisctl store restore --db /var/lib/aegis-new/aegis.db \
      --from /srv/backup/aegis-2026-12-09.db

    {"db":"/var/lib/aegis-new/aegis.db","integrity":"ok","tokens":3,"policies":3,"queries":0,"audit":9}

    $ ls -l /var/lib/aegis-new
    -rw------- 1 aegis aegis 180224 Dec  9 02:24 aegis.db
    drwx------ 2 aegis aegis   4096 Dec  9 02:24 snap

Then carry the generation, which is not in the store:

    cp -a /var/lib/aegis/snap/. /var/lib/aegis-new/snap/
    ls /var/lib/aegis-new/snap
    snapshot-00000000000000000001.json        snapshot-00000000000000000001.sources.json
    snapshot-00000000000000000002.json        snapshot-00000000000000000002.sources.json
    snapshot-00000000000000000003.json        snapshot-00000000000000000003.sources.json

Start the new instance with the same `-token-pepper` as the old one. Credentials are stored as
peppered digests, so a different pepper authenticates nothing and every request answers `401` —
the tokens are in the copy, the secret that makes them valid is a flag.

    aegisd -addr 127.0.0.1:8080 -db /var/lib/aegis-new/aegis.db \
      -snapshot-dir /var/lib/aegis-new/snap -token-pepper '…' -resolver-config /etc/aegis/resolver.json

### What proves the restore worked

Six checks, each one a fact the new instance answers about the old one. They were run against a
real source instance (three credentials, three policies, a nine-entry audit chain, a published
generation of three rules) and the output below is from that run, abridged where a body is long.

**1. The credentials issued before the copy still work.** A credential minted on the source before
the copy, used against the new instance:

    GET /api/v1/policies with the source-issued admin token -> HTTP 200
    GET /api/v1/status  with the source-issued admin token -> HTTP 200
    GET /api/v1/policies with no token                       -> HTTP 401

**2. The audit chain verifies, over the same entries and to the same head.** Compare `from`, `to`
and `entries` with what the source reported; they must be identical, because a restore copies the
chain rather than rebuilding it:

    {"from":"aud_206e9647902a7a83247bc4fe21cb42b9","to":"aud_396618dd46593c7418ded3c052783042",
     "entries":9,"intact":true,"checked_at":"2026-12-09T07:40:20Z",
     "start":{"kind":"genesis","anchors":0}}

**3. The policy list is byte-identical.** `GET /api/v1/policies?limit=100` on both instances,
compared with `cmp`: `byte-identical (1670 bytes)`. The ordering and the JSON encoding are the same
because it is the same rows read by the same code.

**4. The published generation is the same one.** Read `generation`, `rules` and `content_hash` from
`GET /api/v1/publish` on both. With the snapshot directory carried over:
`{"generation":3,"rules":3,"content_hash":"6f8df44e…"}` on both. Without it the new instance reports
generation 0 and no rules, and it will serve every name — step 5's first line is what that looks like.

**5. The same names get the same answers, over both transports.**

    blocked.synthetic.test        udp NXDOMAIN            tcp NXDOMAIN
    phish.synthetic.test          udp NXDOMAIN            tcp NXDOMAIN
    after.synthetic.test          udp NXDOMAIN            tcp NXDOMAIN
    control.synthetic.test        udp NOERROR 192.0.2.7   tcp NOERROR 192.0.2.7

Before the snapshot directory was copied in, the same instance answered `NOERROR 192.0.2.7` for
`blocked.synthetic.test` over both transports: a restored store with an empty snapshot directory has
no rules, and a resolver that forwards everything looks healthy from the outside. That is the
failure this procedure is written to make visible.

**6. Retention resumes.** A window set on the new instance prunes the entries it inherited and
writes a fresh anchor; `status.retention` and a verify afterwards report it:

    {"policy":{"query_window":10000000000,"audit_window":10000000000,"sweep_interval":3000000000,
               "batch_size":1000,"audit_pruned":true},
     "audit_oldest_at":"2026-12-09T07:40:38.133681564Z","audit_anchors":1,
     "last_prune":[{"target":"audit_log","cutoff":"2026-12-09T07:40:38.133681564Z",
                    "pruned_at":"2026-12-09T07:40:48.133947Z","rows_deleted":9,
                    "oldest_retained_at":"2026-12-09T07:40:38.133681564Z","more":false,
                    "duration_ms":0,"outcome":"pruned"}]}

    {"from":"aud_882c76f2c77c26712c356b53bf9fd592","to":"aud_882c76f2c77c26712c356b53bf9fd592",
     "entries":1,"intact":true,"checked_at":"2026-12-09T07:40:48Z",
     "start":{"kind":"anchor","seq":9,"hash":"8f270c58…","pruned_at":"2026-12-09T07:40:48Z",
              "rows":9,"anchors":1}}

`entries: 1` is the token minted after the restore; everything before it is behind the anchor. The
clean instance read only its own directory: the source store was stopped before it started, and the
source directory was never opened by the new instance.

### What a restore does not carry

- **The snapshot directory.** The generation files, and therefore the rules the resolver loads. A
  deployment whose snapshot directory is not copied serves whatever its empty directory
  compiles: nothing.
- **Anything that is a flag rather than a row.** The token pepper, both retention windows, the
  interval and the batch size, the approval TTL, the resolver config and the listen addresses. The
  copy is the store; start-up is the deployment.
- **The build.** A copy from a newer schema is refused by a build that carries the check — see the
  next section — and a copy restored into a different release will be migrated forward on its first
  start.
- **What was already pruned.** A window is a deletion. The copy contains the rows the source had
  when `VACUUM INTO` ran, and nothing that a previous pass removed.

### When the copy is bad

`store check` reports a verdict and exits `5` when it is not `"ok"`. A copy that cannot be opened at
all is refused with the SQLite reason, naming the file:

    aegisctl store check --db /srv/backup/truncated.db
    {"code":"store_failed","detail":"storage: ping /srv/backup/truncated.db: database disk image is malformed (11)","ok":false}
    aegisctl: storage: ping /srv/backup/truncated.db: database disk image is malformed (11)
    exit=5

A copy whose pages are damaged but which SQLite still opens gets a verdict and the exit status:

    {"db":"/srv/backup/torn.db","integrity":"*** in database main ***\nTree 6 page 6: btreeInitPage() returns error code 11\nTree 5 page 5 cell 0: Extends off end of page","tokens":3,"policies":2,"queries":0,"audit":9}
    aegisctl: store check: /srv/backup/torn.db is not a usable store: *** in database main *** …
    exit=5

A file SQLite cannot open at all is refused one step earlier, and that message names the layer
twice, because the restore wraps the store's own error:

    aegisctl store restore --db /var/lib/aegis/aegis.db --from /srv/backup/garbage.db
    aegisctl: storage: restore: storage: ping /srv/backup/garbage.db: file is not a database (26)
    exit=5

`store restore` runs the same check before it touches anything, and a refusal leaves the target
exactly as it was — same bytes, same size, same mtime, no `.restore` file beside it:

    aegisctl store restore --db /var/lib/aegis/aegis.db --from /srv/backup/torn.db
    {"code":"store_failed","detail":"storage: restore: /srv/backup/torn.db failed its integrity check: *** in database main *** …","ok":false}
    exit=5

    $ sha256sum /var/lib/aegis/aegis.db   # before and after
    00460089c6030100eb05842161bcb6ccf430149a6cf51ec4a71457862834accc
    bytes unchanged

An empty file is refused too, with the reason that separates it from a damaged one — it opens, and
then has no tables: `storage: count tokens: SQL logic error: no such table: tokens (1)`.

## Upgrading from an earlier release

An upgrade here is: stop the old management plane, start the new one against the same database and
the same snapshot directory. The new build migrates the schema on start, before it serves anything,
and migration is forward-only — there is no down path, and the rollback is the copy you took before
you started.

What follows was measured with two published releases, on both planes:

| plane | old release | new release |
| --- | --- | --- |
| management | `sha-fc4352f8514956e5f95c0d07f8951646c1c9cad0` = `@sha256:0a1650f15eee24924afa4b769fc0aba98dae23985647597a549dd522d7c4d08d` | `sha-9572872800afeb4d42049276e721fe0d9d36893f` = `@sha256:46902920ff530546f3af825ac81a1969ae4d02e3b4afc5cce5b77f1483e08af2` |
| resolver | `sha-fc4352f8514956e5f95c0d07f8951646c1c9cad0` = `@sha256:55dd7217f709532764a769f33db1f070512f7a4991a33d3e9966fff2f38c1ecf` | `sha-9572872800afeb4d42049276e721fe0d9d36893f` = `@sha256:3e8e83324a32f443280684222e6e7736f32ea62a28b661a259407fb150cb792f` |

The old management image is schema head 8; the new one is head 9, which adds the retention tables.
That is the only schema step in this rehearsal. The store was written by the old release, opened
unchanged by the new one, and no other release was involved.

The images run as an unprivileged user, so a mounted state directory has to be writable by it. The
rehearsal ran each container with `--user "$(id -u):$(id -g)"`, which is the same shape as a state
directory owned by the account the deployment runs as.

### Write the store with the old release

    docker run -d --name aegis-old --network host --user "$(id -u):$(id -g)" \
      -v /srv/upgrade:/state \
      ghcr.io/nextgridit-team/aegis-dns-management@sha256:0a1650f15eee24924afa4b769fc0aba98dae23985647597a549dd522d7c4d08d \
      -addr 127.0.0.1:8080 -db /state/aegis.db -snapshot-dir /state/snap \
      -token-pepper '…' -resolver-config "" -query-log-socket "" -verify-socket ""

Author real state — a policy approved by a second admin, a temporary policy carrying an
`incident_id`, a read credential, a publish — and record what the old release says about it:

    $ POST /api/v1/publish
    {"generation":2,"rules":2,"content_hash":"c8cbeb40d10a35e20d52b2882e09ef1070f9df7d2e91a5b4ef012d238e5fc89d","unchanged":true}
    $ GET /api/v1/audit/verify
    {"from":"aud_206e9647902a7a83247bc4fe21cb42b9","to":"aud_016a528e04ce77d4364d42fd5027bbdd","entries":7,"intact":true,"checked_at":"2026-12-09T07:39:45Z"}
    $ sqlite3 /srv/upgrade/aegis.db 'SELECT MAX(version_id) FROM goose_db_version'
    8

    blocked.synthetic.test  udp NXDOMAIN / tcp NXDOMAIN
    phish.synthetic.test    udp NXDOMAIN / tcp NXDOMAIN
    control.synthetic.test  udp NOERROR  / tcp NOERROR

The resolver plane was the old resolver image, started over the same snapshot directory with a
config that forwards an unblocked name to a local stub: the two `NXDOMAIN` names came from the
generation and the `NOERROR 192.0.2.7` name from the stub.

### Start the new release against the same store

Stop the old management plane only. The resolver can keep running: it reads the snapshot directory,
which the upgrade does not touch, and it answers from the generation it already has.

    docker stop aegis-old
    sqlite3 /srv/upgrade/aegis.db 'SELECT MAX(version_id) FROM goose_db_version'
    8

The new release logs each migration it applies and the version it reached, before it opens a
listener:

    {"msg":"OK   00009_retention.sql (25.13ms)"}
    {"msg":"goose: successfully migrated database to version: 9"}

Then, on the new instance:

    GET /api/v1/policies -> HTTP 200            # the read credential issued by the old release
    GET /api/v1/status   -> HTTP 200            # the admin credential issued by the old release
    GET /api/v1/policies -> HTTP 401            # no token

    {"from":"aud_206e9647902a7a83247bc4fe21cb42b9","to":"aud_016a528e04ce77d4364d42fd5027bbdd",
     "entries":7,"intact":true,"checked_at":"2026-12-09T07:39:47Z",
     "start":{"kind":"genesis","anchors":0}}

Same `from`, same `to`, `intact: true`: the migration added tables and did not rewrite the chain.
The policy list was byte-identical before and after (1118 bytes). The publish read has the same
field set in both releases — `engine`, `enforcement` and `enforcement_states` are there even on a
store with nothing published, `written_at` and `compiler` appear once a generation exists, and
`stale_feeds` appears in both only while an enabled feed is overdue. The new release adds exactly
one key, a `retention` object, and it is present even on an empty store. `unchanged` is not a field
of this read at all; it belongs to the publish call's own response, quoted above. The three facts
both releases report are unchanged:

    {"generation":2,"rules":2,"content_hash":"c8cbeb40…", …}

The new resolver image, over the same snapshot directory, gave the same answers as the old one:

    blocked.synthetic.test  udp NXDOMAIN / tcp NXDOMAIN
    phish.synthetic.test    udp NXDOMAIN / tcp NXDOMAIN
    control.synthetic.test  udp NOERROR 192.0.2.7 / tcp NOERROR 192.0.2.7

A policy authored on the new release moved the deployment forward and was enforced: publishing it
produced generation 3 with three rules, and the new resolver answered the new name while the names
written by the old release stayed blocked:

    {"generation":3,"rules":3,"content_hash":"6f8df44e…"}
    after.synthetic.test    udp NXDOMAIN / tcp NXDOMAIN      # written after the upgrade
    blocked.synthetic.test  udp NXDOMAIN / tcp NXDOMAIN      # written by the old release, still enforced
    control.synthetic.test  udp NOERROR 192.0.2.7 / tcp NOERROR 192.0.2.7

### A downgrade is not an upgrade, and nothing guards it

The reverse direction is not an upgrade. If a store's recorded schema version is higher than the build's head, a build
that carries the check refuses to start and names both numbers, before it opens a listener and before it writes
anything:

```
$ sqlite3 /srv/upgrade/aegis.db "SELECT MAX(version_id) FROM goose_db_version WHERE is_applied=1;"
10
$ docker run --rm --network host --user "$(id -u):$(id -g)" -v /srv/upgrade:/state \
    ghcr.io/nextgridit-team/aegis-dns-management@sha256:f7059e6045c00df1a14de435b49cb210e652c02d852c6a5fe25117cbd91417dd \
    -addr 127.0.0.1:8080 -db /state/aegis.db -snapshot-dir /state/snap \
    -token-pepper '…' -resolver-config "" -query-log-socket "" -verify-socket ""
aegisd: storage: migrate: the database is at schema version 10 and this build's head is 9; the store was written by a newer release — start that release, or restore a backup taken before the upgrade
exit=1
```

That check is in the newer binary, so it protects a forward step and does nothing for a downgrade. Measured against the
same store with recorded version 10, an earlier release starts on it and reports itself healthy:

```
$ docker run -d --network host --name aegis-old --user "$(id -u):$(id -g)" -v /srv/upgrade:/state \
    ghcr.io/nextgridit-team/aegis-dns-management@sha256:0a1650f15eee24924afa4b769fc0aba98dae23985647597a549dd522d7c4d08d \
    -addr 127.0.0.1:8080 -db /state/aegis.db -snapshot-dir /state/snap \
    -token-pepper '…' -resolver-config "" -query-log-socket "" -verify-socket ""
$ docker logs aegis-old 2>&1 | grep -o '"msg":"goose[^"]*"'
"msg":"goose: no migrations to run. current version: 10"
$ curl -s http://127.0.0.1:8080/readyz
{"status":"ready","checks":{"generation_loadable":"ok: generation 1","store_migrated":"ok: schema 10","token_issuable":"ok"}}
```

`schema 10` in that readiness check is the store's recorded version, not the build's head: the older build reports what
it finds and has nothing to compare it against, so `/readyz` is not a downgrade detector. The release the table above
calls the new one behaves the same way on a store at 10 if it predates the check — `"msg":"goose: no migrations to run.
current version: 10"`, then `aegisd serving`, then `/readyz` ready. Two things follow, and both matter when a rollback
looks tempting:

- **Starting the earlier build is not a rollback.** It serves a store written by a later release, with rows and columns
  it does not know about. The build that can refuse the mismatch is the one you left.
- **The copy is the rollback.** Take it before the upgrade, check it, and restore from it — `aegisctl store backup`
  writes it `0600`, `aegisctl store check` exits non-zero on a copy it cannot vouch for, and
  [Restoring into a clean instance](#restoring-into-a-clean-instance) is the restore procedure. Only then start the
  earlier release, against the restored store rather than the one the upgrade wrote.

The store is untouched by the newer build's refusal: the same rows, the same recorded version, and the same sha256 on
either side of it.

```
$ sha256sum /srv/upgrade/aegis.db   # run before and after the refusal
edcebae5c9dfeb3e0babd794b681007285e892338939abd0194d34cfc6cc49e9  /srv/upgrade/aegis.db
```

It is worth testing on the copy rather than discovering it on the deployment.

### What an upgrade does not do

- **It does not roll back.** Migrations are forward-only. To go back to the earlier release, restore
  the copy taken before the upgrade and start the earlier build against it.
- **It does not migrate the snapshot directory or the flags.** The generation files and the pepper
  are carried by the operator, not by the schema.
- **It does not verify your copy for you.** Take the backup and check it before you stop the old
  release; the window between "the old one is down" and "the new one is up" is not when you want to
  find out that the copy is rotated.
- **It does not touch the audit chain.** Rows are added; no entry is rewritten. A verify that
  reported `intact: true` before the upgrade reports the same head after it.
