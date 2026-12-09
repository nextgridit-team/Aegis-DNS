# Retention and the audit chain — operator runbook

This runbook is for the operator who decides how long the deployment keeps what it records, and
for the reader who wants to know why pruning the audit log does not destroy the evidence in it.
It describes the two windows, what an absent one means, what a prune does to each table, and the
one request that shows what the deployment is actually doing.

Three facts hold the design together, and every section below is one of them:

- **A window is a promise, and an absent window is a promise too.** Recorded queries have a
  window by default; the audit log does not, because pruning the record of who changed what is a
  decision an operator makes.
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
      "audit_anchors": 0,
      "last_prune": [
        {"target":"query_log","cutoff":"…","pruned_at":"…","rows_deleted":1000,
         "oldest_retained_at":"…","more":true,"duration_ms":7,"outcome":"pruned"}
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
