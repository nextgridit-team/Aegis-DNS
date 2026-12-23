# Release notes

Aegis DNS has no version number yet, and this file does not invent one. There is no git tag and no
GitHub release, and the `version` label on a published image is the literal string `latest`. Every
entry below is therefore dated, and names the build that first carried it: a `sha-<full-commit>`
tag, or `this tree` for a change no published image carries yet.

```
$ git tag | wc -l
0
$ curl -s https://api.github.com/repos/nextgridit-team/Aegis-DNS/releases
[

]
$ docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' \
    ghcr.io/nextgridit-team/aegis-dns-resolver@sha256:b94e5425a767c1f26ab9455368f5b38a1abc149029018967343c3954c4af4966
latest
```

These notes describe development builds. What a `sha-` tag names is a commit, not a release: the
images are rebuilt from every tested change on `main`, `latest` moves with them, and nothing in the
artifact says which of them is supported. Pin a deployment by digest, and read the `revision` label
on what you are running before comparing it with an entry below.

## What a build carries

| what | value in this tree | how to read it |
| --- | --- | --- |
| REST and MCP contract | `1.0.92` | `python3 -c 'import json;print(json.load(open("docs/public-contract/route-table.json"))["contract_version"])'` |
| store schema | head `18` | `ls internal/storage/migrations \| tail -1` prints `00018_finding_marks.sql`; a running instance reports `"store_migrated":"ok: schema 18"` |
| image identity | tag `sha-<full commit>`, `revision` label equal to it, plus `latest` | `docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' <image>` |

```
$ python3 -c 'import json;print(json.load(open("docs/public-contract/route-table.json"))["contract_version"])'
1.0.92
$ ls internal/storage/migrations | tail -1
00018_finding_marks.sql
$ docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' \
    ghcr.io/nextgridit-team/aegis-dns-resolver@sha256:b94e5425a767c1f26ab9455368f5b38a1abc149029018967343c3954c4af4966
53b876e0bcd721139bc22ce0efc8cd6fa5f441ad
```

<<<<<<< HEAD
## 2026-12-23 — blocked names that keep being asked for (this tree; in no published image)

**Before:** a query the policy blocked was recorded, but no detector read it: every one of them
watched allowed traffic only. A client that kept asking for a blocked name, minutes apart, for
hours — malware retrying its dead channel, or a contained machine that never gave up its mail
domain — raised nothing.

**Now:** `block.repeated_attempts` raises one finding per client and registered domain when six
counted attempts span half an hour or more inside a day. A count is an attempt, not a query: an
A and an AAAA and the retransmissions behind them, inside one quiet spell, count once, so a stub
resolver's retry cycle and an ad page behind a block list stay under the threshold. The finding
carries the count, the first and last seen, and the rule ids of everything that blocked the name
as evidence. A CNAME block is attributed to the name that was asked for. Over the 40-seed
corpus it names every attack client of its behaviour on the tuning and held-out splits with no
false positives; on the challenge split it also names the client that retries a refused name
every two minutes, which is that split's judgement of the look-alike, not a tuning failure.
`docs/runbooks/detection.md` says what this names wrongly.

**What you must do:** nothing.
=======
## 2026-12-22 — subdomain breadth: a routine sweep is reported once (this tree; in no published image)

**Before:** an inventory or audit tool that asks for the same hosts every night or week was named again and again: always
with more than 80 hosts, and after each restart with fewer.

**Now:** the existing names a client met when it raised are stored, as hashes, and do not count in a later sweep. New
names and names that do not exist always count. `docs/runbooks/detection.md` says what this can hide.

**What you must do:** nothing. Each routine sweep raises once more after the upgrade.

## 2026-12-22 — a detector for query frequency (this tree; in no published image)

**Before:** a client sending at ten times its usual query rate, or several a minute around the clock, raised nothing.

**Now:** `frequency.client_rate` is registered and on by default. It raises when a client's recent per-minute rate is far from its own baseline — the baseline is that client's previous hour, reduced to a median and a median deviation, so one burst neither poisons it nor hides in it — or, at medium severity, when the rate is high enough on its own, which is how a client busy since before the detector started watching is found. A wake burst — a hundred queries in the first minute after login — does not raise, because it is wide, not deep. Eight `-detection-frequency-*` flags tune it or switch it off. It blocks nothing; its candidates are stored as findings like every other detector's. `docs/runbooks/detection.md` says what ordinary traffic it can still name, and what it cannot see: a tunnel throttled below the floor, or a rate that rises slowly enough that each window is only a little above the fifty before it.
>>>>>>> origin/main

## 2026-12-22 — findings can be marked as expected (this tree; in no published image)

**Before:** a finding about a client that is known to be harmless had no lasting answer. Closed, it came back with the
next repeat; acknowledged, it came back after a pause.

**Now:** `POST /api/v1/findings/{id}/expected` (MCP `findings.mark_expected`) closes it and opens no new one for the
same detector, client and domain until the mark expires, after 30 days by default and 90 at most. Repeats are counted on
the mark, and one at a higher severity opens a finding again. `GET /api/v1/expected-findings` lists the marks and
`DELETE /api/v1/expected-findings/{id}` ends one. Setting a mark needs `admin`, removing one `respond`. The contract
version is `1.0.92`. `docs/runbooks/detection.md` says when to use it.

**What you must do:** nothing. Migration 18 adds the table `finding_marks`.

## 2026-12-22 — new destinations: a short run of new domains from a server (this tree; in no published image)

**Before:** a server that went through a list of new domains in half an hour was not named, because the rule for
many new domains asked the same of every client.

**Now:** a client that runs around the clock and hardly ever takes up new domains is named after four five-minute
periods instead of eight, when it brings in at least twelve new domains within two hours. Nothing changes for other
clients. `docs/runbooks/detection.md` says what this names wrongly.

**What you must do:** nothing.

## 2026-12-22 — an intake for external evidence (this tree; in no published image)

**Before:** a record from another system - an EDR alert, a firewall block, a WAF observation - had
nowhere to go. The finding-side correlation read only what this product's own detectors raised, so
an operator answering a finding could not see the alerts the rest of the estate had already raised
about the same client or domain.

**Now:** `POST /api/v1/evidence` takes a batch of such records and answers with one verdict per
record in one response: `accepted`, `duplicate` (a held `(source, source_event_id)` pair - the
verdict names the row it already holds, and stores nothing), or `refused` naming the field that
failed, so a record another submitter mis-authored does not sink the batch. Records come from
`edr`, `firewall` or `waf`, in the three kinds `alert`, `block` and `observe`; entities are
canonicalised on intake (domains case-folded and dot-trimmed, addresses normalised, URL hosts
folded), and an entity naming a client the configuration knows is stamped with that client's id
and tag at intake - never recomputed. The MCP tool `evidence.submit` carries the same surface. The
scope is `evidence`, a satellite outside the authority ladder: a submitter can feed without
learning what anyone queried, it implies nothing - not even read - and only admin widens into it.
The intake is bounded: a per-credential rate (600 records/minute by default), a batch cap, a
clock-skew bound on record times, and every refusal counter surfaces in `GET /api/v1/status`.
Stored rows are kept for the retention window (720h by default, counted from when this product
stored them) and then pruned in bounded batches like every other table that names clients. A
`evidence.received` event fires for each stored row - a duplicate stores nothing and announces
nothing. The contract is `1.0.90`: it adds the route, the tool and the scope. The store schema is
`17` (`00017_evidence.sql`). `docs/runbooks/evidence.md` says how to point a source at it.
## 2026-12-22 — new destinations: many new domains in a short time (this tree; in no published image)

**Before:** `destination.new_for_client` looked at one new domain at a time. A client that went through a list of
domains nobody on the network used before was named by nothing.

**Now:** it also raises one finding for the client, without a domain, when new domains arrive in at least eight
separate five-minute periods of two hours and that is far above what the client usually does. Severity and confidence
are `low`. `-detection-destination-min-periods` tunes it. `docs/runbooks/detection.md` says what it names wrongly
and what it misses.

**What you must do:** nothing. What the detector learned is kept, but this rule counts for a week before it raises.
Going back to an older build makes the detector learn for a week again.

## 2026-12-22 — a detector for new destinations (this tree; in no published image)

**Before:** nothing said that a client had begun to use a domain nobody on the network used before.

**Now:** `destination.new_for_client` is registered and on by default. It learns for a week, and then raises when a
client asks for such a domain in at least four separate hours of a day while it is normally idle, or at any hour
when it is a machine that runs around the clock and hardly ever takes up new domains. Severity is always `low`. A finding of
another detector about the same client and new domain gains a step of confidence. Three `-detection-destination-*`
flags tune it or switch it off. `docs/runbooks/detection.md` says what it names wrongly and what it misses.

**What you must do:** nothing. Migration 16 adds the table `detection_memory`, where the detector keeps what it
learned across restarts. It holds hashes of client ids and domain names, for up to 35 days after their last use.

## 2026-12-22 — the list reads return every record their filters match (this tree; in no published image)

**Before:** all three list reads filtered in memory after fetching a fixed window of rows, and
some accepted filters were never applied at all. `queries.list` fetched `limit*4+1` rows and
applied its filters to those only, so a matching query older than four pages of noise was
invisible; `audit.list` did the same with `limit+1` rows and only three of its seven filters —
`object_type`, `object_id`, `from` and `to` were accepted and never read; `policies.list` passed
only `state` to the store and answered `client_id`, `source` and `enforcement` questions with
the whole table. A reader could be told a page was empty, or a filter matched nothing, while
matching records existed: 201 queries matching a name returned none, a denied `policy.delete`
entry appeared and disappeared with the limit, and a client_id that matched no policy returned
all four policies.

**Now:** the filters moved to where the rows are. `queries.list` and `audit.list` push every
accepted filter into the storage statement — one WHERE, with the cursor paging between
matches, so a match is reachable however deep it sits and a page that does not fill is the end
of the log, not the end of a window. `policies.list` pages the store until the page is full or
the table ends and applies `client_id`, `source` and `enforcement` to each policy the row
becomes — source read the way the wire enum spells it: a policy with an expiry is the
responder's temporary one, and nothing in the policies table comes from a feed, so that kind
matches nothing. REST gains the `source` parameter so both faces accept the same filters, and
the declared surface now says what both faces accept: `rcode` on queries, `object_type` and
`object_id` on audit, `client_id` and `source` on policies — contract `1.0.89`.

```
$ python3 -c 'import json;print(json.load(open("docs/public-contract/route-table.json"))["contract_version"])'
1.0.89
$ python3 -c 'import json;print([x["name"] for x in json.load(open("docs/openapi.json"))["paths"]["/api/v1/policies"]["get"]["parameters"]])'
['state', 'source', 'client_id', 'enforcement', 'cursor', 'limit']
```

## 2026-12-22 — subdomain breadth notices a walk over numbered hosts (this tree; in no published image)

**Before:** `breadth.parent_labels` took `srv01`, `srv02`, `srv03` for one server farm, so a client guessing
numbered names raised nothing.

**Now:** when at least a quarter of the numbers of one name do not exist, they count. A farm whose numbers
resolve is still one name. The evidence says how many names were numbered, and the severity is `medium` when
at least half of all names do not exist, as before. An inventory tool going through numbered machines that are
often switched off can now be named. The detector's version is `2`; no flag changed.

## 2026-12-22 — detectors store what they find (this tree; in no published image)

**Before:** the status read counted what the detectors raised, and nothing said about whom. The findings
table and its routes existed but nothing wrote to them.

**Now:** each pass stores its findings, readable with `GET /api/v1/findings` and MCP `findings.list`. There is
one per detector, client and domain; repeats update it, and it closes itself after 24 hours without a repeat
(`-detection-quiet-close`). An evidence entry may quote up to three `examples`, and `coverage` is `partial`
when recorded queries were lost inside the window. A finding blocks nothing. Expect findings about ordinary
traffic too, mostly at low severity; `docs/runbooks/detection.md` says which. The contract is `1.0.88`: it adds
`examples` to a finding's evidence and `quiet_close` to the detection settings in the status read. No migration.

**What you must do:** nothing, unless you set `-detection-finding-window` below 24 hours. The process now refuses
to start with a finding window shorter than the quiet-close interval; lower both.

## 2026-12-22 — a detector for DNS tunneling (this tree; in no published image)

**Before:** a client moving data through DNS — many distinct, long, generated-looking subdomains
under one domain, in queries that were answered — raised nothing that named the channel.

**Now:** `tunnel.label_shape` is registered and on by default. It raises one updatable finding per
client and domain when the compound signal is there: distinct labels, their length, their
generated-text evidence, the volume of payload-shaped queries inside the window, and the share on
TXT records, which with the volume drives the severity. Only answered queries count, a name the
client returns to after a minute does not count, a name another client also asked for does not
count, and a domain enough distinct clients ask payload-shaped names under reads as shared
infrastructure and stops raising for everyone while those asks stay inside the window. Eight
`-detection-tunnel-*` flags tune it or switch it off. It blocks nothing, and its candidates are counted but not stored yet. On the synthetic
corpus it stays quiet on the tuning and held-out splits across 40 corpus seeds and names five
of the nine tunnel shapes in the challenge split — the slow, the lossy, the burst, and the two
prefixed ones. The four it misses carry their data in queries that were mostly not answered,
which it does not count by design (the subdomain entropy detector names two of those shapes, and
part of a third), in labels too short to read as payload (entropy names that shape as well), or
as pronounceable text (the subdomain breadth detector names that one); it also misses channels
that hop registrable domains. It names one benign challenge shape, the busy
container-platform names, which the subdomain entropy detector also names, at medium severity.
`docs/runbooks/detection.md` says what it can still name.

## 2026-12-22 — the beaconing detector follows a schedule over several names (this tree; in no published image)

**Before:** `beacon.fixed_interval` looked at one name at a time, so malware that kept one schedule but
picked a different name for each contact raised nothing.

**Now:** it also raises when 2 to 8 names that only one client uses, under different registrable
domains, together keep a schedule. The finding has an empty domain and quotes the names. A script that
checks several sites in turn looks the same and can be named. The detector's version is now `2`; no
flag changed, and findings about single names are as before.

## 2026-12-22 — a detector for subdomain breadth (this tree; in no published image)

**Before:** a client walking a list of likely host names under one domain raised nothing.

**Now:** `breadth.parent_labels` is registered and on by default. It raises when one client asks for
many readable host names under one parent, at least twice as many as any other client. Names other
clients use, and names the client keeps returning to, do not count. Severity is low, or medium when
at least half of the names do not exist; it is never high. Three `-detection-breadth-*` flags tune it
or switch it off. It blocks nothing, and its candidates are counted but not stored yet.
`docs/runbooks/detection.md` says what ordinary traffic it can still name.

## 2026-12-22 — subdomain entropy tells hash lookups and workload names apart (this tree; in no published image)

**Before:** `entropy.subdomain_labels` named nearly every client that used a hash blocklist or
resolved many short-lived cluster names, because by label shape alone those are tunnels.

**Now:** labels with one of those two explanations raise only when they fill the whole history, 64
labels by default instead of 16, at low severity, and the evidence says which explanation applied.
Hash lookups are recognised by their answers, mostly negative with some positive; workload names by
their form. Other labels are judged as before, by themselves. The detector's version is now `2`. No
flag changed. `docs/runbooks/detection.md` says what it can still name.

## 2026-12-22 — a detector for beaconing (this tree; in no published image)

**Before:** a client calling one name on a fixed schedule for hours raised nothing.

**Now:** `beacon.fixed_interval` is registered and on by default. It raises when one client keeps a
schedule with one name, allowing for jitter and missed beats, and shows the interval, jitter, number
of intervals and duration. Names several clients use, and services with several regular names, do not
raise. Severity is low, or medium for a name new to the deployment at an interval that no usual record
lifetime explains; it is never high. Five `-detection-beacon-*` flags tune it or switch it off. It
blocks nothing, and its candidates are counted but not stored yet. It looks back 24 hours, so a
restart now replays up to a day of queries within `-detection-warmup-rows`; before, two hours.
`docs/runbooks/detection.md` says what ordinary traffic it can still name.

## 2026-12-22 — a detector for DGA-like names (this tree; in no published image)

**Before:** a client asking for hundreds of generated names that do not exist raised nothing.

**Now:** `dga.nxdomain_run` is registered and on by default. It raises when a client asks for many
unlikely names that do not exist, or, at low severity, when most of a long list of names it asks for
do not exist, which is how names built from dictionary words show. Names refused by local policy are
not counted. Six `-detection-dga-*` flags tune it or switch it off. Like the subdomain entropy
detector it blocks nothing, and its candidates are counted but not stored yet.
`docs/runbooks/detection.md` says what ordinary traffic it can still name.

## 2026-12-22 — the first behavioural detector: subdomain entropy (this tree; in no published image)

**Before:** the detector runtime passed over the query log with no detector registered.

**Now:** `entropy.subdomain_labels` is registered and on by default. It raises a candidate when
one client asks for many distinct generated-looking subdomains of one registrable domain inside
two hours, with the measured values, their thresholds and up to three example labels. Nothing
stores candidates yet, so today its effect is the `candidates` count, and its bounded state, in
the `detection` section of the status read. It blocks nothing. Five flags tune it or switch it
off (`-detection-subdomain-entropy-enabled=false`); a threshold that does not apply stops the
process at start-up.

On the synthetic corpus it names every encoded tunnel and none of the main look-alikes. On unseen
shapes it also names mail servers that use a hash blocklist and most clients that resolve many
short-lived workload names, at `low` severity, and it misses payloads encoded as pronounceable
text. `docs/runbooks/detection.md` says what to check. Those numbers rank detectors against each
other; they are not a field detection rate.

The evaluation harness gains a split of unseen shapes, a breakdown per behaviour, and `--seeds`
to add up many corpora. It also builds new detectors for every split; before, one instance would
have carried its state from the tuning split into the held-out one.

## 2026-12-22 — a labelled corpus scores the detectors that do not exist yet (this tree; in no published image)

**Before:** the detector runtime shipped wired and observable, with no detector registered, and
the issues that would add the first detectors were queued behind it. Nothing could say whether
a threshold was better than another one: tuning a detector would have been guesswork, and a
reviewer comparing two versions of a detector would have been comparing opinions.

**Now:** `test/detection` holds a repeatable evaluation harness. A seeded generator builds a
labelled synthetic corpus — six attack behaviours (tunnelling, DGA-like names, fixed-interval
beaconing, abnormal frequency, subdomain breadth, new-destination bursts) and eight benign
look-alikes chosen because they share a shape with an attack (CDN and cloud names, telemetry,
software updates, mail authentication and blocklist lookups, reverse DNS, service discovery,
internationalized names, plain browsing) — split deterministically into a tuning set and a
held-out set, both containing every behaviour. One command, `go run ./test/detection/cmd/eval`,
feeds each split through every registered detector and prints true and false positives per
detector, counted per client, with `--json` for machine reading. It runs in a fraction of a
second and needs no network. The registry is empty today — the harness ships ahead of its first
tenant, and a detector registers itself in the same change that adds it. The README states what
a synthetic score does not prove: it ranks detectors against a fixed corpus, it is not a field
detection rate, it cannot catch agreement with the generator itself, and the benign set is a
floor.

## 2026-12-22 — the query log records which client asked (this tree; in no published image)

**Before:** a recorded query carried a client tag but never a client id. The wire record had
no id field, and the drain's row left `client_id` empty, so every stored row arrived with no
owner: `queries.list`'s `client_id` filter could not match anything, the stats read had no
working client-facing filter, and a detection finding's `client_id` — "the binding id recorded
with the query" — was a field nothing ever filled.

**Now:** the resolver's client resolution returns the binding's id beside the tag, from the same
longest-prefix walk over the same table — one resolution per query, so a reload can never hand
the log a tag from one index and an id from another. The id rides the event, the wire record
(`client_id`) and the drain's row into `query_log`. A query from a bound client stores its
client's id; a query from a source no binding matched stores empty client fields, as before.
No source address is recorded: the privacy boundary is unchanged, and the id is the only
addition.

The reads now answer per client. `GET /api/v1/queries?client_id=` returns that client's rows
(the filter was declared all along; the rows now carry what it matches). `GET /api/v1/stats`
gains `client_tag` beside `client_id` — the spelling an operator knows a client by — so
"how much did this client query" is answered by either the binding's id or its tag, inside the
same window and with the same zeros-not-everyone rule. Both filters are on both faces: the
REST query string and the `queries.stats` tool, which is contract `1.0.81`.

```
$ python3 -c 'import json;print(json.load(open("docs/public-contract/route-table.json"))["contract_version"])'
1.0.81
$ python3 -c 'import json;p=json.load(open("docs/openapi.json"))["paths"]["/api/v1/stats"]["get"]["parameters"];print([x["name"] for x in p])'
['window', 'from', 'to', 'client_id', 'client_tag']
```

## 2026-12-22 — a scoped policy says who else its tag covers (this tree; in no published image)

**Before:** a policy's `client_ids` resolved to client tags when it was stored, and the compiled rule enforced on the tag — by design, and tested. But nothing said so: the create and update responses repeated only the named `client_ids`, and the impact preview did not list the other clients the tag covers. During an incident, a responder containing one client silently contained every client sharing its tag, and the approval was judged against a narrower scope than the one enforced.

**Now:** the three places an operator judges a scope from show the tag. The create, temporary-create, update and pending-approval responses carry `client_tags`, one row per named client id with the tag its binding maps to. The impact preview carries `client_coverage`: for each tag the candidate compiles to, every client that tag covers — the tag's whole membership from the client vocabulary, not only the clients named and not only the clients observed querying in the window — with the true count beside a capped list (10 per tag; the count is never capped). An absent `client_coverage` means the candidate is unscoped and covers every client. The tool descriptions for `policies.create`, `policies.update` and `policies.preview` state that `client_ids` scope by tag, and the credential runbook says the same where it describes policy scoping.

Enforcement is unchanged: the compiled rule still keys on the tag, and changing that granularity is deliberately out of scope. Both faces serve the same service methods, so REST and MCP return the same fields.

```
$ python3 -c 'import json;print(json.load(open("docs/public-contract/route-table.json"))["contract_version"])'
1.0.85
$ python3 -c 'import json;s=json.load(open("docs/openapi.json"))["components"]["schemas"];print("ClientTagRef" in s, "TagCoverage" in s, "client_tags" in s["Policy"]["properties"], "client_coverage" in s["ImpactPreview"]["properties"])'
True True True True
```

## 2026-12-22 — the detector runtime runs bounded passes over the query log (this tree; in no published image)

**Before:** the detection design existed as a document and nothing ran it. The query log
accumulated for impact previews and retention sweeps, but no periodic reader watched it for
patterns, nothing recorded how far a reader had progressed, and any detector that kept
per-client state in memory would have been unbounded — every client the network ever saw,
held forever.

**Now:** `internal/detection` runs the design's pass. Each pass reads one batch of query-log
rows past a durable cursor (`detection_cursor`, migration `00012`), feeds them to the
registered detectors, and advances the cursor only after its other writes succeeded — a failed
pass re-reads the same rows, so a partial write loses nothing. Detectors keep per-client and
per-domain state in bounded maps (`Bounded`, built through `StateFactory`) that evict the
least-recently-active entry at the cap and report cap, length and evictions. A panicking
detector is caught at its boundary, counted and named in status; the pass continues without
it. A restart replays recent rows to rebuild state — never findings — bounded by the widest
declared window and a row budget. `aegisd` runs the runtime behind `AEGIS_DETECTION_*` flags
(interval, batch, warm-up rows, max clients, max domains), validates them at start-up, and
the composite status carries a `detection` section absent on processes that run no
detection. No detector is registered yet: the first one lands with the findings merge, and
this runtime ships wired and observable first.

```
$ go test ./internal/detection -run 'TestPerClientStateStaysBounded|TestPanickingDetectorIsIsolated' -count=1 -v
=== RUN   TestPerClientStateStaysBounded
--- PASS: TestPerClientStateStaysBounded (9.83s)
=== RUN   TestPanickingDetectorIsIsolated
--- PASS: TestPanickingDetectorIsIsolated (0.18s)
PASS
ok  	github.com/nextgridit-team/aegis-dns/internal/detection	10.026s
```

`TestPerClientStateStaysBounded` feeds 20 clients into a cap-5 structure and requires
exactly 5 entries with 15 evictions; `TestPanickingDetectorIsIsolated` requires the pass to
commit and the healthy detector's candidates to survive a peer's panic. A pass costs about
21 µs per record at the default batch (`BenchmarkPassPerRecord`, 500 records, 20
iterations: 21208 ns_per_record), so a batch of 10,000 queries holds the pass for roughly a
fifth of a second and never touches the answer path — the data plane is denied
`internal/detection` by the isolation lint.

## 2026-12-22 — events are delivered to signed webhooks (this tree; in no published image)

**Before:** an agent or an operator learned that something happened — a feed went stale, a
policy was published — by polling the event window. Nothing told another system, and there
was no way to register one that should be.

**Now:** an admin can register an endpoint and have platform events delivered to it as signed
HTTP POSTs. Five admin-scoped routes (`GET`/`POST /api/v1/webhooks`, `GET`/`DELETE
/api/v1/webhooks/{id}`, `GET /api/v1/webhooks/{id}/deliveries` — create and delete are
destructive) and five matching MCP tools (`webhooks.list`, `webhooks.create`, `webhooks.get`,
`webhooks.delete`, `webhooks.deliveries`) manage the surface. The store schema moves to head
`10` (`00010_webhooks.sql`, additive, with a Down path).

The secret an endpoint verifies with is minted at create and returned exactly once, in the
create response; no read path carries it — the read view type has no secret field — and the
create route is deliberately not idempotency-cached, so the replay cache cannot become a
second place the secret crosses the wire. Each request carries `Aegis-Delivery-Id`,
`Aegis-Timestamp` and `Aegis-Signature` (`v1=<hex>`, HMAC-SHA256 over id, timestamp and the
exact body), and a receiver verifies by recomputing that HMAC in constant time.

A delivery lives inside a stated budget: six attempts over an exponential backoff doubling
to 8m (30s, 1m, 2m, 4m, 8m), a 10s timeout per attempt, and a terminal `failed` row
carrying the last status and error — failure is a state an operator reads on the delivery
surface, never a silent drop. Registering an endpoint is an instruction to make the platform
issue HTTP requests, so URLs are checked at authoring time and every dial is re-checked at
send time against the non-public ranges (loopback, private, link-local including the cloud
metadata addresses, CGNAT and more); a deployment that genuinely needs a private endpoint
opts that subscription in with `allow_private_addresses`, and the flag is visible on the read.

```
$ python3 -c 'import json;print([r for r in json.load(open("docs/public-contract/route-table.json"))["routes"] if "webhooks" in r["path"]])' | tr ',' '\n' | grep -o "'/api/v1/webhooks[^']*'"
'/api/v1/webhooks'
'/api/v1/webhooks'
'/api/v1/webhooks/{id}'
'/api/v1/webhooks/{id}'
'/api/v1/webhooks/{id}/deliveries'
$ go test -count=1 -run TestHTTPSenderSignsWhatItSends ./internal/webhook -v
=== RUN   TestHTTPSenderSignsWhatItSends
--- PASS: TestHTTPSenderSignsWhatItSends (0.00s)
PASS
ok  github.com/nextgridit-team/aegis-dns/internal/webhook	0.004s
$ go test -count=1 -run TestEngineMatchesSubscriptionsBeyondTheFirstPage ./internal/webhook -v
=== RUN   TestEngineMatchesSubscriptionsBeyondTheFirstPage
--- PASS: TestEngineMatchesSubscriptionsBeyondTheFirstPage (0.00s)
PASS
ok  github.com/nextgridit-team/aegis-dns/internal/webhook	0.010s
```

The first test is the receiver's own recipe executed against a live server: the sender's test
boots an endpoint, receives a signed request, and verifies the signature exactly as a receiver
must. The second proves the event consumer walks the whole subscription listing — a matching
subscription past the first page of the scan still gets its delivery.

## 2026-12-22 — policies can be scoped by source network, and older readers refuse instead of widening (this tree; in no published image)

**Before:** a policy could be scoped by client tag but not by source address. A rule intended for
one subnet — "block telemetry from the lab range" — had no spelling: it applied to every client,
and nothing in the preview, the policy test or the rule diff could see the difference. A snapshot
reader built before network scope existed would have read a scoped rule and applied it to everyone.

**Now:** a policy and each rule can carry `networks`, a list of CIDR prefixes. A query sees the rule
only when it comes from a source address inside one of them; the policy's networks intersect with
each rule's own, the same composition client scope uses. Scope is content: it is canonicalised
(masked, sorted, deduplicated) when the rules are compiled, it is part of the rule's identity and
content hash, and it survives preview, test, update, revert and diff. The resolver evaluates the
scope from the client's source address — 284.6 ns per lookup in the benchmark below — and the
policy test probes a network-scoped rule from inside its scope, naming the source it probed.
The impact preview replays recorded queries from the source addresses the client's bindings
produce, so a network-scoped rule matches only traffic that could have come from inside the
scope; a client with no resolvable source is replayed with no address, which such a rule does
not admit — never a guessed network. The snapshot writer emits format version 3 unconditionally, so every generation this
build publishes — scoped or not — is refused by a pre-network-scope build: after a rollback,
the older build keeps serving the last generation it can read, rather than mis-scoping a rule
from a file it cannot parse.

```
$ go test -count=1 -run 'TestNetworkScopedRuleFiresBySource' ./internal/dns -v
=== RUN   TestNetworkScopedRuleFiresBySource
--- PASS: TestNetworkScopedRuleFiresBySource (0.00s)
PASS
ok  	github.com/nextgridit-team/aegis-dns/internal/dns	0.006s
$ go test -count=1 -bench BenchmarkEvaluateNetworkScope -benchtime 2s -run xxx ./internal/policy
BenchmarkEvaluateNetworkScope-32   	7952509	    284.6 ns/op	    208 B/op	    1 allocs/op
```

The store carries a policy's own network scope in a new `networks` column (migration
`00014_policy_networks.sql`, schema head 14); a rule's own scope lives inside its JSON with the
rest of its content. The verify wire between the policy test and the resolver gained a
`source_addr`, hashed into the probe digest as the address it names, so an IPv4-mapped spelling
and the plain IPv4 form are one question. Contract 1.0.83: the policy schemas gained `networks`
and the policy-test description says how a scoped probe is placed.

## 2026-12-22 — which clients contacted a domain (this tree; in no published image)

**Before:** the query log answered how much traffic a window held (`GET /api/v1/stats`) and what
one query was (`GET /api/v1/queries/{id}`), but the question an operator asks when a name looks
suspicious — *which of my clients is talking to it?* — had no endpoint: the answer had to be
assembled by pulling raw query pages and grouping them by hand.

**Now:** `GET /api/v1/domains/{domain}/clients` answers it in one read. The domain is matched
exactly by default; `?subdomains=true` widens it to subdomains at label boundaries
(`a.example.com` counts for `example.com`, `notexample.com` does not). The answer lists each
client's query count, allowed/blocked split, first and last contact in the window (default 15m,
clamped to `[1m, 24h]`), most recent activity first, capped at 200 clients with a `truncated`
flag. The same read is the MCP tool `queries.domain_clients`. A domain with no traffic is an
empty list, not a 404; a domain that cannot be a domain is a 422 naming the field.

```
$ git show 53b876e0bcd721139bc22ce0efc8cd6fa5f441ad:internal/api/routes.go | grep -c 'domains/{domain}/clients'
0
$ go test -count=1 -run TestDomainClients ./internal/api ./internal/app ./internal/mcp
ok  	github.com/nextgridit-team/aegis-dns/internal/api\t4.275s
ok  	github.com/nextgridit-team/aegis-dns/internal/app\t5.957s
ok  	github.com/nextgridit-team/aegis-dns/internal/mcp\t1.923s
```

The three suites are the demonstration: the app suite proves the aggregation (label boundary,
window clamp, 200-client cap, truncation flag, normalization), the api suite pins the wire shape
over the real router, and the mcp suite proves the tool returns the service's answer rather than
recomputing it.

## 2026-12-22 — findings are stored, listed and triaged (this tree; in no published image)

**Before:** behavioural detection had nowhere to put what it finds. The design named findings —
a detector's conclusion about a client's traffic, the evidence that produced it, and what an
operator decided to do about it — but the store had no table for them, the API had no route to
read one, and the only record of an incident was the temporary policy someone created in
response, which expires and takes the history with it.

**Now:** the store gains the `findings` table (schema 15) plus a detection cursor the pass
advances in the same transaction that writes what it found. A finding names its detector and
version, the client and domain it is about, the behaviour window, first and last seen,
occurrences, severity, confidence, the evidence metrics that tripped it, and — computed at read
time against the query log — whether the rows its window summarises are still retained. Closed
findings are immutable: the store refuses a status change on one, and the merge that advances a
live finding belongs to the detection pass, not to triage.

The surface is two reads and one decision, on REST and MCP alike: `GET /api/v1/findings` and
`GET /api/v1/findings/{id}` (`findings.list`, `findings.get`, read scope) page findings newest
behaviour first, filtered by detector, client, status, domain, severity and a last-seen window;
`POST /api/v1/findings/{id}/status` (`findings.set_status`) acknowledges or closes one, at
respond scope — acknowledging or closing a finding is incident response on evidence the store
already holds, weaker than the temporary blocking a respond credential can already do. A close
must carry a note, because a history row that says "an operator ended this" without a why is a
row nobody can act on; the note lands in the audit entry, and the close publishes a
`finding.closed` event naming the finding, the operator reason and the time.

Retention learns a third window: `-detection-finding-window` (default 30 days, matching the
query window) decides how long a closed finding is kept, counted from when it closed. Open and
acknowledged findings are never pruned, whatever the window — the window decides when a record
of a finished incident may go, not when an operator's unread triage queue may go. Unlike the
audit window there is no zero sentinel: a finding names a client, and a store that names clients
does not keep them for ever by default.

```
$ go test -count=1 -run 'TestFinding|TestFindings' ./internal/app ./internal/storage -v
--- PASS: TestFindingsReadsAreReadScopeAndCarryTheEvidence (0.51s)
--- PASS: TestFindingStatusChangeIsRespondAndRecordsTheDecision (0.57s)
--- PASS: TestFindingsFailClosedWithoutAStore (0.48s)
ok  	github.com/nextgridit-team/aegis-dns/internal/app	1.576s
--- PASS: TestFindingsListNewestFirstWithFiltersAndCursor (0.34s)
--- PASS: TestFindingStatusChangesFollowTheLifecycle (0.37s)
--- PASS: TestFindingEvidenceRowsRetained (0.36s)
--- PASS: TestFindingCreationGuards (0.43s)
ok  	github.com/nextgridit-team/aegis-dns/internal/storage	1.508s
```

The detection pass that writes findings is the next milestone's work; this build ships the
tables it will write and the triage surface its output is read through.

## 2026-12-22 — monitor-mode policies stop blocking (this tree; in no published image)

**Before:** a monitor-mode policy blocked the names its rules matched. Nothing between
authoring and the wire read `mode`: neither the active-policy read the compiler builds its
rule groups from nor any later stage distinguished monitor from enforce, so a policy created
to observe answered NXDOMAIN for every name it watched — permanent and temporary alike. And
because the compiler keeps one rule per (pattern, match) pair and reads policies in name
order, a monitor policy named before an enforce policy could win the pair and decide what
the data plane served, including neutralising an enforce block or a feed entry with an
allow rule. `policies.test` would then stamp `verified_blocking` on the monitor policy for
a block that was never supposed to exist.

**Now:** the compiler reads mode, in the one place every later stage reads from: a monitor
policy's rules are authoring material for the preview and never enter the rule groups, so
a monitor policy cannot block, cannot shadow an enforce policy or a feed entry, and cannot
pin the live set against a rollback (the revert guard reads the same groups).
`policies.test` on a monitor policy answers from the stored state and names the reason
instead of probing — the block a probe would observe on its patterns belongs to an enforce
policy — and the preview diff treats mode the way the compiler does: a monitor candidate
adds no rules, and replacing an enforce policy with a monitor one reports the enforce rules
leaving the set.

The exclusion also holds on the paths that read stored generations. A generation
published before this fix carries monitor rules, and reverting to one used to re-apply
them verbatim; a revert now drops them and names each dropped policy in its response
(`monitor_dropped`), and the revert preview (`revert_generation`) shows the same filtered
target, so the dry run and the revert cannot disagree. Publishing stamps every active
enforce policy with the generation-level outcome, and monitor policies stay out of that:
their rows keep the state authoring wrote. A monitor row stamped before this fix is
neither rewritten nor reported as current: `policies.test` and the publish status render
the states the mode makes possible — `unknown` and `accepted` — and name the stored stamp
in the detail, so no read claims the engine holds rules it does not.

This changes the behavior of a documented wire value, so the REST and MCP contract moves
to 1.0.74.

```
$ go test -count=1 -run TestMonitorPoliciesNeverBlockResolution ./test/acceptance -v
    monitor_mode_test.go:168: udp: monitor-watched name and control resolve normally
    monitor_mode_test.go:168: tcp: monitor-watched name and control resolve normally
    monitor_mode_test.go:187: policies.test on the monitor policy -> state=accepted detail=monitor policies never reach the rule table: there is no blocking to verify
    monitor_mode_test.go:224: udp: enforced name NXDOMAIN, monitor-watched name still resolves
    monitor_mode_test.go:224: tcp: enforced name NXDOMAIN, monitor-watched name still resolves
--- PASS: TestMonitorPoliciesNeverBlockResolution (2.21s)
PASS
ok  	github.com/nextgridit-team/aegis-dns/test/acceptance	2.218s
$ go test -count=1 -run 'TestMonitorPoliciesContributeNoRules|TestMonitorRulesNeverContestEnforceOrFeedRules|TestRevertGuardIgnoresMonitorPolicies|TestRevertDropsMonitorRulesFromStoredGenerations|TestRevertRulesAtAppliesTheRevertFilter' ./internal/ingest
ok  	github.com/nextgridit-team/aegis-dns/internal/ingest	0.759s
$ go test -count=1 -run 'TestMonitorPoliciesNeverReachThePublishedSet|TestTestPolicyNeverClaimsBlockingForAMonitorPolicy|TestPreviewDiffTreatsModeLikeTheCompiler|TestPreviewRevertAppliesTheRevertFilterToMonitorRules|TestTestPolicyMapsLegacyStampsOnMonitorRows|TestPublishLeavesMonitorRowsAtTheirAuthoredState' ./internal/app
ok  	github.com/nextgridit-team/aegis-dns/internal/app	1.101s
```

The acceptance test is the three-process proof: a permanent monitor policy with an
NXDOMAIN rule, a monitor allow rule named before the temporary enforce policy that blocks
the same name, and the answers read off the wire on UDP and TCP. On the tree before this
change the same test failed with `monitor_mode_test.go: timed out after 25s waiting for the
monitor-watched name to resolve` — the monitor policy was blocking the name.

## 2026-12-22 — an impact preview counts queries, and says when its window was cut (this tree; in no published image)

**Before:** the impact preview (`POST /api/v1/policies/preview`, MCP `policies.preview`)
understated its own impact, in two compounding ways. The window read clamped every limit to the
query log's paging maximum of 500 groups, although the preview asks for a 24-hour window bounded at
200,000 samples; and each group it did return counted as one query however many queries that group
stood for. A window of 501 distinct names reported `matched_queries: 500`; a name queried a thousand
times reported `1`. The response said nothing about any of this, so the numbers read as totals.

**Now:** the window read honours the caller's bound and returns each group's query count, so
`matched_queries` and each client's `hits_24h` count recorded queries. The response carries
`history_truncated`, true when the window held more samples than the preview replayed — every count
is then a lower bound, not a total — and the groups kept are the largest by query count.

```
$ go test -count=1 -run TestPreviewCountsEveryMatchingQuery ./internal/app -v
=== RUN   TestPreviewCountsEveryMatchingQuery
--- PASS: TestPreviewCountsEveryMatchingQuery (0.14s)
PASS
ok  	github.com/nextgridit-team/aegis-dns/internal/app	0.140s
```

The test records 501 distinct names plus one name queried 30 times and requires
`matched_queries: 531`; before this change it failed with `matched_queries = 500`.

The incident-response drill prints the new counting where an operator meets it: its
c1b line now reads `matched_queries=40` for the same 40-query spike that used to
report `1` (the drill was rerun after the change; `drill: PASS 6/6`).

Cost at the documented bound (200,000 samples, `BenchmarkPreview` in the pinned
benchmark container, 4 CPUs, GOMAXPROCS=4, go1.27.4): 31.8 ms and 35.8 MB per
preview, 400,017 allocations. The bound itself is unchanged.

## 2026-12-09 — answers are cached per route view (this tree; in no published image)

**Before:** one answer cache served every client view. Two views of the same name — a route sending
`corp.internal` clients to an internal upstream, another sending them elsewhere — shared one entry,
so the second view to ask inside `cache.max_ttl` got the first view's answer. At the shipped default
`cache.max_ttl` the resolver reports (`"cache_max_ttl":"1h0m0s"` in its `serving` line), that is an
hour of one view's answer served to another.

**Now:** the cache entry is keyed by the route view that produced it — the upstream set the route
selected for that client — so each view's cached answer is its own, and a reload that repoints a name
produces a new key rather than serving the old upstream's answer.

This change is not in the published image: it is in this tree only. The check below reads the
published commit and finds none of it there.

```
$ git show 53b876e0bcd721139bc22ce0efc8cd6fa5f441ad:cmd/aegis-dns/route.go | grep -c CacheView
0
$ git show 53b876e0bcd721139bc22ce0efc8cd6fa5f441ad:internal/dns/cache.go | grep -c 'view '
0
$ go test -count=1 -run TestCacheDoesNotCrossClientViews ./internal/dns -v
=== RUN   TestCacheDoesNotCrossClientViews
--- PASS: TestCacheDoesNotCrossClientViews (0.00s)
PASS
ok  	github.com/nextgridit-team/aegis-dns/internal/dns
$ go test -count=1 -run TestCacheViewNamesTheSelectedUpstreams ./cmd/aegis-dns -v
=== RUN   TestCacheViewNamesTheSelectedUpstreams
--- PASS: TestCacheViewNamesTheSelectedUpstreams (0.00s)
PASS
ok  	github.com/nextgridit-team/aegis-dns/cmd/aegis-dns
```

The two tests are the whole demonstration: the first asks one name from two views and checks each
view's answer comes back, the second checks the cache key names the upstreams the route selected.

## 2026-12-09 — `sha-53b876e…` and later: a store from a newer release is refused

**Before:** the migration library reported success on a store whose recorded schema was ahead of the
build, and the process went on to serve rows it did not understand.

**Now:** `aegisd` refuses such a store before it opens a listener, names both versions and the way
out, and exits 1.

```
$ sqlite3 /srv/aegis/aegis.db "SELECT MAX(version_id) FROM goose_db_version;"
10
$ docker run --rm --network host --user "$(id -u):$(id -g)" -v /srv/aegis:/state \
    ghcr.io/nextgridit-team/aegis-dns-management@sha256:f7059e6045c00df1a14de435b49cb210e652c02d852c6a5fe25117cbd91417dd \
    -addr 127.0.0.1:8080 -db /state/aegis.db -snapshot-dir /state/snap \
    -token-pepper '…' -resolver-config "" -query-log-socket "" -verify-socket ""
aegisd: storage: migrate: the database is at schema version 10 and this build's head is 9; the store was written by a newer release — start that release, or restore a backup taken before the upgrade
exit=1
```

The check reads the store's own recorded version, so it protects a **forward** step only: a build
that predates the check has nothing to refuse it, which is why the rollback route is the copy taken
before the upgrade. `docs/runbooks/retention.md`, "Upgrading from an earlier release", carries the
full procedure and what a downgrade does and does not get.

To reproduce the refusal without waiting for a later release, take a copy of a store, bump the
recorded version, and start this build against the copy:

```
$ aegisctl store backup --db /srv/aegis/aegis.db --to /srv/aegis/copy.db
$ sqlite3 /srv/aegis/copy.db "UPDATE goose_db_version SET version_id=10 WHERE version_id=9;"
```

## 2026-12-09 — `sha-53b876e…` and later: the store gains retention tables (schema 9)

Schema head 9 adds the two tables a retention pass writes — the durable anchors a pruned audit chain
is verified from, and the record of each pass — and a `retention` object to `GET /api/v1/status`.
The step is applied by `aegisd` on start, before it serves, and needs no separate command.

```
$ docker run -d --name aegis --network host --user "$(id -u):$(id -g)" -v /srv/aegis:/state \
    ghcr.io/nextgridit-team/aegis-dns-management@sha256:f7059e6045c00df1a14de435b49cb210e652c02d852c6a5fe25117cbd91417dd \
    -addr 127.0.0.1:8080 -db /state/aegis.db -snapshot-dir /state/snap \
    -token-pepper '…' -resolver-config "" -query-log-socket "" -verify-socket ""
$ docker logs aegis 2>&1 | grep -E '"msg":"(OK   00009|goose: successfully)'
{"time":"2026-12-10T20:31:39.352194414Z","level":"INFO","msg":"OK   00009_retention.sql (5.6ms)"}
{"time":"2026-12-10T20:31:39.352201818Z","level":"INFO","msg":"goose: successfully migrated database to version: 9"}
$ curl -s http://127.0.0.1:8080/readyz
{"status":"ready","checks":{"generation_loadable":"ok: generation 1","store_migrated":"ok: schema 9","token_issuable":"ok"}}
$ curl -s -H "Authorization: Bearer ***" http://127.0.0.1:8080/api/v1/status \
    | python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin)["retention"]["policy"]))'
{"query_window": 2592000000000000, "audit_window": 0, "sweep_interval": 300000000000, "batch_size": 1000, "audit_pruned": false}
$ docker rm -f aegis
```

`audit_window: 0` is the default and it means "never prune the audit log"; a window is a deletion,
so set it deliberately. `docs/runbooks/retention.md` is the operator runbook for both windows.

## 2026-12-09 — `sha-53b876e…` and later: a backup is written private, and a bad copy fails the check

Two defects in the backup path, both of which failed silently:

**The copy inherited the process umask.** A copy carries every credential digest and the whole audit
chain; at the common `022` umask it landed `0644`. It is now created `0600` regardless of umask.

```
$ aegisctl store backup --db /srv/aegis/aegis.db --to /srv/aegis/pre-upgrade.db
{"db":"/srv/aegis/aegis.db","backup":"/srv/aegis/pre-upgrade.db","bytes":180224}
$ stat -c '%A %s %n' /srv/aegis/pre-upgrade.db
-rw------- 180224 /srv/aegis/pre-upgrade.db
```

**`store check` exited 0 on a copy it had just called unusable.** The documented idiom
`aegisctl store check && aegisctl store restore` therefore continued past a bad copy and restored
from it. A verdict that is not `ok` now exits 5.

```
$ aegisctl store check --db /srv/aegis/pre-upgrade.db
{"db":"/srv/aegis/pre-upgrade.db","integrity":"ok","tokens":1,"policies":0,"queries":0,"audit":2}
$ aegisctl store check --db /srv/aegis/torn.db
{"code":"store_failed","detail":"storage: ping /srv/aegis/torn.db: database disk image is malformed (11)","ok":false}
aegisctl: storage: ping /srv/aegis/torn.db: database disk image is malformed (11)
exit=5
```

## 2026-12-09 — `sha-53b876e…` and later: a policy scoped to a rule no client binding produces is refused at create

**Before:** a create whose rules named a client scope the compiler could not honour was stored, and
every publish after it failed to compile — one accepted request wedged the whole policy plane.

**Now:** the create is refused before the write, and the refusal names the scope.

```
$ go test -count=1 -run 'TestADisjointRuleScopeIsRefusedBeforeTheWrite|TestAnUnknownRuleTagIsRefusedBeforeTheWrite' ./internal/app -v
=== RUN   TestADisjointRuleScopeIsRefusedBeforeTheWrite
--- PASS: TestADisjointRuleScopeIsRefusedBeforeTheWrite (0.14s)
=== RUN   TestAnUnknownRuleTagIsRefusedBeforeTheWrite
--- PASS: TestAnUnknownRuleTagIsRefusedBeforeTheWrite (0.15s)
PASS
ok  	github.com/nextgridit-team/aegis-dns/internal/app	0.293s
```

The client-scope boundary this enforces — a rule can only be scoped to a tag the resolver's
`clients[]` actually produces — is described in `docs/runbooks/agent-incident-response.md`.

## How this file is kept

An entry is added when a change alters something an operator can observe from outside the process:
a start-up refusal, a log line, an API object, a file mode, an exit status, an answer. Changes to
internal tooling and to prose appear here only where they change a message an operator reads. Each
entry carries the command that shows the behaviour and the output that command produced on the tree
it was written from; where a figure will differ on another host (a byte count, a duration) the entry
says so instead of presenting it as a constant.
