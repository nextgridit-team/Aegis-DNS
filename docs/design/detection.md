# Detection pipeline and finding model

This document designs the behavioural detection pillar: where detectors run, what they
read, what they keep, and what a finding is. It is the shared shape several planned
detectors are written against; the issues that follow it implement one detector at a time.
The runtime this document designs — bounded passes over the query log behind a durable
cursor, with the bounded state and the restart replay — has shipped; the
subdomain entropy, DGA-like name, beaconing, DNS tunneling, subdomain breadth and new-destination detectors, the finding
model with its merge, and the findings routes and tools have shipped too. The other detectors, the
detector list, and the `finding.raised` and `finding.updated` events have not, and a finding that closes
itself emits no event yet.

Two boundaries hold the whole design; every section below rests on one of them:

- **Detection is observation, not enforcement.** A finding is evidence for an operator.
  The only path from a finding to a blocked name is a person, or an agent acting for
  one, creating a policy through the existing policy service, with its scope checks,
  preview, approval, audit, expiry and verification. No detector calls the policy
  service, and no finding carries a rule. Automatic enforcement is out of scope and
  stays off.
- **Detection is a management-plane consumer.** It reads the recorded query log after
  the fact and adds nothing to the answer path. The resolver does not know it exists.

## Where detection runs

Detection runs in the management plane process, as a periodic pass — the same shape as
the expiry and retention sweeps that already run there. Each pass:

1. Reads recorded queries from `query_log` through the storage seam, in row-id order
   (the order the drain wrote them), starting after a **durable cursor** stored in the
   database.
2. Hands each batch to every enabled detector.
3. Merges the detectors' candidate findings into the findings table and publishes the
   resulting events.
4. Advances the cursor in the same transaction that writes the findings.

| Situation | What a client's DNS answers do | What detection does |
| --- | --- | --- |
| Pass is slow (batch or interval limits) | Unaffected | Findings arrive late; the lag is visible as cursor age in the status read |
| Detector state is full | Unaffected | Evicts and counts; never grows without bound |
| Detection is stopped or disabled | Unaffected | Findings pause; the query log keeps being written by the drain |

Isolation is structural, not conventional:

- The resolver (`cmd/aegis-dns`, `internal/dns`) gains no import and no field. The
  `data-plane-isolation` deny list in the lint configuration gains the detection
  package when it is created, so an accidental import fails the build rather than a
  later review.
- Detection reads rows the drain already wrote. It never subscribes to the event sink,
  never reads the unix datagram socket, and never shares a lock with the answer path's
  processes.
- One pass does bounded work: at most one batch of rows (a configured cap) and at most
  one findings write per tick. A pass that cannot finish in its interval is simply
  late on the next tick; passes never queue up behind each other.
- The worst case a detector can produce is a wrong or late finding. It cannot change
  resolution, because nothing it can reach is on the answer path.

## The finding

A finding is one detector's statement that one client's behaviour toward one domain
crossed thresholds it can name. Its fields:

| Field | Meaning |
| --- | --- |
| `id` | Stable identifier, `det_` prefix plus random hex, minted once when the finding opens |
| `detector` | Dotted detector name, e.g. `tunnel.label_shape` |
| `detector_version` | Version string of the detector logic and threshold set that produced it, so a finding names the code that judged it |
| `client_id` | The binding id recorded with the query; empty for an unbound source — a case no planned detector produces (see below) |
| `client_tag` | The client tag recorded with the query; empty for an unbound source, likewise not produced by the planned detectors |
| `domain` | The registered name the finding is about: the parent domain for a domain-level detector (`tunnel.label_shape`, `breadth.parent_labels`, `destination.new_for_client`), the exact name for a name-level detector (`beacon.fixed_interval`, `block.repeated_attempts`), and **empty** for a detector that measures the client as a whole (`dga.nxdomain_run`, `frequency.client_rate`, and `destination.new_for_client` for many new domains at once). Empty is one finding per client, never one per name — a run of distinct random names must not become one finding per name |
| `window_seconds` | Length of the evaluation window the measurements cover |
| `first_seen`, `last_seen` | When the behaviour was first and last observed, taken from the records |
| `occurrences` | How many passes merged into this finding (see below) |
| `severity` | Operator-facing priority: `low`, `medium` or `high` |
| `confidence` | Evidence strength: `low`, `medium` or `high` — which threshold band the measured values fell into |
| `status` | Lifecycle: `open`, `acknowledged` or `closed` |
| `evidence` | Array of `{metric, value, threshold, comparator}` — every measured value with the threshold it crossed. An entry may add `examples`: at most three labels or names, for a measurement a number alone does not let an operator judge |
| `coverage` | `complete`, or `partial` when records were dropped inside the window (see below) |
| `evidence_rows_retained` | `true` while the query log still holds the rows in the finding's window; `false` once retention has pruned past it |
| `opened_at`, `closed_at`, `close_reason` | Lifecycle timestamps; `close_reason` is `quiet`, `operator` or empty |

Both `client_id` and `client_tag` come from the query log unchanged. The recorded
query carries no source address — the resolver resolves an address to a tag when it
answers and records only the identity — so a finding cannot hold one either. Under
the seven planned detectors every finding carries a client: each of them keeps
per-client state and skips records with no binding rather than treating "unbound"
as one giant client, so the empty client fields are reserved for a future detector
that is not per-client — and that detector must solve the merge the same way,
because "unbound" would be one giant client at the finding level too.

`severity` and `confidence` are separate on purpose: severity answers "how urgently
should an operator look", confidence answers "how sure is the measurement". Both are
enumerations rather than numbers, and each detector defines the bands it assigns with
the band thresholds listed in its `evidence` entries — a score whose arithmetic is
not defined anywhere is decoration, and a band is checkable in a test.

### How repeats merge into one finding

The merge key is `(detector, client_id, domain)`. When a detector raises a candidate
that matches an existing finding in state `open` or `acknowledged`:

- `last_seen` advances to the newest record in the occurrence;
- `occurrences` increments once per pass that merged;
- `severity` becomes the maximum seen across merged occurrences, so an operator who
  arrives late still sees how bad it got, while `evidence` carries the latest
  measurements, and `confidence`, `coverage`, `window_seconds` and `detector_version` go with it;
- no new row, no new `id`, and no `finding.raised` event — the repeat is an update.

When the behaviour stops for longer than the quiet-close interval, the finding closes
itself (`close_reason: quiet`) and emits `finding.closed`. Behaviour that resumes
after that opens a **new** finding, because "still going" and "started again" are
different facts. A closed finding is immutable history; reopening is not an
operation.

An operator can mark a finding as *expected*. A mark is a row of its own with the finding's key and severity, a
note and an expiry of at most 90 days. The merge reads it in the transaction of the pass: with no live finding for
the key, a candidate at or below the marked severity is counted on the mark and opens nothing. A live finding always
takes its repeats first, so one that rose above its mark stays whole. The number of marks is capped, and one more is
refused: evicting a mark would raise a finding nobody asked about. An expired mark covers nothing from that moment;
a job then removes it and records the expiry.

The findings table is therefore bounded by behaviour, not by query volume: a client
that beacons for a month produces one finding with a high occurrence count, not a
million rows — and a per-client detector, whose `domain` is empty, holds one finding
per client by the same rule, so a run of distinct random names is one finding with a
high occurrence count rather than a row per name.

## Detectors and bounded state

A detector is a deterministic function from ordered records to candidate findings.
The shape, in Go terms the implementation will follow:

```go
// Detector is one behavioural test over recorded queries.
type Detector interface {
    // Describe names the detector, its version, and the state it keeps.
    Describe() Descriptor
    // Observe consumes one pass's records, in recorded order, and returns
    // candidate findings. It reads no clock, touches no store, and calls no
    // other package: everything it needs is in the arguments.
    Observe(batch []Record, now time.Time) []Candidate
}
```

Rules every detector obeys:

- **No clock, no store, no network.** The pass hands each detector the records and
  `now`; a detector that reads the wall clock cannot be tested, and one that writes
  during Observe is not a detector but a second service.
- **Deterministic.** The same records, thresholds and state produce the same
  candidates. The clock is an argument for exactly this reason.
- **Evidence or nothing.** A detector returns candidates with measured values; it
  never mutates policy, publishes events, or writes rows. Merging, event publication
  and persistence belong to the pass, once, so every detector gets identical
  lifecycle handling instead of its own.
- **New file, new package.** Detectors live in a new management-plane package
  (`internal/detection`), the service layer gets a new `findings.go`, and the storage
  seam gets new files — the policy and storage files that already exceed a thousand
  lines grow no further.

### Bounded state: cap, eviction, drop counter

Every per-client or per-domain structure a detector keeps states its bound in three
parts, and all three are reported per detector in the status read:

1. **A cap** — the maximum number of entries (clients tracked, domains tracked,
   distinct labels held per domain).
2. **An eviction rule** — least-recently-active first. Eviction is the only response
   to a full structure; a detector never rejects records and never grows past its
   cap.
3. **A drop counter** — how many records or entries were consumed by a full
   structure. A client that queries random names must not grow memory without limit;
   it instead shows up as a counter next to the cap that was hit.

The caps are per detector: each detector's structures enforce the configured cap on
their own, evict and count on their own, and one detector's pressure never evicts
another detector's state. The total stays bounded by the cap times the number of
enabled detectors, which the status read makes visible because every detector
reports its own cap, evictions and drops.

Two shapes cover the planned detectors, and both are bounded by construction:

- **Fixed bucket rings** for time windows (per-client query counts, inter-arrival
  times). A ring of N buckets over a window is N integers regardless of how many
  queries the client made; the cap is on the number of rings (clients tracked),
  not on the samples in them.
- **Capped label sets** for per-domain distinct-name tracking. Exact counting up to
   the cap; a parent domain whose set is full is marked *saturated* in the finding's
   evidence (`distinct_labels` carries `>= cap` and the value is the cap), so the
   report is honest about being a floor rather than silently wrong. No sketch,
   probabilistic or otherwise, is introduced: an exact count that reports its own
   saturation is preferable to a new dependency.

### Restart, warm-up and dropped records

**The cursor is durable.** The read position lives in the database, written in the
same transaction as the findings of the pass that advanced it. A restart resumes
after the last committed pass; a pass that crashed mid-flight left nothing, because
its transaction did not commit. A restart therefore reprocesses no committed row as
a finding: the warm-up replay below is state-only, so no merge, occurrence count
or event ever happens twice for the same rows.

**Detector state is memory, rebuilt by replay — state only.** Windows and baselines
are not persisted; on start-up the sweep replays up to one evaluation window of
already recorded rows through the detectors (bounded by a row cap), because the
query log is the source of truth and the rows are there. The replay is state-only:
a row at or behind the durable cursor may rebuild a window or a baseline, but any
candidate a detector returns for it is discarded — merges, occurrence counts and
events come only from rows past the cursor. Without that rule a deterministic
detector would return the same candidates for the replayed rows it had already
merged before the restart, and every restart would double-count the replayed window
into `occurrences` and emit `finding.updated` for behaviour that did not continue.
A detector whose baseline needs more history than the replay could supply — because
the row cap hit, or because retention already pruned the rows — enters **warm-up**:
it records state, reports `warming` in the status read, and raises no findings until
its minimum baseline age is present.
**Two baselines are stored.** The new-destination detector learns for a week or more, which no replay can
cover. What it learned is written to `detection_memory` in the transaction that moves the cursor, so the
two always match, and read back before the replay. The rows are bounded by the detector's caps, and an entry
is rewritten about once a day for a domain and once an hour for an active client. The subdomain breadth
detector stores the names of sweeps it raised, because a sweep that comes back every night or week is
otherwise new each time.
A detector that cannot yet see its baseline is a detector that would fire on
ordinary traffic, so warm-up is a safety property, not an inconvenience.

**Dropped records make measurements floors, not lies.** The query-log handoff is
counted, not journalled — the sink drops the newest record when its buffer is full
and publishes the count, and the drain counts the rows it could not write. The pass
snapshots the drop counter each tick; when it rose between passes, every finding
raised in that pass carries `coverage: partial` with the drop delta, because a
frequency measured over a period with known loss is a lower bound on the real one.
The finding is still raised — a tunnel visible over an undercounted window is still
a tunnel — but the operator can see the measurement's floor before acting on it.

## Surfaces

The rules that already bind a route bind these: REST and MCP call the same
`app.Services` method, one tool per method, and the router, `docs/openapi.json`,
`docs/public-contract/route-table.json`, `docs/public-contract/parity-audit.json`,
the MCP tool table and the contract version in both fixtures change in the same
change that adds them.

### REST routes

| Route | Scope | Meaning |
| --- | --- | --- |
| `GET /api/v1/findings` | `read` | Page findings newest-first; filters: `detector`, `client_id`, `status`, `since`, `until`, cursor and limit |
| `GET /api/v1/findings/{id}` | `read` | One finding |
| `POST /api/v1/findings/{id}/status` | `respond` | Set `acknowledged` or `closed` with a note; audited, idempotent by request id like the other mutating routes |
| `POST /api/v1/findings/{id}/expected` | `admin` | Mark a finding as expected, with a note and an optional `ttl` |
| `GET /api/v1/expected-findings` | `read` | Page the valid marks with their repeat counts |
| `DELETE /api/v1/expected-findings/{id}` | `respond` | End a mark early |
| `GET /api/v1/detectors` | `read` | Every detector: name, version, enabled, thresholds in effect, warm-up state, state caps, evictions and drop counters |

`POST /api/v1/findings/{id}/status` is the first route whose static scope is
`respond`. Until now that scope has appeared only as the alternate scope on
temporary-policy creation, and it is documented as permitting temporary, expiring
incident-response policies — never permanent policy or configuration.
Acknowledging or closing a finding is incident response on evidence, and weaker
than the blocking a respond credential can already do, so the route keeps
`respond`; and because a scope whose definition quietly outgrows its documentation
is a contract drift, the change that adds this route widens the scope's definition
in the same PR — the auth comments, the OpenAPI security description and the
credential runbook all name acknowledging and closing findings.

Setting a mark is `admin`, although it touches no policy. It keeps a detector silent for weeks, which is what an
intruder with a `respond` credential would want, or what a name written by an attacker could talk an agent into.
Removing a mark only brings behaviour back into view, so it stays `respond`.

`acknowledge`/`close` is one route with a body rather than two, because the two
operations differ only in the target state and the note. There is deliberately no
route that turns a finding into a policy: an operator composes one through the
existing policy routes, where scope checks, preview, approval and audit apply. The
active-response pillar may later add a convenience that pre-fills a policy from a
finding, and it will go through the same policy service method — a finding that
could mint enforcement on its own would break the boundary this design is built on.

### MCP tools

`findings.list`, `findings.get`, `findings.set_status`, `findings.mark_expected`, `findings.list_expected`,
`findings.remove_expected`, `detectors.list` — one per
service method, same arguments, same answers as REST. An agent that can read the
query log can read findings; an agent that can respond can acknowledge or close one.

### Events

Dotted lowercase names on the existing bus, payload the producer's own structure:

- `finding.raised` — a new finding opened (not on repeats; a repeat is an update).
  Payload: id, detector, version, client fields, domain, severity, confidence,
  evidence array, first_seen.
- `finding.updated` — one per pass that merged occurrences into an open finding:
  id, last_seen, occurrences, severity. A pass that merged nothing emits nothing,
  so this event means "the behaviour continued".
- `finding.closed` — id, reason (`quiet` or `operator`), closed_at.

### Configuration

Management-plane flags on the daemon, each with an environment form, following the
retention settings' pattern:

| Flag | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `-detection-interval` | `AEGIS_DETECTION_INTERVAL` | `1m` | Pass cadence |
| `-detection-batch` | `AEGIS_DETECTION_BATCH` | `5000` | Most rows one pass reads |
| `-detection-enabled` | `AEGIS_DETECTION_ENABLED` | `true` | Master switch; off stops the pass and clears warm state |
| `-detection-quiet-close` | `AEGIS_DETECTION_QUIET_CLOSE` | `24h` | How long without repeats before a finding closes itself |
| `-detection-finding-window` | `AEGIS_DETECTION_FINDING_WINDOW` | `720h` | How long a closed finding is kept after `closed_at`; open and acknowledged findings are never pruned |
| `-detection-max-clients` | `AEGIS_DETECTION_MAX_CLIENTS` | `4096` | Per-detector cap on entries keyed by client: each detector's per-client structures hold at most this many clients, evicted and counted separately per detector |
| `-detection-max-domains` | `AEGIS_DETECTION_MAX_DOMAINS` | `16384` | Per-detector cap on entries keyed by parent domain, likewise separate per detector |

Of these, the runtime merge shipped `-detection-enabled`, `-detection-interval`,
`-detection-batch`, `-detection-max-clients`, `-detection-max-domains` and
`-detection-warmup-rows` — the warm-up replay's row bound, which the table above left
implicit. `-detection-finding-window` came with the findings store and `-detection-quiet-close`
with the merge. `docs/runbooks/detection.md` is the operator runbook for what shipped.

Per-detector thresholds and enable switches are flags of the same shape
(`-detection-tunnel-enabled` and so on), defaulted per detector in the
sections below, so a deployment tunes one detector without re-tuning the rest. All
of it validates at start-up and fails to start on a nonsensical value, before the
store is opened — the same refusal the retention windows get, for the same reason:
a window or cap applied by mistake is a change nobody agreed to.

The finding window must be at least the quiet-close interval (a finding that closes
itself after a day cannot be kept for an hour) and is validated with the query
window in view: a finding window longer than the query window is legal and useful —
findings are meant to outlive the raw queries they summarise, the same way the audit
log does.

### Retention and storage

One additive, numbered migration — the next free number at implementation time —
creates two tables and extends one check:

- `findings` — the rows above, indexed on `(status, last_seen)` and `(client_id,
  last_seen)`;
- `detection_cursor` — one row, the pass's durable read position;
- the retention target check gains `findings`, so the existing sweep prunes it as a
  third table and reports it in the status read beside the other two.

The prune key is `closed_at`, and open and acknowledged findings are never pruned:
a finding that is still live cannot age out from under the operator reading it. An
open finding reaches `closed_at` by quiet-close first and then ages out — a client
that beacons for a month holds its finding open, and therefore unprunable, for the
month, and its retention window starts only after it closes. Closed findings are
pruned oldest-past-cutoff first by the same bounded-batch pass as the
other tables, and a prune emits the same `retention.pruned` event with target
`findings`. There is no "never prune" default here, unlike the audit log, and the
reason is the privacy section: a finding names a client, and a store that names
clients does not default to keeping them for ever. An operator who wants longer
history sets a longer window; the copy of the store taken before a change is the
record.

After the query log prunes the rows a finding summarises, the finding keeps its
measured values and its window — that is the point of storing aggregates rather
than copying rows — but the raw evidence is gone, and a finding read then says so:
`evidence_rows_retained: false` when the finding's window is older than the oldest
query row.

### Status

`GET /api/v1/status` gains a `detection` section: enabled, the cursor's age (how
far behind now the last processed record is), the last pass's timing, and per
detector the warm-up state, caps, evictions and drop counters. An operator reading
it can tell "quiet" from "stopped" from "backed up" — the same three-way answer the
retention section gives for pruning.

## Privacy

A DNS query log is a record of what people do. Detection reads it and produces a
smaller, more pointed record of the same kind, so the design minimises at each
step:

- **No new collection.** Detection adds no field to the answer path and no column
  to the query log. It reads what the deployment already records, and the client
  identity it holds is the binding id and tag the resolver resolved at answer time
  — never a source address, which the query log does not store.
- **Aggregates, not transcripts.** A finding holds measured values (counts, rates,
  distinct-label totals, interval statistics), not the query rows that produced
  them. The one exception is `examples`, at most three subdomains or failed names, because
  an operator cannot tell a payload from a host naming scheme, or generated names from
  dead links, by a count. The join back to raw rows is by window and client while the query log
  still holds them, and is reported as gone once it does not.
- **Bounded lifetime.** The finding window defaults to 30 days and is pruned by the
  same sweep as the query log. A window is a deletion, not a filter; what a prune
  removed is gone, and the copy taken before lowering a window is the record.
- **Log discipline.** The pass and the detectors log counts, detector names and
  finding ids — never client identifiers or query names, at info level or any
  level above it. The client and domain values travel in the finding rows, the
  API answers and the event payloads, which is where the platform already puts
  them: behind `read` scope for the API, and on the bus for event subscribers.
- **Scope inheritance.** Finding reads sit behind the same `read` scope as the
  query log they summarise; a credential that cannot read recorded queries cannot
  read findings about them.

## Planned detectors and false-positive handling

Seven detectors are planned for this pillar. Each names what it measures, its bounded
state, and — the part a behavioural detector lives or dies by — the ordinary
traffic it could be confused with, and what keeps it quiet there. Defaults aim at a
low false-positive rate, not maximum sensitivity: a detector that cries wolf is
switched off, and a silent one can at least be tuned up. Every threshold is a flag.

### Subdomain entropy (`entropy.subdomain_labels`)

Measures, per client and registrable domain: distinct subdomains that read as generated text.
Raw entropy is not the test, because a long readable label has more of it than a short random
one. Each label gets a log-likelihood ratio, in bits, between the vowel, consonant and digit
transitions of words (measured over 23 languages) and characters drawn from an encoding
alphabet, and an entropy ratio against what random text of its length would have. The
finding's `domain` is the registrable domain. State: a capped label history per (client,
domain), and a capped history per domain of which client asked for a label first.

- *Hashed content hosts* are asked for again as answers expire, and by more than one client.
  A label seen again by the same client a minute later, or by another client, is a host and
  stops counting. Domains on the public suffix list's private section, where many content
  hosts live, have no subdomain to score at all.
- *Reversed addresses, counters and dates* are made of short or all-digit runs, which carry
  no evidence. No zone is excluded by name.
- *Internationalized names* are decoded first and scored on what is left in ASCII, and only
  when they decode to one script, so the prefix cannot disguise a payload.
- *Hash lookup services* (hash blocklists, file reputation) are told apart by their answers:
  names of one digest length, mostly answered "no such name" with some positive answers among
  them. A tunnel's server answers every query alike, and one that sends data back cannot do it
  in negative answers.
- *Short-lived workload names* are told apart by form: a readable name with two short generated
  parts behind it, which leaves about ten bytes a query for a payload.

Labels with either explanation raise only when they fill the whole history, at low severity,
and the evidence names the context. Labels without one are judged by themselves first, so
ordinary names around a payload do not hide it. Neither form is proof, so severity never
reaches high here; the tunnel detector combines this signal with others.

### Tunnel indicators (`tunnel.label_shape`)

Measures, per client and parent domain: label length, label character-class mix
(hex or base32/base64-like), distinct-label volume under one parent, and the
record-type mix of the queries that carried them — only queries that were
answered count, and a channel that leans on TXT records is the stronger shape,
so TXT share and volume drive the severity. A subdomain asked for again after
the first minute is a name the client uses, not a chunk it is moving, and stops
counting as payload. The
finding's `domain` is the parent domain it measured. State: a
capped label set per (client, parent), evicted least-recently-active, with the
saturation rule above.

False positives it could fire on, and the handling:

- *Content delivery and update servers* publish long hashed subdomains
  (`avatars`, pull-through caches, package mirrors). Handled by requiring the
  compound signal — length plus character-class plus sustained distinct-label
  volume from the one client — rather than any one of them, and by a
  deployment-wide parent baseline: a parent whose subdomains look like this for
  enough distinct clients is infrastructure, and stops raising for everyone,
  rather than being compared against an absolute number.
- *ACME challenges* (`_acme-challenge` labels) are deliberately random. The
  well-known prefix is excluded by name before scoring.
- *Software that encodes session ids in subdomains* (some SaaS and VoIP) looks
  like one label per session, not hundreds per minute; the volume threshold
  over a window is what separates them, and it is set above that shape.

### DGA-like names (`dga.nxdomain_run`)

Measures, per client: the run of distinct, random-looking, non-existent names
(NXDOMAIN answers) queried in a window, scored on the registered label with the same
length-aware measure as subdomain entropy. A second, weaker shape needs no unlikely
names: many failed names that are also most of what the client asks for, which is how
names built from dictionary words show. It stays at low severity.
The finding's `domain` is empty — the run spans many unrelated names, and no one
parent can stand for it — so the merge key collapses it to one finding per client: a
run of a thousand distinct names is one finding with a high occurrence count, not a
thousand rows. State: per client, a capped history of failed registrable domains and one of
existing ones, and a capped deployment-wide map of domains that recently resolved.

- *Address-bar and search-engine mistyping* produces sporadic NXDOMAINs, not runs
  of distinct random labels; the detector requires a sustained run above a
  minimum rate.
- *Captive-portal and connectivity probes* use fixed names on fixed intervals;
  fixed names score low on distinctness and never form a run.
- *Dictionary words and short labels* score low by construction — evidence adds up along
  the label, so `cat` cannot look random.
- *Names local policy refused* read as NXDOMAIN to the client, but the recorded action says
  who answered; only allowed queries count.
- *Appended search suffixes and dead services* are one registrable domain, counted once.
  Reverse lookups and private-use suffixes are not registered names and are skipped.
- A domain that resolves successfully for *anyone* in the window is not counted
  in the run: a name the deployment's own traffic proves to exist is not a
  DGA candidate.

### Beaconing (`beacon.fixed_interval`)

Measures, per client and name: how closely recent intervals keep to their median, or to two
or three times it when a beat was missed, over many intervals and a minimum duration. The
finding's `domain` is the exact name. State: a capped list of recent contact times per
(client, name), and capped notes of when a name was first seen, which clients use it, and
which names of one registrable domain a client uses regularly.

- *Operating-system and application keepalives* (connectivity checks, telemetry agents, time
  sync) are exactly periodic. They are told apart by who else asks: a name several clients
  use does not raise, and a name two clients use raises only when it is **new** to the
  deployment. For one client, a new name raises at medium severity and an established one at
  low.
- *Services and open pages* refresh several names of one domain together. Two or more regular
  names under one registrable domain do not raise.
- *Record lifetimes*: behind its own cache a busy client asks again when the record expires,
  so the lifetime sets the interval. The query log does not hold lifetimes, and the detector
  asks for no new collection; an interval at or just above a usual lifetime is marked in the
  evidence and stays at low severity.
- *Sleep/wake patterns*: a gap far beyond the usual interval starts the history again.
- *Several names*: one schedule over a few names that only this client uses, under different
  registrable domains, raises for the client as a whole, with an empty `domain`. Names asked for
  together at each beat are a page or a feed reader and do not, and neither does a set in which one
  name is regular by itself. A stricter share of intervals must fit, because contacts at random
  moments look regular now and then. A script checking several sites in turn is not separable.
  State: a capped list of recent contacts with such names per client.
- *A single device of its make* has a beacon's timing and is raised at low or medium severity.
  Nothing in the query log separates the two.

### Subdomain breadth (`breadth.parent_labels`)

Measures, per client and parent domain: distinct readable host names asked for directly
beneath the parent in a window, against the broadest other client under the same parent. The
finding's `domain` is the parent domain. State: a capped set of names per (client, parent),
and per parent a capped history of which client asked for a name first and the breadth of the
broadest few clients.

- *Shared platforms and company hosts*: a name another client asks for does not count, and
  neither does one the client returns to twice. A client must be twice as broad as any other,
  so a platform where everyone meets many names does not raise.
- *Numbered hosts* (tile servers, shards, farms) are one name once the number is removed, as long as
  the numbers exist. When at least a quarter do not, the missing ones count by themselves and each
  vouches for one that exists. A walk over numbers that nearly all exist is missed: it looks like a
  farm.
- *Routine sweeps* raise once. The existing names a client met when it raised are stored and do not count in a
  later sweep, while new names always do. The rule is about names and not about the client or its usual number of
  names, because an intruder on the inventory server would hide behind either.
- *Generated labels* belong to subdomain entropy: a set whose text reads as generated on
  average does not raise here.
- *Monitoring, inventory and audit tooling* that sweeps readable names once, and a person who
  opens many tenants of one platform, can still raise. Nothing in the query log separates one
  sweep from a walk, so severity stays low unless most of the names do not exist.

### Query frequency (`frequency.client_rate`)

Measures, per client: query rate in fixed buckets against that client's own
rolling baseline, computed with robust statistics (median and median absolute
deviation, not mean and variance) so one burst neither poisons the baseline nor
hides in it. The finding's `domain` is empty — the detector measures the client,
not any name — so each client holds one frequency finding. State: a fixed bucket
ring per client, bounded by the client cap, not by query volume.

- *Boot and wake bursts* (a machine starting, a browser opening many tabs, a
  laptop resuming and re-resolving for every application) are wide, not deep:
  many distinct domains, few queries each. The rate test measures depth, not
  breadth — most of the window's minutes must each carry the traffic — so a
  wake burst reads as a burst, not a rate, and does not raise.
- *Scheduled jobs* (backups, indexers) spike on schedule; the baseline learns a
  repeating schedule within its window rather than treating every occurrence as
  an anomaly.
- *Day one*: a client with no baseline is in warm-up and raises nothing.

### New destinations (`destination.new_for_client`)

Measures, per client: in how many separate hours of a day it asked for a registrable domain that nobody in the
deployment asked for before. The finding's `domain` is that domain. State: two capped sets of domains, one
capped set of clients with their daily rhythm, and the hours of each client's new domains, all evicted
least-recently-active.

First-seen is the cheapest signal to collect and the easiest to be wrong about — new software, an update
server, a meeting link — so it raises nothing by itself. The hours count only when the client's past makes them
unusual: it is normally idle then and uses none of its usual domains, or it is a machine that runs around the
clock and hardly ever takes up a new domain. A standalone finding is always of low severity. The detector's
other use is to **enrich**: a finding of another detector about a client and a domain that is new gains evidence
and confidence, because a beacon to a never-before-seen name is the compound case.

- *Deployment-wide popularity* overrides per-client novelty: a domain that more than two clients ask for is not
  unusual because one more client started, and one that anybody used before is not new.
- *Names asked for once* cannot push out the domains in use: a domain moves to the second set on its second day.
  When a domain in use is evicted all the same, the detector learns again instead of calling it new later.
- *Warm-up* applies: for the first week everything is new, and nothing is reported. The same holds for a client
  that is new itself.
- *Many new domains in a short time* are judged for the client as a whole, against its own earlier days. Periods
  are counted and not domains, because one page loads content from dozens. A period with a lookup for a domain in
  normal use does not count, because a person returns to a search page and a program does not. A machine that runs around the clock and hardly
  ever takes up a new domain needs half as many periods, but also a dozen new domains in the same two hours.

### Repeated blocked attempts (`block.repeated_attempts`)

Measures, per client and name: how many times a client asks for a domain the policy blocks, and
over how long. The finding's `domain` is the registered domain of the asked-for name — a CNAME
block is attributed to the name that was asked for, not the target the policy refused to serve.
State: one bounded entry per client-and-domain pair, holding the first and last counted attempt,
the count, and the blocking rule ids seen; a pair the client stops asking for is evicted by the
window, not by the volume of other pairs.

A count is an *attempt*, not a query. An A and an AAAA for the same name, and the retransmissions
behind them, arrive within seconds and count once: a counted attempt is a new minute, at least a
quiet spell after the last one counted. A loop that retries every minute for hours is
persistence, whatever wrote it, and counts every time. Retry noise — a stub resolver's retransmit
cycle, an ad page behind a block list refreshing a few times an hour — stays under the threshold;
a contained client that keeps asking for the domain it always used raises, and the count, the
first and last seen, and the blocking rules travel as evidence on one finding per pair. The
finding's evidence carries the blocking rule ids as *examples of outside data*: what answered,
never an instruction to the reader.

- *One finding per pair*: the findings store merges repeats, so a run that outlasts the window
  re-raises the same client-and-domain finding with newer numbers, not a second finding.
- *Benign look-alikes*: an advertising page behind a block list (bursts inside one quiet spell,
  a page refresh apart), and any blocked answer a stub retried within its minute.
- *The rule the block came from* is evidence of what answered. A detector reads it, never obeys it.

### Shared handling

- **Corroboration raises severity.** Each finding names one detector, but the
  findings list is filterable by client, and an operator reading one finding sees
  the client's other open findings. Severity bands are defined per detector; when
  two detectors hold open findings for the same client and domain, each finding's
  next update escalates severity one band, because the compound case is the one
  worth interrupting a person for. Escalation is computed at merge time from
  rows that already exist, not by a second correlation pass.
- **Everything is tunable and visible.** Thresholds are flags; the effective
  values, the caps, the evictions and the drop counters are in the detector
  listing; the measured values and the thresholds crossed are in every finding.
- **Test traffic uses the reserved documentation spaces** (`*.test`, `*.example`,
  the documentation address ranges), as every test in this repository does.

## What this document does not decide

- Exact default threshold values beyond the bands named above; each detector's
  implementation calibrates them against synthetic fixtures and states the
  calibration in its tests.
- The active-response pillar: simulation, containment and enforcement
  verification build on findings, and are designed in their own issue.
- Threat correlation (the second pillar) consumes findings alongside EDR and
  firewall evidence; that design extends this model rather than changing it.
