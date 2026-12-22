# External evidence model

This document designs the intake half of the threat-correlation pillar: how endpoint,
firewall and web-application events from other systems become evidence this product can
correlate with its findings. It defines the record, how a submitted identity becomes one of
this deployment's clients, how evidence joins to findings, the scope that permits
submission, and the limits that keep the intake small. Nothing here is code yet; the issues
that follow it build the intake one surface at a time.

The detection design (docs/design/detection.md) closed by naming this one as its
extension point: correlation consumes findings alongside external evidence, and extends that
model rather than changing it. Everything below assumes the finding as it is defined there
— in particular that a finding carries `client_id` and `client_tag`, never a source
address, because the query log records identity rather than addresses.

Two boundaries hold the whole design; every section below rests on one of them:

- **Evidence is a claim, not an authority.** An external system is a witness. Its events
  arrive as untrusted input, are validated and bounded at the boundary, and are stored only
  as far as they help an operator judge a DNS finding. Evidence never mints a policy, never
  blocks a name, and never rewrites a finding — the boundary the detection design draws
  around detectors applies to witnesses too, for the same reason: a finding that outside
  input could inflate is a finding an attacker with a feeder credential could inflate.
- **This product is not a log store.** It accepts the evidence it needs to judge a DNS
  finding and exports the rest. Every limit below — the record's smallness, the batch cap,
  the rate, the retention window — exists to keep that line honest. What crosses it is the
  distillation; the full event stays at the source, reachable through the identifiers the
  record carries.

## The record

A record is one external event, reduced to what can correlate. Fields:

| Field | Meaning |
| --- | --- |
| `source` | Which class of external system the record came from: `edr`, `firewall` or `waf` — an enumeration, never a vendor string |
| `source_event_id` | The submitter's own identifier for the event, opaque to this product, unique with `source` (see deduplication) |
| `time` | When the event happened, at the source, in the source's clock (see clock skew) |
| `type` | What the source did: `alert` (it raised a conclusion), `block` (it denied or enforced something), `observe` (it recorded a fact) |
| `severity` | The source's own urgency, mapped to `low`, `medium` or `high` by the submitter |
| `entities` | One to eight typed values naming what the event concerns |

An entity is a `{type, value}` pair. The types are exactly the ones a DNS finding can be
joined to or explained by:

| Type | Names | Notes |
| --- | --- | --- |
| `client` | Who the event concerns on this network: a client address or a client id | The only entity resolved through this deployment's bindings (see below) |
| `host` | A hostname the source saw | Context in the correlated view; never a join key |
| `domain` | A registered name the source saw | Stored in the query log's normal form; a join key alongside client |
| `address` | A remote endpoint address | Not resolved through bindings — a destination is not a client, and the submitter's type choice is the claim |
| `url` | An absolute `http`/`https` URL | Bounded; its host is compared against domains at correlation time, never trusted as one |

The record is deliberately this small and deliberately carries no free text: no process
names, no file hashes, no user names, no rule identifiers, no vendor field sets, no
payloads. The type, severity and entities are the summary, and they are chosen so every one
of them either joins to this product's own data or explains the join to an operator. The
full event remains in the source system, and the record's `source` plus `source_event_id`
are the coordinates for going back to it. A record that named nothing would be rejected —
evidence that names nothing cannot correlate — and a record that tries to carry more than
the distillation is rejected for the same reason the size caps exist: an intake that
accepts everything is a log store with extra steps.

Severity and type are enumerations on purpose. A numeric score whose arithmetic no one can
replay is decoration, and a fixed vocabulary is checkable in a test — the same discipline
the finding model applies to its `severity` and `confidence` bands.

## From submitted identity to client

External systems name machines the way they see them: an address, sometimes an inventory
id. This product's findings name clients the way the query log does: a binding id and tag,
resolved when the query was answered. The mapping between the two is the client binding
table the deployment already maintains.

- **The `client` entity is resolved at intake through the same bindings the resolver
  answers with.** The management daemon already loads the resolver's configuration for its
  `clients[]` bindings and applies the same most-specific-prefix rule the answer path
  applies; the intake uses exactly that index, replaced wholesale on reload. An address
  inside a binding's prefix becomes that binding's `client_id` and `client_tag`; a
  `client` entity whose value is an id is matched against the known binding ids directly.
- **The resolution is stamped, not recomputed.** The stored row carries the resolved
  `client_id` beside the entity values it was submitted with. Bindings change — addresses
  are reused, prefixes are reassigned — and re-resolving an old address at read time would
  silently re-attribute old evidence to whichever client holds the address now. The stamp
  is the fact as of intake, which is the only fact the mapping ever had.
- **An unknown client is a value, not an error.** An address no binding contains, or an id
  no binding declares, stores the row with no client mapping and keeps the raw entity as
  submitted. The precedent is the unbound query: the recorded row stores empty client
  fields rather than a guessed owner, and evidence behaves the same way — no second
  system's naming is allowed to invent an attribution this product's own resolver never
  made. Such a record still correlates on its other entities; it simply never matches a
  finding on client. When the operator adds the binding, evidence submitted afterwards
  maps; evidence submitted before does not, and that asymmetry is the stamp rule stated
  from the other side.
- **Canonicalisation happens once, at intake.** Domains are lowercased and
  trailing-dot-stripped into the query log's normal form; addresses are parsed and stored
  in canonical form — 4-in-6 addresses folded to IPv4, as the client index already folds
  them, and zone identifiers dropped, so the same endpoint always stores the same value;
  hosts are lowercased; URLs are validated as absolute `http`/`https` URLs. What is stored
  is the canonical value, so no later comparison depends on the submitter's spelling.

## Submission and the scope

A fourth scope, `evidence`, permits exactly the intake and nothing else. It sits outside
the authority ladder rather than inside it: the existing chain (`read` ⊂ `respond` ⊂
`admin`) is unchanged, `evidence` implies nothing — not even `read` — and only `admin`
implies it, because admin is every mutating surface. A feeder credential holds `evidence`
alone: an appliance or agent that submits events can neither read the query log nor the
findings, nor touch a policy. A submitter's compromise exposes an intake, not the store's
contents. The scope's definition is added wherever the ladder is documented in the same
change that adds the route — the auth comments, the OpenAPI security description and the
credential runbook — because a scope whose definition quietly outgrows its documentation
is contract drift; a scope documented anywhere other than the change that adds its route
is a scope nobody agreed to.

A scope rather than a per-source shared secret, because the credential model already
exists with audit, rotation, listing and revocation, and because one credential per
submitter is one audit line per submitter — no new secret store to design.

The intake is one route: `POST /api/v1/evidence`, scope `evidence`, body an array of
records. The response reports each record's verdict — accepted, duplicate or rejected with
a reason — so a batch is not all-or-nothing and a submitter can correct one bad record
without resending the batch. The MCP face is `evidence.submit` with the same method and
the same answers, one tool per method, as parity requires. The route bounds its body the
way every route does, and one record's failure never fails its neighbours.

Submission is audited per accepted batch: who submitted, how many records, how many
rejected and why — counts, never field values, in the log line.

## Limits

Every limit below is a management-plane flag with an environment form, validated at
start-up like the retention windows: a cap applied by mistake is a change nobody agreed to.

| Flag | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `-evidence-window` | `AEGIS_EVIDENCE_WINDOW` | `720h` | How long evidence is kept past intake (see retention) |
| `-evidence-max-batch` | `AEGIS_EVIDENCE_MAX_BATCH` | `100` | Most records one request accepts |
| `-evidence-max-entities` | `AEGIS_EVIDENCE_MAX_ENTITIES` | `8` | Most entities one record carries |
| `-evidence-rate-per-minute` | `AEGIS_EVIDENCE_RATE_PER_MINUTE` | `600` | Sustained records per minute per credential, burst equal to the batch cap |
| `-evidence-clock-skew` | `AEGIS_EVIDENCE_CLOCK_SKEW` | `5m` | How far into the future of the receiving clock a record's time may lie |
| `-evidence-correlation-tolerance` | `AEGIS_EVIDENCE_CORRELATION_TOLERANCE` | `15m` | How far outside a finding's window evidence still correlates |

- **Deduplication** is the `(source, source_event_id)` pair: the submitter's own event id
  is the natural idempotency key. A re-submitted pair is reported accepted as a duplicate
  and stores nothing new, so a submitter that resends after a timeout cannot double-count
  an event — and the intake response carries no secret, so a replay is safe. Submitters
  that cannot supply a stable id per event must synthesize one deterministically; an id
  that changes per submission turns the submitter into its own denial of service.
- **Size**: the route caps the request body; a record caps its entity count and every
  value's length (255 bytes, a URL 512). These are intake bounds, not storage policy —
  retention bounds storage.
- **Rate**: a per-credential token bucket, sustained rate with a burst equal to the batch
  cap. Excess is refused with 429 and counted per credential in the status read; a
  submitter that floods is visible as a counter, never as unbounded rows.
- **Clock skew**: a record dated further into the future of the receiving clock than the
  skew bound is rejected as invalid, because future evidence would correlate with behaviour
  that has not happened. Past-dated records are accepted regardless of age — their window
  simply matches nothing, and retention prunes them. The correlation tolerance must be at
  least the skew bound, validated at start-up, because a record within the bound may still
  be dated ahead of the event it describes by up to that much.
- **Hostile field values**: the record is foreign input and is treated as one end to end.
  Every field is validated at the boundary — enumerations reject unknown values rather
  than defaulting them, every value must be valid UTF-8 with no control characters and
  within its length cap, URLs must parse, addresses must parse. Stored values are data,
  never instructions: they are written through parameterised statements like the rest of
  the store, answered as values in API responses, and never logged at info level or above
  in any form. There is no free text in the record precisely so there is nowhere to hide
  prose a downstream consumer might mistake for instruction.

## Correlation

Correlation is computed when a finding is read, not by a background pass. No second writer
exists, no state is kept to bound, and a restart cannot double-count anything — the same
read-time discipline the finding model applies to `evidence_rows_retained`, and for the
same reason: a fact about rows that already exist is a read, not a write.

A finding's detail gains a corroboration section, listing the evidence that matches:

- **Join keys are client and domain.** Evidence correlates with a finding when its
  stamped `client_id` equals the finding's, and — for a finding whose `domain` is set —
  its domain entities overlap the finding's: the exact normal form, or a name beneath the
  finding's parent when the finding is domain-level. A finding with an empty `domain`
  (the per-client detectors) correlates on client alone within the window. Host, address
  and URL entities are context shown beside a match, never join keys: a host name or a
  remote address has no counterpart in a DNS finding, and matching on them would be
  noise wearing the shape of a signal.
- **The time window** is the finding's `[first_seen − tolerance, last_seen + tolerance]`,
  with the tolerance a flag, default 15 minutes, at least the clock-skew bound. Evidence
  inside the window corroborates; evidence outside it does not, even for the same client
  and domain — "around the same time" is part of what a match means.
- **Confidence is reported, not written.** Corroboration does not change the finding's
  stored `confidence` or `severity`. Those belong to the detector that measured them; the
  finding is a record of a measurement, and a stored field an external submitter could
  move is a stored field an attacker could move. What correlation changes is what the
  operator sees beside the measurement: a corroboration block with the count, the
  distinct sources, the severities, and the records themselves, behind the same `read`
  scope as the finding. An operator reading a corroborated finding holds both facts — what
  the detector measured, and what external systems claimed in the same window — and
  weighs them as a person, the same position in the loop every other part of this
  product puts the operator in.
- **Every match is explainable from stored fields.** The block names, for each matched
  record, which entity matched on which value: the submitted client entity and the
  binding it resolved to at intake, the domain normal form, the window bounds the record
  fell inside. The source and `source_event_id` are right there for retrieving the full
  event from the source system. There is no score whose arithmetic cannot be replayed
  from the rows — the corroboration block is the join, printed.

## Storage

One additive, numbered migration at implementation time — the next free number after
merging main, as every migration is numbered — creates the tables:

- `evidence` — one row per record: `source`, `source_event_id`, `time`, `type`,
  `severity`, the stamped `resolved_client_id` and `resolved_client_tag`, and
  `stored_at` (intake time, this product's clock). `UNIQUE(source, source_event_id)`
  makes deduplication a constraint rather than a hope. Indexed on
  `(resolved_client_id, time)` for the join.
- `evidence_entities` — one row per entity: the parent's id, `type`, and the canonical
  `value`. Indexed on `(type, value)` so the domain join is an index hit, not a scan.

Retention prunes both as one target, `evidence`, in the same bounded batch pass as the
other tables, keyed from `stored_at` — this product's clock, not the source's, so a source
with a broken or hostile clock cannot extend how long its records are kept. A prune emits
the existing `retention.pruned` event with the evidence table in its payload, and reports
in the status read beside the other targets. Parent rows and their entities are removed
together; neither is ever left orphaned.

An event per accepted record, `evidence.received`, carries the record's fields on the
existing bus — a webhook subscriber can build on it, and the intake's rate bounds bound the
event rate with it.

## Privacy

A DNS query log is a record of what people do, and the finding model minimises at every
step: findings carry the binding id and tag, never an address. Evidence is the one place
this product stores client addresses, and the design owns that difference rather than
hiding it:

- **The address is the join key's origin.** A match that said "this record resolved to
  client `lan-3rd-floor`" without naming the address it resolved from could not be
  checked by anyone, including the operator who owns the binding. The raw entity stays
  beside its stamp so every match explains itself; an intake that discarded the address
  would be an intake whose mapping had to be taken on faith.
- **Bounded lifetime.** The window prunes evidence like every other target, from
  `stored_at`; a window is a deletion, not a filter, and the copy taken before lowering
  one is the record. An operator who wants addresses held shorter than the finding
  summaries they corroborate can set exactly that.
- **Log discipline.** The intake logs counts, sources and verdicts — never entity values,
  addresses or domains, at info level or above.
- **Scope.** Evidence rows appear only inside finding reads and the evidence surface
  itself, behind `read`; the `evidence` scope grants no read of anything, so a feeder can
  feed without learning what anyone queried.

## What this document does not decide

- The exact shapes of the implementing routes and tools, their OpenAPI entries, the
  contract-version bump and the migration number — those belong to the issues that build
  the intake, one surface per issue, with their own parity and contract work.
- Per-vendor adapters. The vendor-neutral record is the contract; mapping a specific
  EDR, firewall or WAF onto it is submitter-side documentation, not this product's code.
- Anything in the active-response pillar. Corroborated findings are still just findings:
  a person, or an agent acting for one, composes a response through the policy service,
  where scope checks, preview, approval, audit, expiry and verification apply.
