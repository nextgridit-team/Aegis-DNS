# External evidence — operator runbook

This runbook is for the operator who points another system — an EDR, a firewall, a WAF — at
the evidence intake, and for whoever owns the credential that system holds. It describes
what the intake accepts, what one response promises, the scope a feeder credential carries,
and the bounds that keep the surface small.

This runbook is written against the images this tree builds (`make compose-build`) on a stack
started with `docker compose -p aegis-dns up -d`. The parts that vary by deployment — a token
id, an instant, a byte count — are written `…`, not invented. Blocks marked *abridged* show
the fields an operator acts on; no field is written that the output does not carry.

Three facts hold the surface together, and every section below is one of them:

- **Evidence is a claim, not an authority.** A record from outside is a witness. It is
  validated and bounded at the boundary and stored only as far as it helps an operator judge
  a DNS finding. It never mints a policy, never blocks a name, and never rewrites a finding
  — a finding that outside input could inflate is a finding an attacker with a feeder
  credential could inflate.
- **One submitter, one batch, one response.** Every record in a request gets its own verdict
  in one response: `accepted`, `duplicate`, or `refused` naming the field that failed. A
  record another submitter mis-authored does not sink the batch.
- **The intake key makes a resend safe.** The pair `(source, source_event_id)` is the key. A
  re-submitted pair is reported as a duplicate and stores nothing — not an error — so a
  submitter that resends after a timeout cannot error and cannot double-store.

## Minting a feeder credential

The intake needs the `evidence` scope — a satellite outside the authority ladder, not a rung
on it. A feeder can submit and nothing else: it implies nothing, not even `read`, so a
source outside this product can feed records without learning what anyone queried. Only
`admin` widens into it, so an admin credential's scope list carries `evidence` alongside the
ladder. Mint the credential as [Credentials](credential-lifecycle.md) describes:

```
$ aegisctl token create --agent-id edr-feeder --scope evidence
{
  "token_id": "tok_…",
  "secret": "…",
  "agent_id": "edr-feeder",
  "scopes": ["evidence"]
}
```
*Complete: those four fields are the whole object; `expires_at` is present only when a
lifetime was requested.*

A feeder that tries a read surface is refused with the scope it needs, on both faces alike:

```
$ curl -s http://…/api/v1/queries?limit=1 -H "Authorization: Bearer <the feeder secret>"
{
  "type": "about:blank",
  "title": "forbidden",
  "status": 403,
  "detail": "this credential does not carry the \"read\" scope",
  "instance": "/api/v1/queries",
  "code": "forbidden",
  "need": "read",
  "hint": "use a credential carrying the \"read\" scope, or issue one via POST /api/v1/auth/tokens"
}
```
*Abridged: `request_id` was left out.*

## The record

One request carries an array under `records`, and each record carries:

| field | what it is |
| --- | --- |
| `source` | where the record came from: `edr`, `firewall` or `waf` |
| `source_event_id` | the record's identifier at the source; with `source` it is the intake key |
| `time` | when the event happened, at the source, RFC 3339 |
| `type` | `alert`, `block` or `observe` |
| `severity` | `low`, `medium` or `high` |
| `entities` | the typed values the record names, most 8 per record |

Entities are typed, and the type decides what the value must be and how it is stored:

| type | value | canonical form |
| --- | --- | --- |
| `domain` | a DNS name | case-folded, trailing dot trimmed |
| `client` | an address inside a deployment binding | the binding's `client_id` and tag are stamped at intake |
| `host` | a host name | case-folded |
| `address` | an IP address | IPv4 and 4-in-6 forms normalised |
| `url` | an http or https URL | host folded, like the domain entity |

Canonicalisation means the same endpoint always stores the same value: a submitter that
sends `update-svc.Malware-C2.example.` and one that sends `update-svc.malware-c2.example`
name one row. A `client` entity resolves through the deployment's client bindings
(`docs/runbooks/resolver-configuration.md`) at intake, and the resolution is stamped then —
never recomputed, so re-resolving a binding later cannot rewrite a record an operator already
read. An address no binding holds is a stored value, not an error: the record names a client
this deployment does not know, which is exactly the fact worth seeing.

## The response

The response is one verdict per record, in submission order, and the batch's own counts:

```
$ curl -s -X POST http://…/api/v1/evidence -H "Authorization: Bearer <the feeder secret>" \
    -H "Content-Type: application/json" -d @batch.json
{
  "results": [
    {"index": 0, "verdict": "accepted", "id": "ev_…"},
    {"index": 1, "verdict": "accepted", "id": "ev_…"},
    {"index": 2, "verdict": "accepted", "id": "ev_…"}
  ],
  "accepted": 3,
  "duplicates": 0,
  "refused": 0
}
```
*Abridged: the full body carries one result object per record; this one had three.*

A resend of a held pair answers `duplicate` and names the row it already holds, and a record
that fails validation answers `refused` with the field that failed — its neighbours still
store:

```
{
  "results": [
    {"index": 0, "verdict": "duplicate", "id": "ev_…", "code": "conflict",
     "field": "records[0].source_event_id",
     "detail": "a record with source \"edr\" and source_event_id \"EDR-8812\" is already held"},
    {"index": 1, "verdict": "accepted", "id": "ev_…"},
    {"index": 2, "verdict": "refused", "code": "invalid_argument", "field": "records[2].time",
     "detail": "is 215h55m9s ahead of the receiving clock, beyond the 5m0s skew bound; a record from the future is refused until its time is real"},
    {"index": 3, "verdict": "refused", "code": "invalid_argument", "field": "records[3].severity",
     "detail": "severity must be one of low, medium or high; \"info\" is not"}
  ],
  "accepted": 1,
  "duplicates": 1,
  "refused": 2
}
```

The `id` a verdict names is what a submitter cites when it asks about the record later. The
same `source_event_id` under a different `source` is a different key — a firewall and an EDR
that both number an event 8812 are two records.

## The whole-basket refusals

Three failures belong to the request, not to any record, and answer as problems:

- **Malformed or oversized input** answers `422` naming the field. The batch cap is a
  setting (100 by default):

```
{"type": "about:blank", "title": "invalid argument", "status": 422,
 "detail": "at most 100 records per request; this request carries 101",
 "instance": "/api/v1/evidence", "code": "invalid_argument", "field": "records",
 "hint": "correct records and retry"}
```
*Abridged: `request_id` was left out.*

- **A spent rate** answers `429`: the whole batch is refused without storing anything, so
  the submitter can retry the same batch later without wondering which records went in. The
  rate is per credential, in records per minute (600 by default). This instance was started
  with `-evidence-rate-per-minute 2` to show the refusal:

```
{"type": "about:blank", "title": "rate limited", "status": 429,
 "detail": "this credential has spent its evidence intake rate of 2 records per minute; the batch of 1 records was refused without storing anything",
 "instance": "/api/v1/evidence", "code": "rate_limited",
 "hint": "retry the same batch later; the per-credential intake rate is an evidence_rate_per_minute setting, not a response to this record"}
```

- **No credential** answers `401` like every protected route.

Every refused batch is audited with its counts, never its field values, and the rate
refusals are visible in the status read, per credential:

```
$ curl -s http://…/api/v1/status -H "Authorization: Bearer <an admin secret>" | jq .evidence
{
  "policy": {"MaxBatch": 100, "MaxEntities": 8, "RatePerMinute": 2,
             "ClockSkew": 300000000000, "CorrelationTolerance": 900000000000},
  "rate_refusals": 2,
  "rate_refusals_by_credential": {"token:tok_…": 2}
}
```
*Complete for the `evidence` section; the values above are from the `-evidence-rate-per-minute 2` instance, and a default deployment reports `RatePerMinute: 600`.*

## The knobs

| flag | env | default | bounds |
| --- | --- | --- | --- |
| `-evidence-max-batch` | `AEGIS_EVIDENCE_MAX_BATCH` | 100 | records one request may carry |
| `-evidence-max-entities` | `AEGIS_EVIDENCE_MAX_ENTITIES` | 8 | typed values one record may name |
| `-evidence-rate-per-minute` | `AEGIS_EVIDENCE_RATE_PER_MINUTE` | 600 | sustained records per credential per minute |
| `-evidence-clock-skew` | `AEGIS_EVIDENCE_CLOCK_SKEW` | 5m | how far ahead of the receiving clock a source timestamp may run |
| `-evidence-correlation-tolerance` | `AEGIS_EVIDENCE_CORRELATION_TOLERANCE` | 15m | how far a record may sit from a finding and still count as context; must be at least the clock-skew bound or start-up is refused |
| `-evidence-retention-window` | `AEGIS_EVIDENCE_RETENTION_WINDOW` | 720h | how long a record is kept, counted from when it was stored |

## Retention

Evidence is retained like every other table that names clients, not like the audit log: the
window is set by default (720h), counted from `stored_at` — this product's clock, not the
source's, so a source with a broken or hostile clock cannot extend how long its records are
kept. Pruning runs in the same bounded batch pass as the other targets, removes a record and
its entities together, and reports `evidence_oldest_at` beside the other targets in the
retention state. `docs/runbooks/retention.md` describes the pass.

## What the intake does not promise

- **There is no read path for evidence.** No listing, no update, no delete: the surface is
  the intake, the audit trail, and the event. Corroborating a finding with evidence is
  computed when that finding is read, on the finding side — not by this intake.
- **Vendor-specific connectors do not exist.** A source that can POST JSON can feed; anything
  a specific EDR or firewall needs on top of that belongs to whoever wires that source.
- **The bus event is per stored row.** `evidence.received` fires for each record a submit
  stores — a duplicate stores nothing and announces nothing. A subscriber that must not miss
  anything reads the audit log, as `docs/runbooks/webhooks.md` says.
- **The record is the distillation, not the event.** The full event stays at the source,
  reachable through the `source` and `source_event_id` the record carries. This product is
  not a log store.
