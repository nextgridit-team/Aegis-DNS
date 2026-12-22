# Signed webhook event delivery

This document designs how the platform delivers its events to operator infrastructure: the
subscription model, the signature a receiver verifies, the delivery worker, and the SSRF
posture that makes "register an endpoint URL" a safe thing to expose at all. The design is
implemented; this is its reference.

One boundary holds the whole document:

- **The bus is never blocked by a webhook.** The event bus is a notification surface every
  in-process consumer shares; a dead endpoint must not cost the platform more than the
  endpoint's own retry budget. Everything below follows from refusing to let a subscriber's
  network position reach the bus.

## What a webhook is for

The platform already records every event in the audit log and exposes the event window over
REST and MCP. A webhook is for the reactions that should not wait for a person or a poll:
syncing a dashboard, paging on a stale feed, archiving policy changes somewhere the audit
window does not reach. The subscriber owns the endpoint; the platform owns delivery up to a
stated budget and no further.

A webhook subscription is a management-plane object, created and read only by an
administrator, that names:

| Field | Meaning |
| --- | --- |
| `url` | The endpoint POSTs are sent to. Must be http or https, no userinfo, no fragment. |
| `event_types` | The event vocabulary this subscription fires on. Non-empty; there is no catch-all, so a newly added event type is never silently delivered to everyone. |
| `include_client_data` | Whether deliveries may carry client identifiers. Client keys are stripped from the payload unless this is set; a subscription that does not need them never receives them. |
| `allow_private_addresses` | The SSRF exception (below). Recorded on the subscription, visible on every read, so an operator auditing endpoint exposure sees who asked for it. |
| `secret` | The HMAC signing key. Generated at create time, returned in the create response exactly once, stored for the signer, and absent from every read view. |

Deleting a subscription deletes its pending deliveries with it: an endpoint an operator
removed is not a backlog the platform owes.

## The delivery table is the isolation seam

The engine is two loops over one store, connected by a table:

1. A **consumer** subscribes to the bus and, for each event, matches it against the
   subscriptions and writes one delivery row per match. The consumer does no network work at
   all — a dead endpoint can slow a delivery, never an enqueue.
2. A **dispatcher** polls the table for due rows and POSTs them, grouping a batch by
   subscription so each endpoint's deliveries run in order, in its own goroutine, under a
   global concurrency cap.

| Situation | What the bus and the platform do | What the webhook does |
| --- | --- | --- |
| Endpoint is slow or dead | Unaffected | Its own rows retry on the backoff schedule; other subscriptions deliver concurrently |
| Endpoint answers 500 | Unaffected | Retry until the budget is spent, then a terminal `failed` row |
| Engine is stopped | Events keep flowing to other consumers | No deliveries; the bus is live-only, so events that fired while stopped are not replayed (the event window and the audit log are the record) |
| Subscription is deleted mid-retry | Unaffected | The rows cascade away; the next dispatch pass reads nothing for it |

The live-only property of the bus is deliberate. A webhook is a notification, not a queue
guarantee: the durable record of what happened is the audit log and the event window, and a
receiver that must not miss anything reads those. The webhooks runbook says so.

## The payload is frozen at enqueue

When the consumer writes a delivery row, it builds the exact request body once and stores it
in the row. Every attempt — first or fifteenth — sends those same bytes. Two properties
follow:

- A signature verified once holds for every retry, because the signed artifact never changes.
- A receiver that correlates by event sequence can also see, in the payload itself, the event
  type, the platform's sequence number, and the delivery id.

The envelope is self-contained JSON:

```json
{
  "id": "whd_<128-bit hex>",
  "timestamp": "2026-12-22T03:00:00Z",
  "event": {
    "type": "feed.stale",
    "sequence": 42,
    "at": "2026-12-22T03:00:00Z",
    "data": { "feed_id": "feed-1" }
  }
}
```

`event.data` is the event's payload with every client-identifying key (`client_id`,
`client_tag`) removed — at any nesting depth — unless the subscription set
`include_client_data`. Stripping happens at enqueue, on the frozen bytes, so a subscription
that did not ask for client data cannot receive it by retry, re-delivery, or any later path.

## The signature

Every request carries three headers:

| Header | Value |
| --- | --- |
| `Aegis-Delivery-Id` | The delivery id from the envelope |
| `Aegis-Timestamp` | Unix seconds, whole, the moment the attempt was made |
| `Aegis-Signature` | `v1=<hex>` — HMAC-SHA256 over `<delivery id>.<timestamp>.<body>` keyed with the subscription's secret |

The timestamp is the exact header value, so what was signed and what was sent cannot
disagree. A receiver verifies by recomputing the HMAC over the id header, the timestamp
header, and the raw request body it received, comparing in constant time, and rejecting
timestamps outside a tolerance (five minutes is the recommended window) so a captured
request cannot be replayed indefinitely. The id is unique per delivery, so a receiver that
remembers ids it has seen gets idempotent processing for free: a retried delivery is the
same bytes under the same id, and processing it twice is the receiver's choice, not a
surprise.

The secret crosses the wire exactly once, in the create response. There is no read path for
it — the read view type has no secret field at all, so no route can serialize it by accident
— and the audit entry for a create records the endpoint and its filters, never the key. An
operator who loses a secret deletes the subscription and registers it again. This is why the
create route is not idempotency-cached like other mutating routes: the replay cache must not
become a second place the secret crosses the wire.

## Retry budget and schedule

An attempt is one POST. A 2xx is a success; everything else — other statuses, refused dials,
timeouts — consumes the retry budget. The budget and its schedule are constants an operator
can plan around:

| Knob | Default | Meaning |
| --- | --- | --- |
| Request timeout | 10s | One attempt's whole budget, including headers |
| Max attempts | 6 | First try plus five retries |
| Base backoff | 30s | Delay after the first failure |
| Backoff cap | 30m | The schedule's ceiling |
| Concurrency | 4 | In-flight attempt groups across all subscriptions |
| Batch | 64 | Rows read per dispatch pass |
| Poll interval | 5s | How often the due table is read |
| Prune interval | 1h | How often finished rows are aged out |

The schedule is exponential from the base, doubling per failure, capped: 30s, 1m, 2m, 4m,
8m — the whole budget spans roughly fifteen and a half minutes from first attempt to
terminal failure. There is no jitter: a single management plane does not contend with
itself, and a deterministic schedule is one a runbook can state. The budget's end is a
terminal `failed` row with the last status and error recorded, visible on the delivery
surface — delivery failure is a state an operator reads, never a silent drop.

Within one subscription, deliveries run in the order they come due: first attempts in enqueue
order, and rows due together in sequence order. A row waiting out its backoff is not due
while it waits, so a newer event may be delivered before the retried one — receivers
correlate by `event.sequence`, which is what the envelope's sequence field is for. Across
subscriptions there is no ordering, and none is promised.

## SSRF: the address policy

"Register an endpoint URL" is an instruction to make the platform issue HTTP requests, which
is why the entire surface is admin-scoped and why the URL is checked twice:

1. **At authoring time**, before the subscription is stored: the URL must be http or https,
   carry no userinfo (which would otherwise land in access logs and the delivery table), and
   name a host that is either a literal public IP or a name — literal private, loopback,
   link-local (including the cloud metadata addresses), carrier-grade NAT, multicast and
   unspecified addresses are refused, with the reason in the refusal.
2. **At connection time**, on every address the resolver produced: the transport's dial
   re-checks each address against the same policy before connecting. This is the TOCTOU
   gap's closure — a name that resolves public at authoring and private at dial time is
   refused at the dial, because the check and the connection are the same operation.

Two further properties close the remaining paths:

- **Redirects are not followed.** A 3xx is the attempt's status — reported, retried,
  terminal if the budget ends — and never an instruction to connect somewhere new. The
  address policy is a property of the subscription, not of wherever an endpoint chooses to
  point next.
- **The exception is explicit and visible.** A subscription may set
  `allow_private_addresses`, which permits private targets through both checks. The flag is
  recorded on the row and visible on every read, so an audit of endpoint exposure shows
  exactly who asked for the exception. An internal receiver is a legitimate deployment
  shape; a smuggled one is not.

The policy's client is also shaped for delivery: no keep-alives, no HTTP/2, and a bounded
response-header wait. With keep-alives off there is no connection to reuse, so the response
body is closed rather than drained — closing releases the descriptor either way, and a chatty
endpoint gains nothing.

## Storage

Two tables (migration `00010_webhooks.sql`):

- `webhook_subscriptions` — the subscription rows, secret included, deleted by id.
- `webhook_deliveries` — one row per delivery, with the frozen payload, the attempt state
  machine (`pending`, `delivered`, `failed`), the next-attempt time, and the last status and
  error. Deleting a subscription cascades its rows.

The table is bounded by a prune pass: finished rows older than the keep window are removed
beyond the newest `keep_delivered` (default 100) per subscription, so the failure surface
keeps recent history without growing without bound. Pending rows are never pruned — an
undelivered event is a promise, not history.

## Surface

The subscription and delivery surface is REST and MCP, admin-scoped throughout, and audited
like every other management operation (create and delete are `allowed`/`denied` audit
outcomes; a read-scoped principal is refused and the refusal recorded). An endpoint URL
names infrastructure, and a signing secret's existence is not a read-level fact — hence the
whole surface, deliveries included, sits behind the admin scope:

- `GET/POST /api/v1/webhooks`, `GET/DELETE /api/v1/webhooks/{id}`,
  `GET /api/v1/webhooks/{id}/deliveries`
- `webhooks.list`, `webhooks.create`, `webhooks.get`, `webhooks.delete`,
  `webhooks.deliveries` over MCP

The engine runs in the management process unconditionally: with no subscriptions it costs
one bus consumer and a poll every few seconds. There is deliberately no "webhooks disabled"
flag — a disabled mode is a silent no-delivery an operator discovers weeks later.

## What a receiver does

1. Read the three `Aegis-*` headers and the raw body.
2. Reject if the timestamp is outside tolerance.
3. Recompute `HMAC-SHA256(secret, deliveryId + "." + timestamp + "." + body)` and compare
   in constant time with `Aegis-Signature`'s `v1=` value.
4. Process keyed on the delivery id for idempotency, and answer 2xx quickly. Anything else
   is a retry by the platform, on the stated schedule, until the budget is spent.
