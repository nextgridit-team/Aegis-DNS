# Webhook delivery — operator runbook

This runbook is for the operator who registers webhook endpoints and the receiver who has to
verify what arrives. It describes what the delivery engine promises and what it does not, the
retry budget an endpoint lives within, and the recipe a receiver follows to verify a request
came from this deployment and not from anyone else who can reach the endpoint.

Three facts hold the surface together, and every section below is one of them:

- **The bus is live-only.** A webhook is a notification, not a queue guarantee: events that
  fire while the engine is stopped are not replayed, and the durable record of what happened
  is the audit log and the event window. A receiver that must not miss anything reads those.
- **A delivery lives inside a stated budget.** One attempt has a timeout, a failure costs a
  deterministic backoff, and the budget's end is a terminal `failed` row an operator reads on
  the delivery surface — never a silent drop.
- **The secret crosses the wire exactly once.** It appears in the create response and nowhere
  else; there is no read path for it, and an operator who loses one deletes the subscription
  and registers it again.

## What the engine does not promise

The engine delivers rows in the order they come due. First attempts for one subscription run
in enqueue order, and rows due together run in sequence order — but a row waiting out its
backoff is not due while it waits, so a newer event may be delivered before the retried one.
Receivers correlate by the envelope's `event.sequence` field, not by arrival order. Across
subscriptions there is no ordering, and none is promised.

The bus is live-only by design. An endpoint that is down when an event fires and comes back
after the budget is spent sees a `failed` row on the delivery surface, not a replay; the
audit log and the event window are the record of what happened while it was away. There is no
dead-letter queue and no replay command.

## The delivery budget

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

The schedule is exponential from the base, doubling per failure, capped: 30s, 1m, 2m, 4m,
8m — the whole budget spans roughly fifteen and a half minutes from first attempt to terminal
failure. The budget's end is a terminal `failed` row with the last status and error recorded,
visible on the delivery surface.

A slow or dead endpoint spends only its own budget. Deliveries are grouped per subscription,
one group at a time per endpoint, bounded by the concurrency knob, so one endpoint being slow
does not delay another's rows.

## The receiver's verification recipe

Every request carries three headers:

| Header | Value |
| --- | --- |
| `Aegis-Delivery-Id` | The delivery id from the envelope |
| `Aegis-Timestamp` | Unix seconds, whole, the moment the attempt was made |
| `Aegis-Signature` | `v1=<hex>` — HMAC-SHA256 over `<delivery id>.<timestamp>.<body>` keyed with the subscription's secret |

A receiver verifies by recomputing the HMAC over the id header, the timestamp header, and the
raw request body it received, comparing in constant time, and rejecting timestamps outside a
tolerance — five minutes is the recommended window — so a captured request cannot be replayed
indefinitely. The id is unique per delivery, so a receiver that remembers ids it has seen
gets idempotent processing for free: a retried delivery is the same bytes under the same id.

The secret arrives in the create response and is shown nowhere else: the read views carry no
secret field, and the audit trail records the endpoint and its filters, never the key. That
is also why the create route is not idempotency-cached like other mutating routes — the replay
cache must not become a second place the secret crosses the wire.

## The requests that show it

List subscriptions and their delivery state, newest first, with the API or the matching MCP
tools (both admin-scoped):

    curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/v1/webhooks?limit=50"
    curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/v1/webhooks/<id>/deliveries?limit=50"

A delivery row carries its attempts, its next-attempt time while pending, and its terminal
status and error once finished — the failure surface an operator reads when an endpoint has
not been heard from.
