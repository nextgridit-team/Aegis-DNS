package webhook

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// Defaults. They are dials against an operator's own infrastructure, so they favour failing fast
// and retrying politely over heroic timeouts.
const (
	DefaultRequestTimeout = 10 * time.Second
	DefaultMaxAttempts    = 6
	DefaultBaseBackoff    = 30 * time.Second
	DefaultBackoffCap     = 30 * time.Minute
	DefaultConcurrency    = 4
	DefaultBatch          = 64
	DefaultPollInterval   = 5 * time.Second
	DefaultPruneInterval  = time.Hour
	DefaultKeepDelivered  = 100
	DefaultSubBuffer      = 256
)

// Store is the persistence the engine needs: subscription rows it matches events against and
// delivery rows it enqueues, claims and completes. *storage.Store implements it.
type Store interface {
	ListWebhookSubscriptions(ctx context.Context, cursor string, limit int) ([]storage.WebhookSubscriptionRow, error)
	GetWebhookSubscription(ctx context.Context, id string) (storage.WebhookSubscriptionRow, error)
	InsertWebhookDelivery(ctx context.Context, d storage.WebhookDeliveryRow) error
	ListDueWebhookDeliveries(ctx context.Context, now time.Time, limit int) ([]storage.WebhookDeliveryRow, error)
	CompleteWebhookDelivery(ctx context.Context, id string, u storage.WebhookDeliveryUpdate) error
	PruneWebhookDeliveries(ctx context.Context, before time.Time, keep int) (int64, error)
}

// Sender performs one delivery attempt. It is a seam so the retry, isolation and signature
// behaviour can be tested without a network; the production sender applies the subscription's
// address policy, so the SSRF boundary lives inside the real one.
type Sender interface {
	Send(ctx context.Context, sub storage.WebhookSubscriptionRow, d storage.WebhookDeliveryRow) (int, error)
}

// HTTPSender is the production sender: one POST per attempt, with the subscription's address
// policy on the dial and the signature of the frozen payload in the headers.
type HTTPSender struct {
	RequestTimeout time.Duration
}

// Send posts one delivery. The response body is closed and the status returned; the client
// disables keep-alives, so there is no connection to reuse and nothing to gain from draining a
// chatty endpoint's body - closing the response releases the descriptor either way.
func (h HTTPSender) Send(ctx context.Context, sub storage.WebhookSubscriptionRow, d storage.WebhookDeliveryRow) (int, error) {
	at := time.Now().UTC()
	ts := TimestampHeader(at)
	sig := Sign(sub.Secret, d.ID, ts, []byte(d.Payload))
	policy := AddressPolicy{AllowPrivate: sub.AllowPrivateAddress}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.URL, bytes.NewReader([]byte(d.Payload)))
	if err != nil {
		return 0, fmt.Errorf("webhook: build request for %s: %w", sub.URL, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "aegisd-webhook/1")
	req.Header.Set(HeaderDeliveryID, d.ID)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderSignature, sig)

	resp, err := policy.Client(h.requestTimeout()).Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func (h HTTPSender) requestTimeout() time.Duration {
	if h.RequestTimeout <= 0 {
		return DefaultRequestTimeout
	}
	return h.RequestTimeout
}

// Engine consumes bus events into delivery rows and delivers them with bounded retries. It is
// two loops over one store: a consumer that never touches the network, and a dispatcher that
// never touches the bus.
type Engine struct {
	Store Store
	Bus   *events.Bus
	Log   *slog.Logger
	// Now is the engine clock. Nil means the wall clock in UTC.
	Now func() time.Time
	// NewID mints delivery ids. Nil means 128 random bits in lowercase hex, prefixed whd_.
	NewID func() string

	RequestTimeout time.Duration
	MaxAttempts    int
	BaseBackoff    time.Duration
	BackoffCap     time.Duration
	Concurrency    int
	Batch          int
	PollInterval   time.Duration
	PruneInterval  time.Duration
	KeepDelivered  int
	// Sender is the delivery seam. Nil means HTTPSender.
	Sender Sender

	sub *events.Subscription
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) newID() string {
	if e.NewID != nil {
		return "whd_" + e.NewID()
	}
	return "whd_" + randomID()
}

// Run consumes events and dispatches deliveries until the context ends. A nil Bus or Store is a
// wiring mistake and is refused here rather than discovered as a silent no-delivery.
func (e *Engine) Run(ctx context.Context) error {
	if e.Store == nil {
		return errors.New("webhook: engine has no store")
	}
	if e.Bus == nil {
		return errors.New("webhook: engine has no event bus")
	}
	e.fillDefaults()
	sub, err := e.Bus.Subscribe(0, events.SubscribeOptions{Buffer: DefaultSubBuffer})
	if err != nil {
		return fmt.Errorf("webhook: subscribe: %w", err)
	}
	e.sub = sub
	defer sub.Close()

	go e.pruneLoop(ctx)
	go e.consume(ctx, sub)
	e.dispatch(ctx)
	return nil
}

func (e *Engine) fillDefaults() {
	if e.RequestTimeout <= 0 {
		e.RequestTimeout = DefaultRequestTimeout
	}
	if e.MaxAttempts <= 0 {
		e.MaxAttempts = DefaultMaxAttempts
	}
	if e.BaseBackoff <= 0 {
		e.BaseBackoff = DefaultBaseBackoff
	}
	if e.BackoffCap <= 0 {
		e.BackoffCap = DefaultBackoffCap
	}
	if e.Concurrency <= 0 {
		e.Concurrency = DefaultConcurrency
	}
	if e.Batch <= 0 {
		e.Batch = DefaultBatch
	}
	if e.PollInterval <= 0 {
		e.PollInterval = DefaultPollInterval
	}
	if e.PruneInterval <= 0 {
		e.PruneInterval = DefaultPruneInterval
	}
	if e.KeepDelivered <= 0 {
		e.KeepDelivered = DefaultKeepDelivered
	}
}

// consume turns bus events into delivery rows. It is deliberately free of network work: a slow
// or dead endpoint can slow a delivery, never an enqueue, so the table is the bound on what a
// subscriber's failure can cost. Events that arrive while the process was down are not
// replayed - the bus is a notification surface, not a record; the event window and the audit
// log are the record, and the runbook says so.
func (e *Engine) consume(ctx context.Context, sub *events.Subscription) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-sub.C():
			if !ok {
				// The bus closed the subscription (it fell behind or the bus is closing). The
				// engine stops enqueueing rather than spinning on a closed channel; the next
				// start resumes live. The reason is logged because "why did webhooks stop" is
				// a question an operator will ask a day later.
				if e.Log != nil {
					e.Log.Error("webhook engine subscription ended", "reason", sub.Reason())
				}
				return
			}
			if err := e.enqueue(ctx, ev); err != nil && e.Log != nil {
				e.Log.Error("webhook enqueue failed", "error", err, "type", ev.Type)
			}
		}
	}
}

// subscriptionScanPage is the listing page the consumer walks when matching an event. It is a
// memory bound, not a matching bound: the loop below follows the cursor until a short page, so
// a deployment with more subscriptions than one page still matches every event.
const subscriptionScanPage = 500

// enqueue matches one event against the subscriptions and writes one delivery row per match.
func (e *Engine) enqueue(ctx context.Context, ev events.Event) error {
	now := e.now()
	cursor := ""
	for {
		subs, err := e.Store.ListWebhookSubscriptions(ctx, cursor, subscriptionScanPage)
		if err != nil {
			return fmt.Errorf("list subscriptions: %w", err)
		}
		for _, sub := range subs {
			if !subMatches(sub, ev.Type) {
				continue
			}
			// One id names the delivery everywhere: the row, the envelope, the header and the
			// signature, so a receiver quoting one to an operator names a row the delivery
			// surface can find.
			id := e.newID()
			var body []byte
			var err error
			if sub.IncludeClientData {
				body, err = BuildEnvelopeWithClientData(id, now, ev)
			} else {
				body, err = BuildEnvelope(id, now, ev)
			}
			if err != nil {
				return err
			}
			row := storage.WebhookDeliveryRow{
				ID:             id,
				SubscriptionID: sub.ID,
				EventType:      ev.Type,
				EventSeq:       ev.Sequence,
				Payload:        string(body),
				Attempts:       0,
				State:          storage.WebhookPending,
				NextAttemptAt:  now,
				CreatedAt:      now,
			}
			if err := e.Store.InsertWebhookDelivery(ctx, row); err != nil {
				return fmt.Errorf("insert delivery for %s: %w", sub.ID, err)
			}
		}
		if len(subs) < subscriptionScanPage {
			return nil
		}
		cursor = storage.WebhookSubscriptionCursor(subs[len(subs)-1])
	}
}

// subMatches reports whether a subscription's event-type filter includes this type.
func subMatches(sub storage.WebhookSubscriptionRow, typ string) bool {
	for _, t := range sub.EventTypes {
		if t == typ {
			return true
		}
	}
	return false
}

// dispatch delivers due rows until the context ends. Each pass reads one batch of due rows,
// groups them by subscription, and hands each subscription's group to its own goroutine, so a
// slow endpoint serializes only its own deliveries. The semaphore bounds the total in-flight
// attempts: one dead endpoint costs the timeout it was allowed, not the loop.
func (e *Engine) dispatch(ctx context.Context) {
	sem := make(chan struct{}, e.Concurrency)
	for {
		if ctx.Err() != nil {
			return
		}
		due, err := e.Store.ListDueWebhookDeliveries(ctx, e.now(), e.Batch)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if e.Log != nil {
				e.Log.Error("webhook dispatch read failed", "error", err)
			}
			e.sleep(ctx, e.PollInterval)
			continue
		}
		if len(due) == 0 {
			e.sleep(ctx, e.PollInterval)
			continue
		}
		e.deliverBatch(ctx, sem, due)
	}
}

// deliverBatch groups a batch by endpoint and hands each group its own goroutine, bounded by
// the dispatch semaphore, so one slow endpoint spends only its own budget while one
// subscription's rows deliver in the order they came due (see deliverGroup).
func (e *Engine) deliverBatch(ctx context.Context, sem chan struct{}, due []storage.WebhookDeliveryRow) {
	groups := make(map[string][]storage.WebhookDeliveryRow)
	for _, d := range due {
		groups[d.SubscriptionID] = append(groups[d.SubscriptionID], d)
	}
	var wg sync.WaitGroup
	for subID, rows := range groups {
		wg.Add(1)
		go func(subID string, rows []storage.WebhookDeliveryRow) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			e.deliverGroup(ctx, subID, rows)
		}(subID, rows)
	}
	wg.Wait()
}

// deliverGroup delivers one subscription's due rows in the order they came due. Due order is
// enqueue order for first attempts, but a row waiting out its backoff is not due while it
// waits, so a newer event for the same endpoint may be delivered before the retried one — the
// cheap promise is order among rows due together, not sequence order. Receivers correlate by
// event.sequence, which is what the envelope's sequence field is for.
func (e *Engine) deliverGroup(ctx context.Context, subID string, rows []storage.WebhookDeliveryRow) {
	sub, err := e.Store.GetWebhookSubscription(ctx, subID)
	if err != nil {
		// The subscription was deleted between the read and the delivery; its rows were
		// cascaded away with it, so recording a result for a stale row id would fail. The
		// next pass reads no rows for it.
		if e.Log != nil && !errors.Is(err, storage.ErrNoSuchWebhook) {
			e.Log.Error("webhook subscription read failed", "error", err, "subscription", subID)
		}
		return
	}
	for _, d := range rows {
		if ctx.Err() != nil {
			return
		}
		e.attempt(ctx, sub, d)
	}
}

// attempt performs one delivery attempt and records its outcome. A 2xx is a success; anything
// else - other statuses, refused dials, timeouts - consumes the retry budget, and the budget's
// end is a terminal failed row an operator reads on the delivery surface.
func (e *Engine) attempt(ctx context.Context, sub storage.WebhookSubscriptionRow, d storage.WebhookDeliveryRow) {
	sender := e.Sender
	if sender == nil {
		sender = HTTPSender{RequestTimeout: e.RequestTimeout}
	}
	status, err := sender.Send(ctx, sub, d)
	attempts := d.Attempts + 1
	now := e.now()
	switch {
	case err == nil && status >= 200 && status < 300:
		at := now
		e.record(ctx, d.ID, storage.WebhookDeliveryUpdate{State: storage.WebhookDelivered,
			Attempts: attempts, LastStatus: status, NextAttemptAt: now, DeliveredAt: &at})
	case attempts >= e.MaxAttempts:
		e.record(ctx, d.ID, storage.WebhookDeliveryUpdate{State: storage.WebhookFailed,
			Attempts: attempts, LastStatus: status, LastError: deliveryError(err, status), NextAttemptAt: now})
	default:
		e.record(ctx, d.ID, storage.WebhookDeliveryUpdate{State: storage.WebhookPending,
			Attempts: attempts, LastStatus: status, LastError: deliveryError(err, status),
			NextAttemptAt: now.Add(e.backoff(attempts))})
	}
}

// record writes one attempt's outcome. A row that cannot be written is logged and left on its
// old schedule - the next pass picks it up - never silently dropped.
func (e *Engine) record(ctx context.Context, id string, u storage.WebhookDeliveryUpdate) {
	if err := e.Store.CompleteWebhookDelivery(ctx, id, u); err != nil && e.Log != nil {
		e.Log.Error("webhook delivery result could not be recorded", "error", err, "delivery", id)
	}
}

// backoff is the retry schedule after n failed attempts: exponential from the base, capped,
// with no jitter - a single management plane does not contend with itself, and a deterministic
// schedule is one a test and a runbook can both state.
func (e *Engine) backoff(n int) time.Duration {
	d := e.BaseBackoff
	for i := 1; i < n; i++ {
		d *= 2
		if d >= e.BackoffCap {
			return e.BackoffCap
		}
	}
	if d > e.BackoffCap {
		return e.BackoffCap
	}
	return d
}

func deliveryError(err error, status int) string {
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("endpoint answered %d", status)
}

// pruneLoop bounds the delivery table: finished rows older than the keep window are removed,
// keeping the newest KeepDelivered per subscription so the failure surface still shows recent
// history. Pending rows are never pruned.
func (e *Engine) pruneLoop(ctx context.Context) {
	t := time.NewTicker(e.PruneInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cutoff := e.now().Add(-e.PruneInterval * 24)
			// The keep window is a day, expressed as prune-intervals so a deployment that
			// tunes the interval keeps a sane window rather than an accidental multiple.
			n, err := e.Store.PruneWebhookDeliveries(ctx, cutoff, e.KeepDelivered)
			if err != nil && e.Log != nil {
				e.Log.Error("webhook delivery prune failed", "error", err)
				continue
			}
			if n > 0 && e.Log != nil {
				e.Log.Info("webhook deliveries pruned", "removed", n)
			}
		}
	}
}

func (e *Engine) sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// randomID is the same 128-bit hex the app layer mints ids with, kept local so this package
// has no dependency on the service layer.
func randomID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x", b)
}
