package webhook

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func subFor(url string) storage.WebhookSubscriptionRow {
	return storage.WebhookSubscriptionRow{
		ID: "whk-test", URL: url, EventTypes: []string{"feed.stale"},
		Secret: "whs_test", AllowPrivateAddress: true,
	}
}

func deliveryFor(sub storage.WebhookSubscriptionRow, id string) storage.WebhookDeliveryRow {
	return storage.WebhookDeliveryRow{
		ID: id, SubscriptionID: sub.ID, Payload: `{"id":"` + id + `"}`,
		State: storage.WebhookPending, NextAttemptAt: time.Now().UTC(),
	}
}

// fakeStore is the engine's store in memory. It is the engine's own interface, not
// *storage.Store, because these tests are about the loop's decisions, not SQL.
type fakeStore struct {
	mu   sync.Mutex
	subs map[string]storage.WebhookSubscriptionRow
	rows map[string]storage.WebhookDeliveryRow
	// now drives the due calculation the same way the engine's clock does.
	now func() time.Time
}

func newFakeStore() *fakeStore {
	return &fakeStore{subs: map[string]storage.WebhookSubscriptionRow{}, rows: map[string]storage.WebhookDeliveryRow{},
		now: func() time.Time { return time.Now().UTC() }}
}

func (f *fakeStore) ListWebhookSubscriptions(ctx context.Context, cursor string, limit int) ([]storage.WebhookSubscriptionRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.WebhookSubscriptionRow
	for _, s := range f.subs {
		out = append(out, s)
	}
	return out, nil
}

func (f *fakeStore) GetWebhookSubscription(ctx context.Context, id string) (storage.WebhookSubscriptionRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.subs[id]
	if !ok {
		return storage.WebhookSubscriptionRow{}, storage.ErrNoSuchWebhook
	}
	return s, nil
}

func (f *fakeStore) InsertWebhookDelivery(ctx context.Context, d storage.WebhookDeliveryRow) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.rows[d.ID]; ok {
		return fmt.Errorf("duplicate delivery %s", d.ID)
	}
	f.rows[d.ID] = d
	return nil
}

func (f *fakeStore) ListDueWebhookDeliveries(ctx context.Context, now time.Time, limit int) ([]storage.WebhookDeliveryRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.WebhookDeliveryRow
	for _, d := range f.rows {
		if d.State == storage.WebhookPending && !d.NextAttemptAt.After(now) {
			out = append(out, d)
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeStore) CompleteWebhookDelivery(ctx context.Context, id, state string, attempts int, lastStatus int, lastErr string, nextAttempt time.Time, deliveredAt *time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.rows[id]
	if !ok {
		return storage.ErrNoSuchWebhookDelivery
	}
	d.State, d.Attempts, d.LastStatus, d.LastError = state, attempts, lastStatus, lastErr
	d.NextAttemptAt = nextAttempt
	d.DeliveredAt = deliveredAt
	f.rows[id] = d
	return nil
}

func (f *fakeStore) PruneWebhookDeliveries(ctx context.Context, before time.Time, keep int) (int64, error) {
	return 0, nil
}

func (f *fakeStore) insertSub(s storage.WebhookSubscriptionRow) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subs[s.ID] = s
}

func (f *fakeStore) row(id string) (storage.WebhookDeliveryRow, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.rows[id]
	return d, ok
}

func (f *fakeStore) rowsFor(subID string) []storage.WebhookDeliveryRow {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []storage.WebhookDeliveryRow
	for _, d := range f.rows {
		if d.SubscriptionID == subID {
			out = append(out, d)
		}
	}
	return out
}

// scriptedSender answers each attempt from a script and records the payload bytes it was
// handed, so the signature claim (same bytes every attempt) is checked against what the wire
// would carry, not what the store row claims.
type scriptedSender struct {
	mu       sync.Mutex
	statuses []int
	errs     []error
	seen     map[string][]string
}

func (s *scriptedSender) Send(ctx context.Context, sub storage.WebhookSubscriptionRow, d storage.WebhookDeliveryRow) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[string][]string{}
	}
	s.seen[d.ID] = append(s.seen[d.ID], d.Payload)
	i := len(s.seen[d.ID]) - 1
	var err error
	if i < len(s.errs) {
		err = s.errs[i]
	}
	status := 0
	if i < len(s.statuses) {
		status = s.statuses[i]
	}
	return status, err
}

func (s *scriptedSender) attempts(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen[id])
}

// testEngine wires an engine over a fake store and a real bus, with the knobs a test needs:
// fast polling, a short backoff, and a shared clock.
func testEngine(t *testing.T, store *fakeStore, sender Sender) (*Engine, *events.Bus) {
	t.Helper()
	bus := events.NewBus(64)
	var idMu sync.Mutex
	nextID := 0
	e := &Engine{
		Store: store, Bus: bus, Log: nil,
		Now: store.now,
		NewID: func() string {
			idMu.Lock()
			defer idMu.Unlock()
			nextID++
			return fmt.Sprintf("%032d", nextID)
		},
		MaxAttempts: 3, BaseBackoff: 10 * time.Millisecond, BackoffCap: 50 * time.Millisecond,
		Concurrency: 2, Batch: 64, PollInterval: 2 * time.Millisecond, PruneInterval: time.Hour,
		Sender: sender,
	}
	return e, bus
}

func runEngine(t *testing.T, e *Engine) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	// Subscribe(0) is live-only: an event published before the engine's subscription exists
	// is dropped. Wait for the subscription (visible through the bus's own count) before any
	// test publishes.
	waitUntil(t, 2*time.Second, func() bool { return e.Bus.Subscribers() >= 1 })
	t.Cleanup(cancel)
	return cancel, done
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition did not become true in time")
}

// TestEngineDeliversOnlyMatchingSubscriptions proves the filter contract end to end: one event,
// two subscriptions with disjoint filters, one delivery row — and the delivered row carries the
// frozen bytes the receiver can verify.
func TestEngineDeliversOnlyMatchingSubscriptions(t *testing.T) {
	store := newFakeStore()
	matching := subFor("https://example.com/hook")
	matching.ID = "whk-match"
	other := subFor("https://example.com/other")
	other.ID = "whk-other"
	other.EventTypes = []string{"policy.published"}
	store.insertSub(matching)
	store.insertSub(other)

	sender := &scriptedSender{statuses: []int{200}}
	e, bus := testEngine(t, store, sender)
	runEngine(t, e)

	ev, err := bus.Publish(events.TypeFeedStale, map[string]any{"feed_id": "feed-1"})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	waitUntil(t, 2*time.Second, func() bool {
		rows := store.rowsFor("whk-match")
		return len(rows) == 1 && rows[0].State == storage.WebhookDelivered
	})
	if rows := store.rowsFor("whk-other"); len(rows) != 0 {
		t.Fatalf("filter-missed subscription got %d deliveries", len(rows))
	}
	rows := store.rowsFor("whk-match")
	if rows[0].EventType != ev.Type || rows[0].EventSeq != ev.Sequence {
		t.Fatalf("delivery row lost its event: %+v", rows[0])
	}
	if !strings.Contains(rows[0].Payload, `"feed_id":"feed-1"`) {
		t.Fatalf("payload does not carry the event: %s", rows[0].Payload)
	}
	if sender.attempts(rows[0].ID) != 1 {
		t.Fatalf("attempts = %d, want 1", sender.attempts(rows[0].ID))
	}
}

// TestEngineRetriesUntilDelivered proves the retry budget: a 500 then a 200 is a delivered
// webhook with attempts=2, a recorded first failure, and the same payload bytes on both
// attempts — the property that makes a signature verified once hold for every retry.
func TestEngineRetriesUntilDelivered(t *testing.T) {
	store := newFakeStore()
	sub := subFor("https://example.com/hook")
	store.insertSub(sub)

	sender := &scriptedSender{statuses: []int{500, 200}}
	e, bus := testEngine(t, store, sender)
	runEngine(t, e)

	if _, err := bus.Publish(events.TypeFeedStale, map[string]any{"feed_id": "feed-1"}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	waitUntil(t, 5*time.Second, func() bool {
		rows := store.rowsFor(sub.ID)
		return len(rows) == 1 && rows[0].State == storage.WebhookDelivered
	})
	rows := store.rowsFor(sub.ID)
	if rows[0].Attempts != 2 {
		t.Fatalf("attempts = %d, want 2", rows[0].Attempts)
	}
	if rows[0].LastStatus != 200 {
		t.Fatalf("last status = %d, want 200", rows[0].LastStatus)
	}
	payloads := sender.seen[rows[0].ID]
	if len(payloads) != 2 || payloads[0] != payloads[1] {
		t.Fatalf("retry sent different bytes:\n%s\n%s", payloads[0], payloads[1])
	}
	if rows[0].DeliveredAt == nil {
		t.Fatal("delivered row has no delivered_at")
	}
}

// TestEngineSpendsItsBudgetTerminally proves the terminal state: once the budget is spent the
// row is failed, not rescheduled — no further attempts are made, and the last error names what
// the endpoint said.
func TestEngineSpendsItsBudgetTerminally(t *testing.T) {
	store := newFakeStore()
	sub := subFor("https://example.com/hook")
	store.insertSub(sub)

	sender := &scriptedSender{statuses: []int{500, 503, 504, 502}}
	e, bus := testEngine(t, store, sender)
	runEngine(t, e)

	if _, err := bus.Publish(events.TypeFeedStale, map[string]any{"feed_id": "feed-1"}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	waitUntil(t, 5*time.Second, func() bool {
		rows := store.rowsFor(sub.ID)
		return len(rows) == 1 && rows[0].State == storage.WebhookFailed
	})
	rows := store.rowsFor(sub.ID)
	if rows[0].Attempts != 3 {
		t.Fatalf("attempts = %d, want 3 (the engine's budget in this test)", rows[0].Attempts)
	}
	if !strings.Contains(rows[0].LastError, "504") {
		t.Fatalf("last error = %q, want the last endpoint status", rows[0].LastError)
	}
	// A dead row must not be reattempted by later polls.
	time.Sleep(50 * time.Millisecond)
	if got := sender.attempts(rows[0].ID); got != 3 {
		t.Fatalf("attempts after terminal failure = %d, want 3", got)
	}
}

// TestEngineIsolatesSlowEndpoints proves the isolation promise: a subscription whose endpoint
// never answers does not stall another subscription's delivery, because the groups run
// concurrently and a dead endpoint spends only its own timeout.
func TestEngineIsolatesSlowEndpoints(t *testing.T) {
	store := newFakeStore()
	dead := subFor("https://dead.example.com/")
	dead.ID = "whk-dead"
	dead.EventTypes = []string{"feed.stale", "policy.published"}
	live := subFor("https://live.example.com/")
	live.ID = "whk-live"
	live.EventTypes = []string{"policy.published"}
	store.insertSub(dead)
	store.insertSub(live)

	// The dead endpoint answers every attempt with a network error; the live one succeeds.
	sender := SenderFunc(func(ctx context.Context, sub storage.WebhookSubscriptionRow, d storage.WebhookDeliveryRow) (int, error) {
		if sub.ID == "whk-dead" {
			time.Sleep(5 * time.Millisecond) // a slow endpoint, not a hang
			return 0, errors.New("connection refused")
		}
		return 200, nil
	})

	e, bus := testEngine(t, store, sender)
	runEngine(t, e)

	if _, err := bus.Publish(events.TypePolicyPublished, map[string]any{"policy_id": "pol-1"}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	// The live subscription is delivered while the dead one is still retrying.
	waitUntil(t, 2*time.Second, func() bool {
		rows := store.rowsFor("whk-live")
		return len(rows) == 1 && rows[0].State == storage.WebhookDelivered
	})
	deadRows := store.rowsFor("whk-dead")
	if len(deadRows) != 1 {
		t.Fatalf("dead subscription rows = %d, want 1", len(deadRows))
	}
	// The dead row must record its refusals, but never reach delivered.
	waitUntil(t, 2*time.Second, func() bool {
		d, ok := store.row(deadRows[0].ID)
		return ok && strings.Contains(d.LastError, "connection refused")
	})
	deadRows = store.rowsFor("whk-dead")
	if deadRows[0].State == storage.WebhookDelivered {
		t.Fatal("the dead endpoint was delivered")
	}
	if !strings.Contains(deadRows[0].LastError, "connection refused") {
		t.Fatalf("dead row error = %q", deadRows[0].LastError)
	}
}

// TestBackoffScheduleIsExponentialAndCapped states the schedule a runbook can quote: 30s,
// 60s, 120s... capped at 30m, doubling per attempt after the first.
func TestBackoffScheduleIsExponentialAndCapped(t *testing.T) {
	e := &Engine{BaseBackoff: 30 * time.Second, BackoffCap: 30 * time.Minute}
	want := []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second, 240 * time.Second, 480 * time.Second, 960 * time.Second, 30 * time.Minute, 30 * time.Minute}
	for i, w := range want {
		if got := e.backoff(i + 1); got != w {
			t.Fatalf("backoff(%d) = %v, want %v", i+1, got, w)
		}
	}
}

// TestEngineStopsWithTheContext proves the loops are context-bounded: Run returns when the
// context is cancelled, rather than leaving goroutines behind.
func TestEngineStopsWithTheContext(t *testing.T) {
	store := newFakeStore()
	store.insertSub(subFor("https://example.com/hook"))
	sender := &scriptedSender{statuses: []int{200}}
	e, bus := testEngine(t, store, sender)
	cancel, done := runEngine(t, e)

	if _, err := bus.Publish(events.TypeFeedStale, nil); err != nil {
		t.Fatalf("publish: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v after cancel, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

// SenderFunc adapts a function to the Sender seam.
type SenderFunc func(ctx context.Context, sub storage.WebhookSubscriptionRow, d storage.WebhookDeliveryRow) (int, error)

func (f SenderFunc) Send(ctx context.Context, sub storage.WebhookSubscriptionRow, d storage.WebhookDeliveryRow) (int, error) {
	return f(ctx, sub, d)
}
