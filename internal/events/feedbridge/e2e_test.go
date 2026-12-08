package feedbridge_test

// D70 end to end: the real store, the real stale emitter, the real bridge and a real
// subscriber — no fakes between the decision and the delivery. The clock is the only injected
// thing, which is what makes "one event in one interval, two across two" a test rather than a
// sleep.
//
// This is criterion 9's delivery half. The emitter (graded in reviews 066/068) still decides
// what is stale and when; nothing here re-derives freshness.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/events/feedbridge"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// clock is the injected time, shared by the syncer and the emitter so "when Aegis last synced"
// and "what time is it now" move together.
type clock struct{ t time.Time }

func (c *clock) Now() time.Time          { return c.t }
func (c *clock) Advance(d time.Duration) { c.t = c.t.Add(d) }

const hostsBody = "127.0.0.1 ads.example.test\n"

func TestStaleEventReachesSubscriberOncePerInterval(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	clk := &clock{t: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	now := func() time.Time { return clk.Now().UTC() }

	// A real HTTP source, so the sync path is the shipped one.
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, hostsBody)
	}))
	defer src.Close()

	feed, err := store.CreateFeed(ctx, storage.NewFeed{
		Name: "phish", Format: storage.FormatHosts, URL: src.URL,
		License: "CC0-1.0", TermsURL: "https://example.test/terms", AckBy: "e2e-test",
		Class: "phishing", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("create feed: %v", err)
	}
	adapters := func(f storage.Feed, body io.Reader) (intelligence.Adapter, error) {
		return intelligence.NewHosts(body, intelligence.Source{ID: f.Name}), nil
	}
	syncer := ingest.NewSyncer(store, ingest.NewFetcher("e2e"), adapters, now)
	if _, err := syncer.Sync(ctx, feed); err != nil {
		t.Fatalf("sync: %v", err)
	}

	bus := events.NewBus(64)
	defer bus.Close()
	br := &feedbridge.Bridge{Bus: bus, Emitter: ingest.NewStaleEmitter(store, now)}

	// Subscribe before anything is stale: this is the delivery path, not a poll.
	sub, err := bus.Subscribe(0, events.SubscribeOptions{Buffer: 16})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer sub.Close()

	// Inside the first interval the feed is still fresh, so a tick says nothing.
	clk.Advance(30 * time.Minute)
	if _, err := br.EvalOnce(ctx); err != nil {
		t.Fatalf("eval: %v", err)
	}
	if n := drain(sub.C()); n != 0 {
		t.Fatalf("a fresh feed produced %d events", n)
	}

	// Interval 3 (3h on a 1h refresh) is stale: exactly one event, once.
	clk.Advance(150 * time.Minute)
	published, err := br.EvalOnce(ctx)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if len(published) != 1 {
		t.Fatalf("interval 3 published %d events, want 1", len(published))
	}
	if n := drain(sub.C()); n != 1 {
		t.Fatalf("subscriber got %d events in one interval, want 1", n)
	}

	// Re-evaluating inside the same interval adds nothing: the dedupe key is the interval.
	for i := 0; i < 3; i++ {
		clk.Advance(time.Minute)
		if _, err := br.EvalOnce(ctx); err != nil {
			t.Fatalf("eval: %v", err)
		}
	}
	if n := drain(sub.C()); n != 0 {
		t.Fatalf("a second evaluation inside one interval produced %d events, want 0", n)
	}

	// Interval 5: the same state, a new interval, so a second event — that is the half a
	// state-keyed dedupe would fail.
	clk.Advance(2 * time.Hour)
	if _, err := br.EvalOnce(ctx); err != nil {
		t.Fatalf("eval: %v", err)
	}
	if n := drain(sub.C()); n != 1 {
		t.Fatalf("subscriber got %d events across the second interval, want 1 more", n)
	}

	// Two events total, with the sequences the bus assigned and strictly increasing.
	retained, _ := bus.Since(0)
	if len(retained) != 2 {
		t.Fatalf("bus holds %d events, want 2: %+v", len(retained), retained)
	}
	if retained[0].Sequence >= retained[1].Sequence {
		t.Fatalf("sequence did not increase: %d then %d", retained[0].Sequence, retained[1].Sequence)
	}
	if retained[1].Type != events.TypeFeedStale {
		t.Fatalf("type = %q", retained[1].Type)
	}
}

// TestStoppedSubscriberCountsDrops is the other half of the isolation claim: a subscriber that
// stops reading loses events, the bus keeps counting them, and the producer is not slowed.
func TestStoppedSubscriberCountsDrops(t *testing.T) {
	bus := events.NewBus(32)
	defer bus.Close()

	// A one-slot buffer that is never read. OverflowWindows negative: the subscription stays
	// open so the counter is what tells an operator what happened, rather than a silent close.
	sub, err := bus.Subscribe(0, events.SubscribeOptions{Buffer: 1, OverflowWindows: -1})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer sub.Close()

	const published = 10
	start := time.Now()
	br := &feedbridge.Bridge{Bus: bus, Emitter: &fakeEmitter{due: []ingest.StaleEvent{{
		FeedID: 1, FeedName: "phish", Class: "phishing", State: ingest.Warning,
		LastSync: time.Now().Add(-3 * time.Hour), Threshold: 2 * time.Hour, Interval: 3,
	}}}}
	for i := 0; i < published; i++ {
		if _, err := br.EvalOnce(context.Background()); err != nil {
			t.Fatalf("eval: %v", err)
		}
	}
	elapsed := time.Since(start)

	// One event fits the buffer; the rest are drops.
	wantDrops := uint64(published - 1)
	if got := sub.Dropped(); got != wantDrops {
		t.Fatalf("subscription dropped %d, want %d", got, wantDrops)
	}
	if got := bus.Dropped(); got != wantDrops {
		t.Fatalf("bus dropped %d, want %d", got, wantDrops)
	}
	// The producer was never blocked on the reader. The bound is generous on purpose: this
	// asserts "not blocked", not a latency figure, and a figure would be a measurement
	// without an instrument.
	if elapsed > 5*time.Second {
		t.Fatalf("%d publishes took %v with a stopped subscriber: the producer waited", published, elapsed)
	}

	// The events are still in the retrieval window: a drop is a subscriber's loss, not the
	// bus's, so a later reader can still see what happened.
	if n := len(mustSince(t, bus, 0)); n != published {
		t.Fatalf("retained window holds %d events, want %d", n, published)
	}
}

func mustSince(t *testing.T, bus *events.Bus, after uint64) []events.Event {
	t.Helper()
	out, _ := bus.Since(after)
	return out
}

func drain(c <-chan events.Event) int {
	n := 0
	for {
		select {
		case _, open := <-c:
			if !open {
				return n
			}
			n++
		default:
			return n
		}
	}
}
