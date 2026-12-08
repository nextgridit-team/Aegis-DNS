package feedbridge_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/events/feedbridge"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
)

// fakeEmitter stands in for ingest.StaleEmitter. The bridge is not allowed to invent
// staleness, so a fake that returns a fixed list is exactly the contract: whatever the
// emitter says is due, goes on the bus, and nothing else does.
type fakeEmitter struct {
	mu    sync.Mutex
	calls int
	due   []ingest.StaleEvent
	err   error
}

func (f *fakeEmitter) Emit(context.Context) ([]ingest.StaleEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.due, nil
}

// TestPayloadIsTheEmittersEvent proves the bus carries the emitter's payload, field for
// field, with only the duration rendered as a string (D69(c)).
func TestPayloadIsTheEmittersEvent(t *testing.T) {
	last := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	due := ingest.StaleEvent{
		FeedID: 7, FeedName: "phish", Class: "phishing", State: ingest.Warning,
		LastSync: last, Threshold: 2 * time.Hour, Interval: 3,
	}
	bus := events.NewBus(8)
	defer bus.Close()
	br := &feedbridge.Bridge{Bus: bus, Emitter: &fakeEmitter{due: []ingest.StaleEvent{due}}}

	published, err := br.EvalOnce(context.Background())
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if len(published) != 1 {
		t.Fatalf("published %d events, want 1", len(published))
	}
	if published[0].Type != events.TypeFeedStale {
		t.Fatalf("type = %q", published[0].Type)
	}

	var got map[string]any
	if err := json.Unmarshal(published[0].Payload, &got); err != nil {
		t.Fatalf("payload: %v", err)
	}
	want := map[string]any{
		"feed_id": float64(7), "feed_name": "phish", "class": "phishing",
		"state": "warning", "last_sync": "2026-12-07T10:00:00Z",
		"threshold": "2h0m0s", "interval": float64(3),
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("payload[%q] = %v, want %v", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("payload has %d fields, want %d: %v", len(got), len(want), got)
	}

	// The threshold must read back as the emitter's duration, not as a number of
	// nanoseconds that happens to look like one.
	d, err := time.ParseDuration(got["threshold"].(string))
	if err != nil {
		t.Fatalf("threshold %q is not a parseable duration: %v", got["threshold"], err)
	}
	if d != due.Threshold {
		t.Fatalf("threshold parsed as %v, want %v", d, due.Threshold)
	}
}

// TestNothingDuePublishesNothing is the other half of "exactly one event per interval": a
// tick that the emitter says is not due must not put anything on the bus.
func TestNothingDuePublishesNothing(t *testing.T) {
	bus := events.NewBus(8)
	defer bus.Close()
	br := &feedbridge.Bridge{Bus: bus, Emitter: &fakeEmitter{}}
	published, err := br.EvalOnce(context.Background())
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if len(published) != 0 || bus.Latest() != 0 {
		t.Fatalf("published %d events (latest %d), want none", len(published), bus.Latest())
	}
}

// TestRunPollsUntilCancelled keeps the loop honest: it evaluates on start and on ticks, and
// stops when the context is cancelled.
func TestRunPollsUntilCancelled(t *testing.T) {
	bus := events.NewBus(64)
	defer bus.Close()
	em := &fakeEmitter{}
	br := &feedbridge.Bridge{Bus: bus, Emitter: em, Interval: 10 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { br.Run(ctx); close(done) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		em.mu.Lock()
		n := em.calls
		em.mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
	em.mu.Lock()
	calls := em.calls
	em.mu.Unlock()
	if calls < 3 {
		t.Fatalf("emitter evaluated %d times, want at least 3 (start + ticks)", calls)
	}
}

// TestEmitterFailureIsNotFatal: a store error on one tick is logged and retried, not
// propagated into a stopped bridge.
func TestEmitterFailureIsNotFatal(t *testing.T) {
	bus := events.NewBus(8)
	defer bus.Close()
	br := &feedbridge.Bridge{Bus: bus, Emitter: &fakeEmitter{err: context.DeadlineExceeded}}
	if _, err := br.EvalOnce(context.Background()); err == nil {
		t.Fatal("eval swallowed the emitter's error")
	}
	if bus.Latest() != 0 {
		t.Fatal("a failed evaluation published an event")
	}
}
