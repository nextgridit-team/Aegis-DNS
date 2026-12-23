package events_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
)

func publish(t *testing.T, b *events.Bus, n int) []events.Event {
	t.Helper()
	out := make([]events.Event, 0, n)
	for i := 0; i < n; i++ {
		ev, err := b.Publish(events.TypeFeedStale, map[string]any{"i": i})
		if err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
		out = append(out, ev)
	}
	return out
}

// TestSequenceIsGaplessAndMonotonic is the property a resuming client depends on: the order
// is one counter, and nothing reuses a number.
func TestSequenceIsGaplessAndMonotonic(t *testing.T) {
	b := events.NewBus(64)
	defer b.Close()
	saw := publish(t, b, 10)
	for i, ev := range saw {
		if ev.Sequence != uint64(i+1) {
			t.Fatalf("event %d has sequence %d, want %d", i, ev.Sequence, i+1)
		}
		if ev.Type != events.TypeFeedStale {
			t.Fatalf("type = %q", ev.Type)
		}
		if ev.At.Location() != time.UTC || ev.At.IsZero() {
			t.Fatalf("at = %v, want a UTC timestamp", ev.At)
		}
	}
	if got := b.Latest(); got != 10 {
		t.Fatalf("latest = %d, want 10", got)
	}
}

// TestSinceResumesAndReportsTruncation is M4 criterion 7 at the bus level: a cursor inside
// the ring returns only later events; a cursor that has been evicted says so instead of
// silently renumbering.
func TestSinceResumesAndReportsTruncation(t *testing.T) {
	b := events.NewBus(4)
	defer b.Close()
	publish(t, b, 10) // ring now holds 7..10

	got, truncated := b.Since(8)
	if truncated {
		t.Fatal("cursor 8 is still retained, truncated should be false")
	}
	if len(got) != 2 || got[0].Sequence != 9 || got[1].Sequence != 10 {
		t.Fatalf("since 8 = %v, want 9 and 10", sequences(got))
	}

	if _, truncated := b.Since(2); !truncated {
		t.Fatal("cursor 2 was evicted, truncated should be true")
	}
	all, _ := b.Since(0)
	if len(all) != 4 || all[0].Sequence != 7 {
		t.Fatalf("since 0 = %v, want the whole retained window 7..10", sequences(all))
	}
	if _, truncated := b.Since(0); truncated {
		t.Fatal("a fresh read is never truncated")
	}
}

// TestSubscriberReceivesPublishedEvents is the basic fan-out.
func TestSubscriberReceivesPublishedEvents(t *testing.T) {
	b := events.NewBus(16)
	defer b.Close()
	sub, err := b.Subscribe(0, events.SubscribeOptions{})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer sub.Close()

	ev, err := b.Publish(events.TypeFeedStale, map[string]any{"feed_id": 3})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	select {
	case got := <-sub.C():
		if got.Sequence != ev.Sequence {
			t.Fatalf("got sequence %d, want %d", got.Sequence, ev.Sequence)
		}
		var payload map[string]any
		if err := json.Unmarshal(got.Payload, &payload); err != nil {
			t.Fatalf("payload: %v", err)
		}
		if payload["feed_id"] != float64(3) {
			t.Fatalf("payload = %v", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event delivered")
	}
}

// TestReplayThenLiveHasNoGap proves the replay-then-live join is atomic: a subscriber that
// starts at an old cursor sees the backlog and every later event, in order, with no hole.
func TestReplayThenLiveHasNoGap(t *testing.T) {
	b := events.NewBus(64)
	defer b.Close()
	publish(t, b, 3)
	sub, err := b.Subscribe(1, events.SubscribeOptions{Buffer: 8})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer sub.Close()
	publish(t, b, 2)

	var seen []uint64
	for len(seen) < 4 {
		select {
		case ev := <-sub.C():
			seen = append(seen, ev.Sequence)
		case <-time.After(2 * time.Second):
			t.Fatalf("stalled after %v", seen)
		}
	}
	for i, want := range []uint64{2, 3, 4, 5} {
		if seen[i] != want {
			t.Fatalf("seen = %v, want 2,3,4,5", seen)
		}
	}
}

// TestSlowSubscriberIsDroppedNotBlocking is M4 criterion 6's mechanism: a subscriber that
// never reads neither blocks the producer nor grows without bound; it loses events, the
// counter moves, and after two overflow windows it is closed with a reason.
func TestSlowSubscriberIsDroppedNotBlocking(t *testing.T) {
	b := events.NewBus(1024)
	defer b.Close()
	sub, err := b.Subscribe(0, events.SubscribeOptions{Buffer: 2, OverflowWindows: 2})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	done := make(chan struct{})
	go func() {
		publish(t, b, 50) // never read: buffer fills on the 3rd, overflow closes on the 4th
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Publish blocked on a subscriber that never reads")
	}

	if b.Dropped() == 0 {
		t.Fatal("bus dropped counter did not move")
	}
	select {
	case <-sub.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("slow subscriber was not closed")
	}
	if got := sub.Reason(); got != "slow_subscriber" {
		t.Fatalf("reason = %q, want slow_subscriber", got)
	}
	if sub.Dropped() == 0 {
		t.Fatal("per-subscription drop counter did not move")
	}
	if b.Subscribers() != 0 {
		t.Fatalf("subscribers = %d after closure, want 0", b.Subscribers())
	}
}

// TestOneSubscriberClosingDoesNotAffectAnother is the isolation in the other direction: a
// closing subscriber must not take its neighbour's stream with it.
func TestOneSubscriberClosingDoesNotAffectAnother(t *testing.T) {
	b := events.NewBus(16)
	defer b.Close()
	a, err := b.Subscribe(0, events.SubscribeOptions{})
	if err != nil {
		t.Fatalf("subscribe a: %v", err)
	}
	c, err := b.Subscribe(0, events.SubscribeOptions{})
	if err != nil {
		t.Fatalf("subscribe c: %v", err)
	}
	a.Close()
	if _, err := b.Publish(events.TypeFeedStale, nil); err != nil {
		t.Fatalf("publish after close: %v", err)
	}
	select {
	case ev := <-c.C():
		if ev.Sequence != 1 {
			t.Fatalf("sequence = %d", ev.Sequence)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("surviving subscriber got nothing")
	}
	select {
	case _, ok := <-a.C():
		if ok {
			t.Fatal("closed subscription delivered an event")
		}
	case <-time.After(time.Second):
		t.Fatal("closed subscription channel was not closed")
	}
}

// TestCloseEndsEverySubscriber keeps shutdown honest: a bus that closed must not leave a
// reader waiting forever.
func TestCloseEndsEverySubscriber(t *testing.T) {
	b := events.NewBus(8)
	sub, err := b.Subscribe(0, events.SubscribeOptions{})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	b.Close()
	select {
	case _, ok := <-sub.C():
		if ok {
			t.Fatal("event after close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("subscriber not closed by bus close")
	}
	if _, err := b.Publish(events.TypeFeedStale, nil); err == nil {
		t.Fatal("publish on a closed bus succeeded")
	}
}

// TestPublishRejectsUnmarshalablePayload keeps the sequence gapless: a producer bug is an
// error at the call site, not a gap every subscriber has to reason about.
func TestPublishRejectsUnmarshalablePayload(t *testing.T) {
	b := events.NewBus(4)
	defer b.Close()
	if _, err := b.Publish(events.TypeFeedStale, func() {}); err == nil {
		t.Fatal("publishing a func succeeded")
	}
	if b.Latest() != 0 {
		t.Fatalf("latest = %d after a refused publish, want 0", b.Latest())
	}
}

func sequences(evs []events.Event) []uint64 {
	out := make([]uint64, len(evs))
	for i, ev := range evs {
		out[i] = ev.Sequence
	}
	return out
}

// TestKnownTypesListsTheWholeVocabulary pins the authoring-side validation set: a subscription's
// event-type filter is validated against KnownTypes, so a type that is publishable but missing
// from the list is a type no webhook can subscribe to, and a stale entry is a type that looks
// subscribable but never fires. Both directions of drift fail here.
func TestKnownTypesListsTheWholeVocabulary(t *testing.T) {
	got := events.KnownTypes()
	want := []string{
		events.TypeFeedStale, events.TypePolicyExpired, events.TypePolicyPublished,
		events.TypePolicyReverted, events.TypePolicyDeleted, events.TypeFindingRaised,
		events.TypeFindingUpdated, events.TypeFindingClosed, events.TypeEvidenceReceived,
		events.TypeRetentionPruned,
		events.TypeRetentionPruneFailed, events.TypeRetentionDisabled,
	}
	if len(got) != len(want) {
		t.Fatalf("KnownTypes has %d entries, want %d", len(got), len(want))
	}
	seen := map[string]bool{}
	for i, typ := range got {
		if typ != want[i] {
			t.Fatalf("KnownTypes[%d] = %q, want %q (declaration order)", i, typ, want[i])
		}
		if seen[typ] {
			t.Fatalf("KnownTypes lists %q twice", typ)
		}
		seen[typ] = true
	}
}
