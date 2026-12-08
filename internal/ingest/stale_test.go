package ingest

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// TestStaleEmitsOncePerInterval is criterion 9's event half: exactly one feed.stale per interval
// per feed, keyed on Aegis's own last-sync time, with the state, the last sync and the threshold
// that fired in the event.
func TestStaleEmitsOncePerInterval(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0.0.0.0 ads.example.com\n"))
	})
	feed, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "alpha", Format: storage.FormatHosts, URL: srv.URL,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/t", AckBy: "test",
		Class: "ads", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	em := NewStaleEmitter(h.store, h.clock.Now)

	// Fresh: nothing to say.
	events, err := em.Emit(ctx)
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("%d events while fresh, want 0", len(events))
	}

	// Three intervals later: one warning, once.
	h.clock.Advance(3*time.Hour + time.Minute)
	events, err = em.Emit(ctx)
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if len(events) != 1 || events[0].State != Warning {
		t.Fatalf("events = %+v, want one warning", events)
	}
	if events[0].Threshold != 2*time.Hour {
		t.Fatalf("threshold = %s, want 2x refresh (2h)", events[0].Threshold)
	}
	if events[0].Interval != 3 {
		t.Fatalf("interval index = %d, want 3", events[0].Interval)
	}

	// Re-evaluated inside the same interval: still one, and no second event.
	for i := 0; i < 3; i++ {
		again, err := em.Emit(ctx)
		if err != nil {
			t.Fatalf("Emit: %v", err)
		}
		if len(again) != 0 {
			t.Fatalf("a re-evaluation inside the interval emitted %d events", len(again))
		}
	}

	// Crossing into the next interval: a second event.
	h.clock.Advance(time.Hour)
	events, err = em.Emit(ctx)
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if len(events) != 1 || events[0].Interval != 4 {
		t.Fatalf("events = %+v, want one at interval 4", events)
	}
}

// TestStaleIsCriticalAtTwentyFourHoursForSecurityClasses pins the other threshold.
func TestStaleIsCriticalAtTwentyFourHoursForSecurityClasses(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0.0.0.0 evil.example.com\n"))
	})
	feed, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "phish", Format: storage.FormatHosts, URL: srv.URL,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/t", AckBy: "test",
		Class: "phishing", RefreshEvery: 6 * time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	em := NewStaleEmitter(h.store, h.clock.Now)

	h.clock.Advance(23 * time.Hour)
	events, err := em.Emit(ctx)
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if len(events) != 1 || events[0].State != Warning {
		t.Fatalf("at 23h events = %+v, want one warning", events)
	}

	h.clock.Advance(2 * time.Hour)
	events, err = em.Emit(ctx)
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if len(events) != 1 || events[0].State != Critical {
		t.Fatalf("at 25h events = %+v, want one critical", events)
	}
	if events[0].Threshold != 24*time.Hour {
		t.Fatalf("critical threshold = %s, want 24h", events[0].Threshold)
	}
}

// TestStaleCannotBeClearedByStoredMetadata is criterion 9's last sentence: staleness is computed
// only from Aegis's own fetch timestamps, so a feed whose stored row claims a fresher time has no
// effect - there is nothing on the row to clear a stale flag with, and the test says so by
// mutating the row and finding the state unchanged.
func TestStaleCannotBeClearedByStoredMetadata(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0.0.0.0 ads.example.com\n"))
	})
	feed, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "alpha", Format: storage.FormatHosts, URL: srv.URL,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/t", AckBy: "test",
		Class: "ads", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	h.clock.Advance(5 * time.Hour)

	// A publisher-supplied "fresher" claim written into the feed's own row (a class string that
	// looks like metadata) changes nothing: the state comes from the sync record.
	if _, err := h.store.DB().Exec(`UPDATE feeds SET class = 'ads; updated=2099-01-01T00:00:00Z' WHERE id = ?`, feed.ID); err != nil {
		t.Fatalf("update: %v", err)
	}
	last, err := h.store.LastSuccessfulSync(ctx, feed.ID)
	if err != nil {
		t.Fatalf("LastSuccessfulSync: %v", err)
	}
	refetched, err := h.store.GetFeed(ctx, feed.ID)
	if err != nil {
		t.Fatalf("GetFeed: %v", err)
	}
	if got := State(true, last.FinishedAt, refetched.RefreshEvery, refetched.Class, h.clock.Now()); got == Fresh {
		t.Fatalf("a stored metadata field cleared staleness: state = %s", got)
	}
}
