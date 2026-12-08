package ingest

import (
	"context"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// StaleEvent is one feed.stale emission: which feed, what state, and the threshold that fired.
// Nothing here comes from the source — a publisher-supplied manifest or telemetry field cannot
// clear a stale flag, because there is nothing in the pipeline that reads one (criterion 9).
type StaleEvent struct {
	FeedID    int64         `json:"feed_id"`
	FeedName  string        `json:"feed_name"`
	Class     string        `json:"class"`
	State     Freshness     `json:"state"`
	LastSync  time.Time     `json:"last_sync"`
	Threshold time.Duration `json:"threshold"`
	// Interval is the index of the refresh interval, counted from Aegis's own last-sync
	// timestamp. It is the dedupe key: one event per interval per feed.
	Interval uint64 `json:"interval"`
}

type staleKey struct {
	feed     int64
	interval uint64
}

// StaleEmitter emits feed.stale at most once per interval per feed.
//
// The dedupe key is (feed id, interval index), so a state that persists across two intervals
// yields two events while re-evaluating five times inside one interval yields one. The clock is
// injected: there is no ticker here, and the caller decides when to evaluate.
type StaleEmitter struct {
	store *storage.Store
	now   func() time.Time
	seen  map[staleKey]bool
}

// NewStaleEmitter wires an emitter. now defaults to the wall clock in UTC.
func NewStaleEmitter(store *storage.Store, now func() time.Time) *StaleEmitter {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &StaleEmitter{store: store, now: now, seen: make(map[staleKey]bool)}
}

// Emit evaluates every feed and returns the events that are due. A feed that has never synced
// produces nothing: never_synced has no refresh interval to be behind (D57).
func (e *StaleEmitter) Emit(ctx context.Context) ([]StaleEvent, error) {
	feeds, err := e.store.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	now := e.now().UTC()
	var events []StaleEvent
	for _, f := range feeds {
		last, err := e.store.LastSuccessfulSync(ctx, f.ID)
		if err != nil || last.FinishedAt.IsZero() {
			continue
		}
		state := State(true, last.FinishedAt, f.RefreshEvery, f.Class, now)
		if state == Fresh {
			continue
		}
		if f.RefreshEvery <= 0 {
			continue
		}
		interval := uint64(now.Sub(last.FinishedAt) / f.RefreshEvery)
		key := staleKey{feed: f.ID, interval: interval}
		if e.seen[key] {
			continue
		}
		e.seen[key] = true
		threshold := 2 * f.RefreshEvery
		if state == Critical {
			threshold = criticalAge
		}
		events = append(events, StaleEvent{
			FeedID:    f.ID,
			FeedName:  f.Name,
			Class:     f.Class,
			State:     state,
			LastSync:  last.FinishedAt,
			Threshold: threshold,
			Interval:  interval,
		})
	}
	return events, nil
}
