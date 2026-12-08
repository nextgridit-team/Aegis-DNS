// Package feedbridge publishes the ingest stale emitter's verdicts onto the event bus.
//
// The grading of "is this feed stale" stays where M2 put it: internal/ingest's StaleEmitter
// decides, deduped by (feed id, refresh interval index). This package is the wire between
// that decision and the bus, and it does exactly two things — call Emit on a clock, and
// publish each returned event as a `feed.stale` event. It holds no freshness rule of its
// own, so there is still one implementation of "stale" (D70, criterion 9).
//
// It lives in its own package rather than in internal/events so that internal/events stays
// standard-library only: nothing that imports the bus inherits the store and the ingest
// pipeline.
package feedbridge

import (
	"context"
	"log/slog"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
)

// Emitter is the seam the bridge evaluates. *ingest.StaleEmitter satisfies it.
type Emitter interface {
	Emit(ctx context.Context) ([]ingest.StaleEvent, error)
}

// Payload is one feed.stale event body: the emitter's own fields, with the threshold
// rendered as a duration string.
//
// The threshold is the one field that is not a verbatim struct copy. ingest.StaleEvent
// carries a time.Duration, which JSON-encodes as a nanosecond count; ruling D69(c) says a
// duration crosses the wire as a string a driving agent can read ("2h0m0s"). Everything
// else — feed id, name, class, state, last sync, interval — is the emitter's value
// unchanged, and a test asserts the round trip.
type Payload struct {
	FeedID    int64     `json:"feed_id"`
	FeedName  string    `json:"feed_name"`
	Class     string    `json:"class"`
	State     string    `json:"state"`
	LastSync  time.Time `json:"last_sync"`
	Threshold string    `json:"threshold"`
	Interval  uint64    `json:"interval"`
}

// PayloadOf renders one emitter event for the wire.
func PayloadOf(ev ingest.StaleEvent) Payload {
	return Payload{
		FeedID:    ev.FeedID,
		FeedName:  ev.FeedName,
		Class:     ev.Class,
		State:     string(ev.State),
		LastSync:  ev.LastSync.UTC(),
		Threshold: ev.Threshold.String(),
		Interval:  ev.Interval,
	}
}

// Bridge polls an emitter and publishes what it says is due.
type Bridge struct {
	Bus      *events.Bus
	Emitter  Emitter
	Interval time.Duration
	Log      *slog.Logger
}

// DefaultInterval is how often the bridge evaluates staleness. It is a poll, not a timer:
// the emitter's dedupe key is the refresh interval, so a shorter poll only makes the first
// event of an interval arrive sooner.
const DefaultInterval = 30 * time.Second

// EvalOnce evaluates once and publishes every event that is due. It returns the published
// events so a caller (or a test) can see exactly what went on the bus.
func (b *Bridge) EvalOnce(ctx context.Context) ([]events.Event, error) {
	if b.Bus == nil || b.Emitter == nil {
		return nil, nil
	}
	due, err := b.Emitter.Emit(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]events.Event, 0, len(due))
	for _, ev := range due {
		published, perr := b.Bus.Publish(events.TypeFeedStale, PayloadOf(ev))
		if perr != nil {
			return out, perr
		}
		out = append(out, published)
	}
	return out, nil
}

// Run evaluates immediately and then on every tick until ctx is cancelled. A failing
// evaluation is logged and retried on the next tick: a store hiccup is not a reason to stop
// telling subscribers about the feeds it could read.
func (b *Bridge) Run(ctx context.Context) {
	interval := b.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	b.evalAndLog(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.evalAndLog(ctx)
		}
	}
}

func (b *Bridge) evalAndLog(ctx context.Context) {
	published, err := b.EvalOnce(ctx)
	if err != nil {
		if b.Log != nil {
			b.Log.Warn("feed.stale evaluation failed", "err", err)
		}
		return
	}
	if b.Log != nil && len(published) > 0 {
		b.Log.Info("feed.stale published", "count", len(published))
	}
}
