package main

// The data plane's EventSink in this build: one DEBUG line per answered query, so the
// resolved client tag and the upstream that answered are visible without the management
// plane (M1.5 criterion 5, D38(b)). It is bounded and drops rather than blocking, which
// is the EventSink contract; the durable query log is M3's storage work.

import (
	"context"
	"log/slog"
	"sync/atomic"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
)

type queryLog struct {
	logger  *slog.Logger
	events  chan dns.QueryEvent
	dropped atomic.Uint64
}

func newQueryLog(logger *slog.Logger, size int) *queryLog {
	if size < 1 {
		size = 1024
	}
	return &queryLog{logger: logger, events: make(chan dns.QueryEvent, size)}
}

// Run writes buffered events until ctx is cancelled, then drains what is already queued:
// a query answered before shutdown is a query the log owes a line for.
func (q *queryLog) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case ev := <-q.events:
					q.write(ev)
				default:
					return
				}
			}
		case ev := <-q.events:
			q.write(ev)
		}
	}
}

func (q *queryLog) write(ev dns.QueryEvent) {
	q.logger.Debug("query",
		"client_tag", ev.ClientTag,
		"client", ev.ClientIP.String(),
		"name", ev.Name,
		"qtype", ev.QType,
		"protocol", ev.Protocol.String(),
		"rcode", ev.Rcode,
		"action", ev.Action.String(),
		"rule", ev.RuleID,
		"upstream", ev.Upstream,
		"generation", ev.Generation,
		"from_cache", ev.FromCache,
		"detail", ev.Detail)
}

// Emit never blocks the answer path. The rule (D51): a full buffer drops the NEWEST event
// and counts it — no pop-and-push on the answer path, and no reordering — and the count is
// always reported, never silent (event_dropped on the shutdown line, EngineStatus
// .DroppedEvents). The durable queue with gap markers is M3's, where dropping is a
// storage decision rather than a liveness one.
func (q *queryLog) Emit(ev dns.QueryEvent) {
	select {
	case q.events <- ev:
	default:
		q.dropped.Add(1)
	}
}

func (q *queryLog) Dropped() uint64 { return q.dropped.Load() }
