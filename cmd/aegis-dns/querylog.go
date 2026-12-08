package main

// The data plane's EventSink in this build: one DEBUG line per answered query, so the
// resolved client tag and the upstream that answered are visible without the management
// plane (M1.5 criterion 5, D38(b)), plus the handoff of the same fact to the management
// plane's query log over the AF_UNIX datagram socket when one is configured.
//
// The two destinations share one bounded queue and one drop counter. They are one answer-path
// fact with two readers, and two counters would let an operator add them up wrong: Dropped is
// what the resolver knew it could not hand over, whichever reader it was on the way to.
//
// A send that fails — no listener (ENOENT), a listener that is not reading (ECONNREFUSED), a
// full socket buffer (EAGAIN), an oversized record — is a drop. Nothing retries in-line and
// nothing waits, because a resolver that stalls on telemetry has traded its availability for a
// log line.

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/querylog"
)

// dropLogInterval bounds how often a failing handoff is reported. A missing listener is a normal
// state while the management plane restarts, and one line per query would turn that state into a
// flood that hides the queries themselves.
const dropLogInterval = 10 * time.Second

type queryLog struct {
	logger   *slog.Logger
	events   chan dns.QueryEvent
	dropped  atomic.Uint64
	sender   *querylog.Sender // nil when dns.query_log_socket is empty
	lastNote atomic.Int64     // unix nanos of the last drop warning
}

func newQueryLog(logger *slog.Logger, size int, sender *querylog.Sender) *queryLog {
	if size < 1 {
		size = 1024
	}
	return &queryLog{logger: logger, events: make(chan dns.QueryEvent, size), sender: sender}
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
	if q.sender == nil {
		return
	}
	// The count rides with the record so the management plane learns what this process could not
	// hand over: a record that was dropped cannot carry its own absence.
	if err := q.sender.Send(ev, q.dropped.Load()); err != nil {
		q.dropped.Add(1)
		q.note(err)
	}
}

// note reports a failing handoff at most once per interval, so an absent listener is one line
// rather than one per query.
func (q *queryLog) note(err error) {
	now := time.Now().UnixNano()
	last := q.lastNote.Load()
	if now-last < int64(dropLogInterval) || !q.lastNote.CompareAndSwap(last, now) {
		return
	}
	q.logger.Warn("query log record not handed over", "dropped", q.dropped.Load(), "err", err)
}

// Emit never blocks the answer path. The rule (D51): a full buffer drops the NEWEST event
// and counts it — no pop-and-push on the answer path, and no reordering — and the count is
// always reported, never silent (event_dropped on the shutdown line, EngineStatus
// .DroppedEvents).
func (q *queryLog) Emit(ev dns.QueryEvent) {
	select {
	case q.events <- ev:
	default:
		q.dropped.Add(1)
	}
}

func (q *queryLog) Dropped() uint64 { return q.dropped.Load() }
