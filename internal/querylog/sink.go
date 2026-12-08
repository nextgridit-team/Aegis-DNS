// Package querylog is the handoff between the answer path and the durable query log.
//
// Two processes: the data plane answers queries and links no storage, while the
// management plane owns the database. This package is the data-plane half — a bounded
// channel, a drop counter, and nothing that reaches for a database — so importing it can
// never drag SQLite into the answer path. The other half is internal/querylog/drain.
//
// The rule the buffer exists to protect: a resolver that blocks on telemetry has traded its
// availability for a log line, which inverts the product's first duty. When the buffer is
// full the newest record is dropped and counted, and the count is published as Stats.Dropped
// — reported, never silent.
package querylog

import (
	"sync/atomic"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
)

// DefaultBuffer is the queue depth between the socket receiver and the query-log writer, in
// records (aegisd's -query-log-buffer). It is a management-plane bound, so it is not a
// resolver-config field: the resolver's handoff is sized by limits.event_sink_size and by the
// socket itself, and a knob in the resolver's file that changed neither would be a lie.
const DefaultBuffer = 4096

// Sink is the data plane's EventSink. Emit never blocks, and it is called after the response
// has been written, so nothing in the answer path waits on a reader.
type Sink struct {
	events  chan dns.QueryEvent
	dropped atomic.Uint64
}

// New builds a sink with a buffer of size records. A size below one is a caller error, not a
// reason to allocate an unbuffered channel: an unbuffered channel would make every Emit block
// or drop, which is the failure the buffer exists to prevent.
func New(size int) *Sink {
	if size < 1 {
		size = 1
	}
	return &Sink{events: make(chan dns.QueryEvent, size)}
}

// Emit queues one fact. Full means dropped: the newest record is the one that goes, so the
// queue stays ordered and nothing is popped on the answer path.
func (s *Sink) Emit(ev dns.QueryEvent) {
	select {
	case s.events <- ev:
	default:
		s.dropped.Add(1)
	}
}

// Dropped is the number of records the handoff lost: the buffer was full, or the drain ran out
// of deadline at shutdown.
func (s *Sink) Dropped() uint64 { return s.dropped.Load() }

// AddDropped records records the drainer could not write inside its deadline. The drainer owns
// the shutdown decision, but the count belongs to the sink, because that is where Stats reads it.
func (s *Sink) AddDropped(n uint64) { s.dropped.Add(n) }

// Records is the handoff. The management plane's drainer is its only reader.
func (s *Sink) Records() <-chan dns.QueryEvent { return s.events }

// Buffered reports how many records are queued, for a status line or a test.
func (s *Sink) Buffered() int { return len(s.events) }
