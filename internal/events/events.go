// Package events is the platform's event bus: one bounded ring of typed events, and
// non-blocking per-subscriber fan-out with a drop counter.
//
// Rules of this package:
//
//   - A publisher never blocks on a subscriber. A subscriber that stops reading loses
//     events and increments the drop counter; it does not slow the producer down. This is
//     the isolation M4 criterion 6 asks for, and it is why the bus is a ring plus non-blocking
//     sends rather than a channel per producer.
//   - Sequence is the only ordering. It starts at 1, increases by one per published event,
//     and never repeats — including across a drop, so a client that resumes from a sequence
//     can tell "nothing happened" from "I lost events".
//   - The ring is the retrieval window. `Since` answers "what came after N", and says
//     `truncated` when the requested point has already been evicted, rather than silently
//     renumbering (M4 criterion 7).
//   - The package has no dependencies beyond the standard library. Producers (the stale
//     emitter, the query path) publish into it; transports (REST SSE, MCP) read from it;
//     neither is imported here, so the bus cannot create a cycle or leak a transport concern
//     into a producer.
package events

import (
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Event types. A type is a dotted lowercase name; the payload is the producer's own
// structure, JSON-encoded, and a subscriber that does not recognise a type ignores it.
const (
	// TypeFeedStale is emitted once per refresh interval for a feed whose stored last
	// successful sync is older than twice its refresh interval (or 24 h for a
	// phishing/malware class). The payload is defined by internal/ingest's StaleEvent and
	// rendered by internal/events/feedbridge.
	TypeFeedStale = "feed.stale"

	// TypePolicyExpired is emitted once per expired temporary policy by the management plane's
	// expiry sweep, after the policy's deadline has passed and before the sweep records that it
	// was announced. The payload is internal/expirysweep's Payload: policy id, name, expires_at.
	//
	// The row it describes still reads `active`: expiry is a read filter, not a lifecycle
	// transition, and `state` has exactly one writer (SetPolicyState).
	TypePolicyExpired = "policy.expired"

	// TypePolicyPublished is emitted once per generation that lands in the data plane: an
	// admin publish, a ruleset revert, or the republish a delete or expiry produces. Payload
	// is app.PolicyPublishedEvent: the generation, its rule count and content hash, and what
	// caused it. Creating or updating a policy row is not itself an event — the rules do not
	// reach a resolver until a generation carries them.
	TypePolicyPublished = "policy.published"

	// TypePolicyReverted is emitted when an admin reverts the rule set to an earlier
	// generation, after the new generation has landed. Payload is app.PolicyRevertedEvent:
	// the generation reverted from, the generation now serving, and its rule count. A revert
	// is a publish with a named cause, but it is reported as its own type because "the rules
	// went backwards" is the fact an operator needs to see without diffing two generations.
	TypePolicyReverted = "policy.reverted"

	// TypePolicyDeleted is emitted when a policy is removed from enforcement: the row was
	// revoked and the compile that followed took effect. Payload is app.PolicyDeletedEvent:
	// the policy id and name and the generation that no longer carries its rules. A delete
	// whose republish was refused did not change enforcement, so it emits nothing.
	TypePolicyDeleted = "policy.deleted"

	// TypeFindingRaised is emitted when a detection pass opens a finding: a candidate
	// crossed a detector's thresholds and no live finding held its key. Payload is
	// detection's FindingRaisedEvent: the id, what judged it (detector, version), whom it
	// is about (client fields, domain), how bad (severity, confidence), the evidence array
	// with the measured values and thresholds, and first_seen. A repeat is an update, not a
	// raising, and emits nothing on this type.
	TypeFindingRaised = "finding.raised"

	// TypeFindingUpdated is emitted when a pass merges repeats into a live finding and the
	// finding's update gate allows it through: at most one per finding per configured window,
	// so a finding that repeats every pass does not occupy the bus every pass. Payload is
	// detection's FindingUpdatedEvent: the id, the occurrence count after the merge, the
	// severity that stands and last_seen. A pass that merged nothing emits nothing, so this
	// event means "the behaviour continued".
	TypeFindingUpdated = "finding.updated"

	// TypeFindingClosed is emitted when a finding ends: closed by an operator's triage
	// decision, or by the detection pass that closes a finding after an interval with no
	// repeats. Payload is detection's FindingClosedEvent: the finding's id, the reason it
	// ended and when. A finding that opens, repeats or is merely acknowledged emits nothing
	// on this type.
	TypeFindingClosed = "finding.closed"

	// TypeEvidenceReceived is emitted once per external record the intake stores. Payload
	// is app.EvidenceReceivedEvent: the record's id, its source and shape, the client it
	// was stamped against, its entities and the correlation tolerance. A record refused at
	// the boundary, or a resend that stored nothing, emits nothing — this event means a
	// row exists.
	TypeEvidenceReceived = "evidence.received"

	// TypeRetentionPruned is emitted once per pass that removed rows, per table. The payload
	// is internal/retention's Payload: the table, the cutoff applied, what it removed, the
	// oldest row that survived and whether more of the table is due. A pass that found
	// nothing due emits nothing, so this event means the log moved.
	TypeRetentionPruned = "retention.pruned"

	// TypeRetentionPruneFailed is emitted when one table's pass refused or failed, with the
	// target and the reason. The same failure is recorded durably, so a subscriber that
	// misses the event still finds it in the retention state.
	TypeRetentionPruneFailed = "retention.prune_failed"

	// TypeRetentionDisabled is emitted once at start-up for a table no window applies to -
	// in practice the audit log, which is retained unless an operator sets a window for it.
	TypeRetentionDisabled = "retention.disabled"
)

// KnownTypes is every event type this build can publish, in declaration order. It is what a
// caller that filters by type validates a filter against, so a subscription cannot be created
// for a name nobody emits: an event-type filter that matches nothing is a misconfiguration the
// surface refuses at authoring time rather than a silent no-op an operator discovers weeks
// later in a delivery log that never grew.
func KnownTypes() []string {
	return []string{
		TypeFeedStale,
		TypePolicyExpired,
		TypePolicyPublished,
		TypePolicyReverted,
		TypePolicyDeleted,
		TypeFindingRaised,
		TypeFindingUpdated,
		TypeFindingClosed,
		TypeEvidenceReceived,
		TypeRetentionPruned,
		TypeRetentionPruneFailed,
		TypeRetentionDisabled,
	}
}

// Event is one published fact.
type Event struct {
	// Sequence is the bus-wide order. It is the SSE event id and the resume cursor.
	Sequence uint64 `json:"sequence"`
	// Type is the dotted event name, e.g. "feed.stale".
	Type string `json:"type"`
	// At is when the bus accepted the event, in UTC, RFC 3339.
	At time.Time `json:"at"`
	// Payload is the producer's structure, verbatim. It is stored already-encoded so a
	// subscriber cannot mutate what another subscriber sees.
	Payload json.RawMessage `json:"payload,omitempty"`
}

// DefaultCapacity is the retrieval window a bus gets when no size is configured. It is
// deliberately modest: the ring exists so a reconnecting client can catch up over a short
// outage, not as a durable log.
const DefaultCapacity = 1024

// DefaultBuffer is the per-subscriber buffer. A subscriber more than this many events
// behind is not going to catch up, so it is dropped rather than given unbounded memory.
const DefaultBuffer = 64

// DefaultOverflowWindows is the number of consecutive full-buffer attempts that close a
// subscription. Two windows is M4 criterion 6's "closed after two overflow windows": one
// burst is survivable, a subscriber that is still not reading after the next burst is not
// a subscriber any more.
const DefaultOverflowWindows = 2

// SubscribeOptions tunes one subscription.
type SubscribeOptions struct {
	// Buffer is the per-subscriber channel depth. Zero means DefaultBuffer.
	Buffer int
	// OverflowWindows is how many consecutive overflow attempts close the subscription.
	// Zero means DefaultOverflowWindows; negative means never close on overflow.
	OverflowWindows int
}

// Bus is the bounded event ring and the fan-out to its subscribers. A zero-value Bus is not
// usable; call NewBus.
type Bus struct {
	capacity int
	now      func() time.Time

	mu     sync.Mutex
	ring   []Event
	first  uint64 // sequence of ring[0]; 0 when the ring is empty
	next   uint64 // sequence the next publish will use
	subs   map[*Subscription]struct{}
	closed bool

	dropped atomic.Uint64
}

// NewBus builds a bus with a retrieval window of capacity events. A capacity below one is
// replaced by DefaultCapacity.
func NewBus(capacity int) *Bus {
	if capacity < 1 {
		capacity = DefaultCapacity
	}
	return &Bus{
		capacity: capacity,
		now:      func() time.Time { return time.Now().UTC() },
		subs:     make(map[*Subscription]struct{}),
		next:     1,
	}
}

// Capacity is the retrieval window in events.
func (b *Bus) Capacity() int { return b.capacity }

// Publish appends one event and fans it out. The payload is marshalled here, once, so every
// subscriber decodes the same bytes. A payload that cannot be marshalled is a programming
// error in the producer; it is reported to the caller and nothing is published, which keeps
// the sequence gapless.
func (b *Bus) Publish(typ string, payload any) (Event, error) {
	if typ == "" {
		return Event{}, fmt.Errorf("events: publish with no type")
	}
	var raw json.RawMessage
	if payload != nil {
		buf, err := json.Marshal(payload)
		if err != nil {
			return Event{}, fmt.Errorf("events: marshal %s payload: %w", typ, err)
		}
		raw = buf
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return Event{}, fmt.Errorf("events: bus is closed")
	}
	ev := Event{Sequence: b.next, Type: typ, At: b.now(), Payload: raw}
	b.next++

	if len(b.ring) < b.capacity {
		b.ring = append(b.ring, ev)
	} else {
		copy(b.ring, b.ring[1:])
		b.ring[len(b.ring)-1] = ev
	}
	b.first = b.ring[0].Sequence

	subs := make([]*Subscription, 0, len(b.subs))
	for s := range b.subs {
		subs = append(subs, s)
	}
	b.mu.Unlock()

	for _, s := range subs {
		b.deliver(s, ev)
	}
	return ev, nil
}

// deliver performs one non-blocking send. A full buffer counts as one overflow; when a
// subscriber has overflowed on OverflowWindows consecutive deliveries it is closed. Closing
// happens outside the subscription lock but is idempotent, so a racing Close is harmless.
//
// The send happens *under* the subscription lock so that a concurrent Close cannot close the
// channel between the read and the send: a non-blocking send is a few instructions, and the
// alternative is a send on a closed channel, which is a panic in a producer's goroutine.
func (b *Bus) deliver(s *Subscription, ev Event) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	select {
	case s.ch <- ev:
		s.overflow = 0
		s.mu.Unlock()
		return
	default:
	}

	b.dropped.Add(1)
	s.dropped++
	s.overflow++
	overflow := s.overflow
	windows := s.windows
	s.mu.Unlock()
	if windows > 0 && overflow >= windows {
		b.closeWithReason(s, reasonSlow)
	}
	// A failed non-blocking send is not retried: the point of the counter is that the
	// producer moves on, and the next event is the retry.
}

// Since returns every retained event with a sequence greater than after, and whether the
// requested cursor has already fallen out of the window. after == 0 means "from the oldest
// retained event" and is never truncated: a fresh subscriber is not missing anything it
// asked for.
func (b *Bus) Since(after uint64) ([]Event, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sinceLocked(after)
}

// Snapshot is Since with the newest sequence read under the same lock. A caller comparing what it
// received against what exists needs both from one instant, or a publish that lands between two
// reads looks like a gap that was never there: the count of events after a cursor is only
// meaningful against the sequence the same read reached.
func (b *Bus) Snapshot(after uint64) ([]Event, uint64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	evs, truncated := b.sinceLocked(after)
	return evs, b.next - 1, truncated
}

// sinceLocked is Since's body, for callers already holding the lock.
func (b *Bus) sinceLocked(after uint64) ([]Event, bool) {
	if len(b.ring) == 0 {
		return nil, false
	}
	truncated := after > 0 && after+1 < b.first
	out := make([]Event, 0, len(b.ring))
	for _, ev := range b.ring {
		if ev.Sequence > after {
			out = append(out, ev)
		}
	}
	return out, truncated
}

// Latest is the sequence of the most recently published event, zero when nothing has been
// published yet. A caller that also wants the retained window should use Snapshot: two reads are
// two instants.
func (b *Bus) Latest() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.next - 1
}

// Dropped is the number of deliveries lost to a full subscriber buffer across the bus's
// lifetime. It is the counter an operator reads to tell "quiet" from "backed up".
func (b *Bus) Dropped() uint64 { return b.dropped.Load() }

// Subscribers is the live subscriber count.
func (b *Bus) Subscribers() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}

// Subscribe registers a subscriber. from == 0 means live-only (the caller already read the
// backlog it wanted); from > 0 replays the retained events after that sequence and then
// continues live, with no gap between replay and live because both happen under the lock.
func (b *Bus) Subscribe(from uint64, opts SubscribeOptions) (*Subscription, error) {
	buffer := opts.Buffer
	if buffer <= 0 {
		buffer = DefaultBuffer
	}
	windows := opts.OverflowWindows
	if windows == 0 {
		windows = DefaultOverflowWindows
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, fmt.Errorf("events: bus is closed")
	}
	s := &Subscription{
		bus:     b,
		ch:      make(chan Event, buffer),
		done:    make(chan struct{}),
		windows: windows,
	}
	if from > 0 {
		for _, ev := range b.ring {
			if ev.Sequence <= from {
				continue
			}
			select {
			case s.ch <- ev:
			default:
				// The backlog does not fit the subscriber's buffer: it is already behind.
				// Closing here is honest — it will be told why, rather than given a
				// silently truncated replay that looks complete. It goes through the same
				// once-guarded close every other path uses, so a later Close by the caller
				// is a no-op rather than a second close of the same channels.
				s.close(reasonBacklog)
				return s, nil
			}
		}
	}
	b.subs[s] = struct{}{}
	return s, nil
}

func (b *Bus) remove(s *Subscription) {
	b.mu.Lock()
	delete(b.subs, s)
	b.mu.Unlock()
}

// closeWithReason closes a subscription and records why, so a subscriber that is closed for
// slowness can say so instead of appearing to have ended normally.
func (b *Bus) closeWithReason(s *Subscription, reason string) {
	b.remove(s)
	s.close(reason)
}

// Close stops the bus: every subscriber is closed, and a later Publish is refused. It is
// idempotent.
func (b *Bus) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	subs := make([]*Subscription, 0, len(b.subs))
	for s := range b.subs {
		subs = append(subs, s)
	}
	b.subs = map[*Subscription]struct{}{}
	b.mu.Unlock()
	for _, s := range subs {
		s.close(reasonBusClosed)
	}
}

// Close reasons. A subscriber closed by the bus can tell an operator which one happened.
const (
	reasonSlow      = "slow_subscriber"
	reasonClosed    = "closed_by_client"
	reasonBusClosed = "bus_closed"
	// reasonBacklog is a subscription that was already behind the retrieval window when it
	// asked to replay: the backlog did not fit its buffer, so it is closed rather than given
	// a truncated replay that looks complete.
	reasonBacklog = "backlog_overflow"
)

// Subscription is one subscriber's view. C is closed when the subscription ends; Shortfall
// reports the events lost before that happened.
type Subscription struct {
	bus     *Bus
	ch      chan Event
	done    chan struct{}
	windows int

	mu       sync.Mutex
	closed   bool
	dropped  uint64
	overflow int
	reason   string
	once     sync.Once
}

// C is the event stream. It is closed when the subscription ends, so a `for range` is the
// documented way to read it.
func (s *Subscription) C() <-chan Event { return s.ch }

// Close ends the subscription. It is safe to call more than once.
func (s *Subscription) Close() {
	s.bus.remove(s)
	s.close(reasonClosed)
}

func (s *Subscription) close(reason string) {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.reason = reason
		s.mu.Unlock()
		close(s.done)
		close(s.ch)
	})
}

// Dropped is how many events this subscription lost to a full buffer.
func (s *Subscription) Dropped() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

// Reason reports why the subscription ended, or "" while it is live.
func (s *Subscription) Reason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reason
}

// Done is closed when the subscription ends.
func (s *Subscription) Done() <-chan struct{} { return s.done }
