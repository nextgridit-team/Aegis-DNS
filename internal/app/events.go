package app

import (
	"context"

	"github.com/nextgridit-team/aegis-dns/internal/events"
)

// EventsService is the read side of the event bus. Delivery is a transport's job; what an
// agent asks the platform for is "what happened after N", and this is that question.
//
// There is no Publish method and there deliberately will not be one: events are facts
// produced by the platform's own components (the stale emitter, the query path), and an
// agent that could inject them could forge the evidence it is supposed to reason over.
type EventsService interface {
	// ListEvents [read] [scope: read] returns retained events after the cursor, newest
	// window only, and says whether the cursor had already been evicted (M4 criterion 7).
	ListEvents(ctx context.Context, f EventFilter) (EventPage, error)
	// Subscribe [read] [scope: read] opens a live subscription. It has no tool and no route
	// of its own: a subscription is a stream handle a transport holds, not a request an
	// agent makes, and both faces read the bus through it so the two cannot disagree about
	// what "after sequence N" means.
	Subscribe(ctx context.Context) (*events.Subscription, error)
}

// EventFilter narrows an event read.
type EventFilter struct {
	// Since is the last sequence the caller has seen. Zero means "the retained window".
	Since uint64 `json:"since,omitempty"`
	// Type, when set, keeps only events of that type.
	Type string `json:"type,omitempty"`
	// Limit clamps the page. Zero means the service default.
	Limit int `json:"limit,omitempty"`
}

// EventPage is one read of the retained window.
type EventPage struct {
	Events []events.Event `json:"events"`
	// Truncated reports that the caller's cursor had been evicted, so the first event here
	// is later than the one it asked to continue from.
	Truncated bool `json:"truncated"`
	// Latest is the newest sequence the bus holds, whether or not it is in this page. A
	// caller that saw only a filtered page still learns where the head is.
	Latest uint64 `json:"latest"`
	// Dropped is the bus-wide count of deliveries lost to a subscriber that stopped
	// reading. It is reported here because a consumer deciding "am I behind?" wants the
	// producer-side fact, not a guess.
	Dropped uint64 `json:"dropped"`
}

type eventsService struct{ base }

// ListEvents reads the retained window after the caller's cursor.
func (s *eventsService) ListEvents(ctx context.Context, f EventFilter) (EventPage, error) {
	if _, err := s.authorize(ctx, op{action: "event.list", objectType: "event", need: ScopeRead}); err != nil {
		return EventPage{}, err
	}
	bus := s.deps.Bus
	if bus == nil {
		// A process wired without a bus has nothing to deliver. That is an empty answer,
		// not an error: readiness is where a missing component belongs.
		return EventPage{Events: []events.Event{}, Truncated: false}, nil
	}
	// One read, not two: Events and Latest describe the same instant, so a caller comparing how
	// many events arrived against how many exist cannot mistake a publish that landed between two
	// reads for a gap.
	raw, latest, truncated := bus.Snapshot(f.Since)
	limit := s.limit(f.Limit)
	page := EventPage{Events: make([]events.Event, 0, len(raw)), Truncated: truncated,
		Latest: latest, Dropped: bus.Dropped()}
	kept := 0
	for _, ev := range raw {
		if f.Type != "" && ev.Type != f.Type {
			continue
		}
		if kept == limit {
			break
		}
		page.Events = append(page.Events, ev)
		kept++
	}
	return page, nil
}

// Subscribe opens a live subscription after checking the caller may read events. The scope
// check is here rather than in the transport because a stream is also a read.
func (s *eventsService) Subscribe(ctx context.Context) (*events.Subscription, error) {
	if _, err := s.authorize(ctx, op{action: "event.subscribe", objectType: "event", need: ScopeRead}); err != nil {
		return nil, err
	}
	if s.deps.Bus == nil {
		return nil, Unavailable("the event bus is not wired into this process")
	}
	sub, err := s.deps.Bus.Subscribe(0, events.SubscribeOptions{})
	if err != nil {
		return nil, Internal(err.Error())
	}
	return sub, nil
}
