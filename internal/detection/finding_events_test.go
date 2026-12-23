package detection

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// eventsRuntime is a runtime over a real store and a real bus, whose one detector raises on
// every lookup of flagged.example.com: the same shape as findingsRuntime, with the
// announcement arm wired.
func eventsRuntime(t *testing.T, now *time.Time) (*Runtime, *storage.Store, *events.Bus) {
	t.Helper()
	store := openDetectionStore(t)
	bus := events.NewBus(64)
	rt := newRuntime(store, []Detector{newStubDetector("tunnel.test", time.Hour, 100)}, DefaultConfig(), now)
	rt.Findings = store
	rt.Events = bus
	return rt, store, bus
}

// eventsOf reads everything the bus holds, oldest first.
func eventsOf(t *testing.T, bus *events.Bus) []events.Event {
	t.Helper()
	evs, _, _ := bus.Snapshot(0)
	return evs
}

// eventsOfType collects the bus's events of one type, decoded.
func eventsOfType[T any](t *testing.T, bus *events.Bus, typ string) []T {
	t.Helper()
	var out []T
	for _, ev := range eventsOf(t, bus) {
		if ev.Type != typ {
			continue
		}
		var p T
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			t.Fatalf("decode a %s payload: %v", typ, err)
		}
		out = append(out, p)
	}
	return out
}

// TestAPassAnnouncesARaisedFinding pins the raised announcement: one event per finding a pass
// opens, carrying what an operator needs to judge it without another read.
func TestAPassAnnouncesARaisedFinding(t *testing.T) {
	now := findingsStart
	rt, store, bus := eventsRuntime(t, &now)
	seedRows(t, store, findingsStart, []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Minute))

	raised := eventsOfType[FindingRaisedEvent](t, bus, events.TypeFindingRaised)
	if len(raised) != 1 {
		t.Fatalf("the pass published %d finding.raised events, want 1", len(raised))
	}
	got := raised[0]
	if !strings.HasPrefix(got.ID, "det_") || got.Detector != "tunnel.test" || got.DetectorVersion != "1.0.0" {
		t.Errorf("raised event %+v does not say what raised it", got)
	}
	if got.ClientID != "c1" || got.ClientTag != "tag-c1" || got.Domain != "flagged.example.com" {
		t.Errorf("raised event %+v does not say whom it is about", got)
	}
	if got.Severity != "low" || got.Confidence != "low" {
		t.Errorf("raised event %+v does not say how bad", got)
	}
	if !got.FirstSeen.Equal(findingsStart) {
		t.Errorf("raised event first_seen %s, want %s", got.FirstSeen, findingsStart)
	}
	if len(got.Evidence) != 1 || got.Evidence[0].Metric != "count" || got.Evidence[0].Value != 1 || got.Evidence[0].Threshold != 1 {
		t.Errorf("raised event evidence %+v does not carry the numbers that crossed", got.Evidence)
	}
	if st := rt.Status(); st.LastPass == nil || st.LastPass.FindingsOpened != 1 {
		t.Errorf("the status read does not report the opening: %+v", st.LastPass)
	}
	// Only the raising: a first pass merges nothing, closes nothing.
	for _, typ := range []string{events.TypeFindingUpdated, events.TypeFindingClosed} {
		if evs := eventsOfType[json.RawMessage](t, bus, typ); len(evs) != 0 {
			t.Errorf("the opening pass also published %s", typ)
		}
	}
}

// TestUpdatesAreRateLimitedPerFinding pins the update gate: a finding that repeats every pass
// still reaches subscribers, at the window's pace instead of the pass's. One update inside
// the window is refused; the next one after it is delivered.
func TestUpdatesAreRateLimitedPerFinding(t *testing.T) {
	now := findingsStart
	cfg := DefaultConfig()
	cfg.UpdateEventWindow = 10 * time.Minute
	store := openDetectionStore(t)
	bus := events.NewBus(64)
	rt := newRuntime(store, []Detector{newStubDetector("tunnel.test", time.Hour, 100)}, cfg, &now)
	rt.Findings = store
	rt.Events = bus

	// One finding, raised on the first pass.
	seedRows(t, store, findingsStart, []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Minute))
	id := eventsOfType[FindingRaisedEvent](t, bus, events.TypeFindingRaised)[0].ID

	// A repeat an hour on: merged, and the update is allowed — it is this finding's first.
	seedRows(t, store, findingsStart.Add(time.Hour), []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Hour+time.Minute))
	updates := eventsOfType[FindingUpdatedEvent](t, bus, events.TypeFindingUpdated)
	if len(updates) != 1 {
		t.Fatalf("after two passes there are %d finding.updated events, want 1", len(updates))
	}
	if updates[0].ID != id || updates[0].Occurrences != 2 || updates[0].Severity != "low" {
		t.Errorf("update event %+v does not report the merge", updates[0])
	}
	if !updates[0].LastSeen.Equal(findingsStart.Add(time.Hour)) {
		t.Errorf("update event last_seen %s, want %s", updates[0].LastSeen, findingsStart.Add(time.Hour))
	}

	// A third pass minutes later, inside the window: merged again, announced never.
	seedRows(t, store, findingsStart.Add(time.Hour+3*time.Minute), []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Hour+4*time.Minute))
	if updates = eventsOfType[FindingUpdatedEvent](t, bus, events.TypeFindingUpdated); len(updates) != 1 {
		t.Fatalf("a pass inside the window published %d finding.updated events, want the one from before", len(updates))
	}
	st := rt.Status()
	if st.LastPass.UpdateEventsSuppressed != 1 {
		t.Errorf("the status read reports %d suppressed updates, want 1", st.LastPass.UpdateEventsSuppressed)
	}
	if rows := findingsOf(t, store); rows[0].Occurrences != 3 {
		t.Errorf("a suppressed announcement still merged: %+v", rows[0])
	}

	// A pass after the window: the finding's update is delivered again.
	seedRows(t, store, findingsStart.Add(2*time.Hour), []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(2*time.Hour+time.Minute))
	if updates = eventsOfType[FindingUpdatedEvent](t, bus, events.TypeFindingUpdated); len(updates) != 2 {
		t.Fatalf("a pass after the window published %d finding.updated events in total, want 2", len(updates))
	}
	if gate := rt.Status().UpdateGate; gate.WindowSeconds != 600 || gate.Len != 1 || gate.Suppressed != 1 {
		t.Errorf("the update gate's own status is %+v, want a 600s window, one entry, one refusal", gate)
	}
}

// TestAQuietCloseIsAnnounced pins the quiet announcement: a finding whose behaviour stays
// away past the quiet interval ends with a finding.closed that says why.
func TestAQuietCloseIsAnnounced(t *testing.T) {
	now := findingsStart
	cfg := DefaultConfig()
	cfg.QuietClose = 2 * time.Hour
	store := openDetectionStore(t)
	bus := events.NewBus(64)
	rt := newRuntime(store, []Detector{newStubDetector("tunnel.test", time.Hour, 100)}, cfg, &now)
	rt.Findings = store
	rt.Events = bus

	seedRows(t, store, findingsStart, []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Minute))
	id := eventsOfType[FindingRaisedEvent](t, bus, events.TypeFindingRaised)[0].ID

	// An idle pass past the quiet interval: nothing new to read, and the finding has been
	// quiet long enough to close.
	quietAt := findingsStart.Add(3 * time.Hour)
	tickAt(t, rt, &now, quietAt)
	closed := eventsOfType[FindingClosedEvent](t, bus, events.TypeFindingClosed)
	if len(closed) != 1 {
		t.Fatalf("the quiet close published %d finding.closed events, want 1", len(closed))
	}
	if closed[0].ID != id || closed[0].Reason != storage.CloseReasonQuiet {
		t.Errorf("close event %+v does not name the finding and the quiet reason", closed[0])
	}
	if !closed[0].Closed.Equal(quietAt) {
		t.Errorf("close event closed_at %s, want the pass time %s", closed[0].Closed, quietAt)
	}
	if st := rt.Status(); st.LastPass == nil || st.LastPass.FindingsClosed != 1 || st.LastPass.Outcome != "idle" {
		t.Errorf("the status read does not report the idle pass's close: %+v", st.LastPass)
	}
}

// TestALostAnswerAnnouncesNothing pins the replay contract: a pass whose commit's answer was
// lost stores its findings but announces nothing, and the pass that replays the same rows
// announces nothing either — the store already holds the change, and a duplicate announcement
// is a worse fault than a late one. The finding is not lost: the dashboard lists it whether
// the bus heard or not.
func TestALostAnswerAnnouncesNothing(t *testing.T) {
	now := findingsStart
	rt, store, bus := eventsRuntime(t, &now)
	rt.Findings = &lostAnswer{store: store}
	seedRows(t, store, findingsStart, []string{"c1"}, "flagged.example.com")
	if err := rt.Tick(context.Background()); err == nil {
		t.Fatal("the pass reported success")
	}
	tickAt(t, rt, &now, findingsStart.Add(time.Minute))
	if evs := eventsOf(t, bus); len(evs) != 0 {
		t.Fatalf("a lost answer and its replay published %d events, want none", len(evs))
	}
	if rows := findingsOf(t, store); len(rows) != 1 || rows[0].Occurrences != 1 {
		t.Fatalf("the finding itself must be stored whatever the bus heard: %+v", rows)
	}

	// The finding's next repeat is an update like any other: the lost answer cost the
	// announcement of the opening, not the announcements that follow.
	seedRows(t, store, findingsStart.Add(time.Hour), []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Hour+time.Minute))
	if updates := eventsOfType[FindingUpdatedEvent](t, bus, events.TypeFindingUpdated); len(updates) != 1 {
		t.Fatalf("the repeat after a lost answer published %d finding.updated events, want 1", len(updates))
	}
}

// refusingPublisher fails every publish, as a bus that is closed or full would.
type refusingPublisher struct{}

func (refusingPublisher) Publish(typ string, payload any) (events.Event, error) {
	return events.Event{}, errors.New("the bus is gone")
}

// TestAPublisherThatRefusesDoesNotFailThePass pins the failure policy: the pass's transaction
// is the record, and a bus that refuses is a line in the log, not a pass that retries.
func TestAPublisherThatRefusesDoesNotFailThePass(t *testing.T) {
	now := findingsStart
	rt, store, _ := eventsRuntime(t, &now)
	rt.Events = refusingPublisher{}
	seedRows(t, store, findingsStart, []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Minute))
	if rows := findingsOf(t, store); len(rows) != 1 {
		t.Fatalf("the finding must be stored whatever the bus did: %+v", rows)
	}
	st := rt.Status()
	if st.LastPass == nil || st.LastPass.Outcome != "ran" || st.LastPass.Error != "" {
		t.Errorf("a refusing publisher failed the pass: %+v", st.LastPass)
	}
}

// TestARuntimeWithoutAPublisherAnnouncesNothing checks the nil arm: a runtime wired without
// a publisher stores findings and holds no gate to rate-limit announcements it never makes.
func TestARuntimeWithoutAPublisherAnnouncesNothing(t *testing.T) {
	now := findingsStart
	rt, store, bus := eventsRuntime(t, &now)
	rt.Events = nil
	seedRows(t, store, findingsStart, []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Minute))
	if evs := eventsOf(t, bus); len(evs) != 0 {
		t.Fatalf("a runtime without a publisher published %d events, want none", len(evs))
	}
	if gate := rt.Status().UpdateGate; gate.Len != 0 || gate.Suppressed != 0 {
		t.Errorf("a runtime without a publisher built a gate anyway: %+v", gate)
	}
}
