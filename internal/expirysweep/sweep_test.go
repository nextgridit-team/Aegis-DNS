package expirysweep_test

// The four proofs for the sweep, against a real database where the marker lives:
// two ticks over one expired row emit one event; a restart between ticks does not re-emit; the
// sweep never writes `state`; and the marker update is load-bearing (delete it and the second
// tick announces again).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/expirysweep"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// tempPolicy inserts an expiring policy the way the service does: active, with expires_at set.
func tempPolicy(t *testing.T, s *storage.Store, id, name string, expires time.Time) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	row := storage.PolicyRow{
		ID: id, Name: name, Mode: "enforce", RulesJSON: `[]`, State: "active", Version: 1,
		CreatedAt: now, UpdatedAt: now, ExpiresAt: &expires, IncidentID: "inc-1",
		Enforcement: "accepted", EnfGeneration: 7, CreatedBy: "agent-1",
	}
	if _, err := s.CreatePolicy(ctx, row); err != nil {
		t.Fatalf("create policy: %v", err)
	}
}

func store(t *testing.T) *storage.Store {
	t.Helper()
	ctx := context.Background()
	s, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return s
}

// expiredEvents reads what the sweep put on the bus.
func expiredEvents(t *testing.T, bus *events.Bus, since uint64) []events.Event {
	t.Helper()
	got, _ := bus.Since(since)
	var out []events.Event
	for _, ev := range got {
		if ev.Type == events.TypePolicyExpired {
			out = append(out, ev)
		}
	}
	return out
}

func TestTwoTicksEmitOneEvent(t *testing.T) {
	ctx := context.Background()
	s := store(t)
	bus := events.NewBus(64)
	defer bus.Close()
	tempPolicy(t, s, "pol-exp", "expiring", time.Now().UTC().Add(-time.Minute))

	sw := &expirysweep.Sweeper{Store: s, Bus: bus, Republisher: &countingRepublisher{}}
	first, err := sw.Tick(ctx)
	if err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	if len(first) != 1 || first[0] != "pol-exp" {
		t.Fatalf("first tick announced %v, want [pol-exp]", first)
	}
	second, err := sw.Tick(ctx)
	if err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	if len(second) != 0 {
		t.Fatalf("second tick announced %v, want nothing: the marker is durable", second)
	}
	evs := expiredEvents(t, bus, 0)
	if len(evs) != 1 {
		t.Fatalf("policy.expired published %d times, want 1", len(evs))
	}
	var p expirysweep.Payload
	if err := json.Unmarshal(evs[0].Payload, &p); err != nil {
		t.Fatalf("payload: %v", err)
	}
	if p.PolicyID != "pol-exp" || p.Name != "expiring" || p.ExpiresAt.IsZero() {
		t.Fatalf("payload = %+v, want the id, name and expires_at", p)
	}
}

// TestRestartDoesNotReEmit is the exactly-once claim across a process boundary, in the state that
// needs it: a row already announced whose publication has not landed. The database is closed,
// opened again, and a fresh bus and sweeper read it. The announcement marker is durable, so the
// restarted sweep retries the publication and does not announce the expiry a second time.
func TestRestartDoesNotReEmit(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/aegis.db"
	s, err := storage.Open(ctx, path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	bus := events.NewBus(64)
	tempPolicy(t, s, "pol-exp", "expiring", time.Now().UTC().Add(-time.Minute))

	broken := &countingRepublisher{err: errors.New("generation refused: digest mismatch")}
	before := &expirysweep.Sweeper{Store: s, Bus: bus, Republisher: broken}
	if _, err := before.Tick(ctx); err == nil {
		t.Fatal("tick before the restart succeeded against a failing publication")
	}
	if n := len(expiredEvents(t, bus, 0)); n != 1 {
		t.Fatalf("policy.expired published %d times before the restart, want 1", n)
	}
	bus.Close()
	if err := s.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	// The restart: a new connection to the same file, a new bus, a new sweeper in this process
	// standing in for the new one. Nothing is carried over but the database.
	reopened, err := storage.Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if err := reopened.Migrate(ctx); err != nil {
		t.Fatalf("migrate after reopen: %v", err)
	}
	restartedBus := events.NewBus(64)
	defer restartedBus.Close()

	retrying := &countingRepublisher{err: errors.New("generation refused: digest mismatch")}
	after := &expirysweep.Sweeper{Store: reopened, Bus: restartedBus, Republisher: retrying}
	if _, err := after.Tick(ctx); err == nil {
		t.Fatal("the restarted sweep succeeded against the still-failing publication")
	}
	if retrying.calls != 1 {
		t.Fatalf("the restarted sweep asked for %d publications, want 1: the retry resumes where "+
			"the previous process left it", retrying.calls)
	}
	if n := len(expiredEvents(t, restartedBus, 0)); n != 0 {
		t.Fatalf("policy.expired published %d times on a bus that never saw the first tick, want 0: "+
			"the announcement marker must be durable, not process state", n)
	}
	due, err := reopened.ExpiredPolicies(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("due: %v", err)
	}
	if len(due) != 1 || due[0].ID != "pol-exp" || !due[0].Announced {
		t.Fatalf("due after the restart = %+v, want pol-exp announced and still unpublished", due)
	}
}

// TestSecondExpiryIsAnnouncedAgain is the unit "once" is counted in: once per expiry, not once
// per row for ever. The mutation path clears both markers when `expires_at` moves, so a policy
// whose deadline is cleared and set again is a second expiry and gets a second event and a
// second publication. A mutation that leaves the deadline alone is not a new expiry and must not
// re-announce.
func TestSecondExpiryIsAnnouncedAgain(t *testing.T) {
	ctx := context.Background()
	s := store(t)
	bus := events.NewBus(64)
	defer bus.Close()
	past := time.Now().UTC().Add(-time.Minute)
	tempPolicy(t, s, "pol-exp", "expiring", past)

	rep := &countingRepublisher{}
	sw := &expirysweep.Sweeper{Store: s, Bus: bus, Republisher: rep}
	if _, err := sw.Tick(ctx); err != nil {
		t.Fatalf("first tick: %v", err)
	}
	if n := len(expiredEvents(t, bus, 0)); n != 1 {
		t.Fatalf("first expiry published %d events, want 1", n)
	}
	if rep.calls != 1 {
		t.Fatalf("first expiry asked for %d publications, want 1", rep.calls)
	}

	// A rename moves the row, not the deadline. The expiry already happened and must not be
	// announced again.
	row, err := s.GetPolicy(ctx, "pol-exp")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	row.Name = "renamed"
	row.Version++
	if _, err := s.UpdatePolicy(ctx, row); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if _, err := sw.Tick(ctx); err != nil {
		t.Fatalf("tick after the rename: %v", err)
	}
	if n := len(expiredEvents(t, bus, 0)); n != 1 {
		t.Fatalf("a rename produced a second announcement (%d events): only a new deadline is a "+
			"new expiry", n)
	}
	if rep.calls != 1 {
		t.Fatalf("a rename asked for a second publication (%d calls)", rep.calls)
	}

	// Clear the deadline: nothing is due, and the markers go with the deadline they described.
	row, err = s.GetPolicy(ctx, "pol-exp")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	row.ExpiresAt = nil
	row.Version++
	if _, err := s.UpdatePolicy(ctx, row); err != nil {
		t.Fatalf("clear the deadline: %v", err)
	}
	if _, err := sw.Tick(ctx); err != nil {
		t.Fatalf("tick after clearing the deadline: %v", err)
	}
	if n := len(expiredEvents(t, bus, 0)); n != 1 {
		t.Fatalf("clearing the deadline announced something (%d events)", n)
	}

	// Set a new past deadline: a second expiry, and it is announced like the first.
	second := past.Add(time.Minute)
	row, err = s.GetPolicy(ctx, "pol-exp")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	row.ExpiresAt = &second
	row.Version++
	if _, err := s.UpdatePolicy(ctx, row); err != nil {
		t.Fatalf("set a second deadline: %v", err)
	}
	announced, err := sw.Tick(ctx)
	if err != nil {
		t.Fatalf("tick on the second expiry: %v", err)
	}
	if n := len(expiredEvents(t, bus, 0)); n != 2 {
		t.Fatalf("policy.expired published %d times across 2 expiries, want 2: a policy whose "+
			"deadline moved is a new expiry, and the second one was enacted without its event", n)
	}
	if len(announced) != 1 || announced[0] != "pol-exp" {
		t.Fatalf("announced %v on the second expiry, want [pol-exp]", announced)
	}
	if rep.calls != 2 {
		t.Fatalf("2 expiries asked for %d publications, want 2", rep.calls)
	}
}

// TestSweepNeverWritesState is the no-state-write constraint held by the sweep: the row still reads
// `active` afterwards, and the lifecycle column is untouched.
func TestSweepNeverWritesState(t *testing.T) {
	ctx := context.Background()
	s := store(t)
	bus := events.NewBus(64)
	defer bus.Close()
	tempPolicy(t, s, "pol-exp", "expiring", time.Now().UTC().Add(-time.Minute))

	sw := &expirysweep.Sweeper{Store: s, Bus: bus, Republisher: &countingRepublisher{}}
	if _, err := sw.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	row, err := s.GetPolicy(ctx, "pol-exp")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if row.State != "active" {
		t.Fatalf("state = %q after the sweep, want active: expiry is a read filter, not a transition", row.State)
	}
	if row.Version != 1 {
		t.Fatalf("version = %d after the sweep, want 1 untouched", row.Version)
	}
	// And the row really has stopped contributing, which is the whole point of expiry.
	active, err := s.ActivePolicies(ctx)
	if err != nil {
		t.Fatalf("active: %v", err)
	}
	for _, p := range active {
		if p.ID == "pol-exp" {
			t.Fatal("an expired policy is still in the compiled set")
		}
	}
}

// TestUnnotifiedExpiryIsStillDue guards the other direction: a policy whose deadline has not
// passed is not announced, so the marker is not a blanket "seen" flag.
func TestUnnotifiedExpiryIsStillDue(t *testing.T) {
	ctx := context.Background()
	s := store(t)
	bus := events.NewBus(64)
	defer bus.Close()
	tempPolicy(t, s, "pol-live", "live", time.Now().UTC().Add(time.Hour))

	sw := &expirysweep.Sweeper{Store: s, Bus: bus, Republisher: &countingRepublisher{}}
	announced, err := sw.Tick(ctx)
	if err != nil {
		t.Fatalf("tick: %v", err)
	}
	if len(announced) != 0 {
		t.Fatalf("announced %v for a policy still inside its TTL", announced)
	}
	if n := len(expiredEvents(t, bus, 0)); n != 0 {
		t.Fatalf("%d events for a live policy", n)
	}
}

// countingRepublisher is the publication seam a passing tick needs: the sweep refuses to stamp
// without one, so every test that expects a stamp counts the requests it got.
type countingRepublisher struct {
	calls int
	err   error
}

func (c *countingRepublisher) Republish(context.Context) error {
	c.calls++
	return c.err
}

// TestOnePublicationCoversEveryExpiredRow is the one-publication rule: the snapshot is a function of the whole
// policy table, so five expiries are one new generation, not five. A per-row publication would
// let a busy publisher fail one row out of many and stamp the rest.
func TestOnePublicationCoversEveryExpiredRow(t *testing.T) {
	ctx := context.Background()
	s := store(t)
	bus := events.NewBus(64)
	defer bus.Close()
	past := time.Now().UTC().Add(-time.Minute)
	tempPolicy(t, s, "pol-a", "a", past)
	tempPolicy(t, s, "pol-b", "b", past)
	tempPolicy(t, s, "pol-c", "c", past)

	rep := &countingRepublisher{}
	sw := &expirysweep.Sweeper{Store: s, Bus: bus, Republisher: rep}
	announced, err := sw.Tick(ctx)
	if err != nil {
		t.Fatalf("tick: %v", err)
	}
	if len(announced) != 3 {
		t.Fatalf("announced %v, want three ids", announced)
	}
	if rep.calls != 1 {
		t.Fatalf("republish asked %d times for three expiries, want exactly once", rep.calls)
	}
	if n := len(expiredEvents(t, bus, 0)); n != 3 {
		t.Fatalf("%d policy.expired events, want one per row (3)", n)
	}
	due, err := s.ExpiredPolicies(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("due: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("%d rows still due after a successful tick, want 0: every marker is set", len(due))
	}
}

// TestFailedPublicationStampsNothing is the no-stamp-without-publication rule. If the publication fails, the marker must not be
// written: a stamp says "the data plane has been told", and the next tick has to retry the whole
// transition rather than believe a promise that was never kept.
func TestFailedPublicationStampsNothing(t *testing.T) {
	ctx := context.Background()
	s := store(t)
	bus := events.NewBus(64)
	defer bus.Close()
	tempPolicy(t, s, "pol-exp", "expiring", time.Now().UTC().Add(-time.Minute))

	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	broken := &countingRepublisher{err: errors.New("generation refused: digest mismatch")}
	sw := &expirysweep.Sweeper{Store: s, Bus: bus, Republisher: broken, Log: logger}

	announced, err := sw.Tick(ctx)
	if err == nil {
		t.Fatalf("tick succeeded with a failed publication (announced %v); an unenacted expiry must be an error", announced)
	}
	if !strings.Contains(err.Error(), "republish") {
		t.Fatalf("error = %q, want it to name the publication", err)
	}
	due, dueErr := s.ExpiredPolicies(ctx, time.Now().UTC())
	if dueErr != nil {
		t.Fatalf("due: %v", dueErr)
	}
	if len(due) != 1 || due[0].ID != "pol-exp" {
		t.Fatalf("due after a failed publication = %+v, want pol-exp still due (unstamped)", due)
	}
	if n := strings.Count(logs.String(), "pol-exp"); n != 1 {
		t.Fatalf("log lines naming the policy = %d, want 1 per attempt; log:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "republish") && !strings.Contains(logs.String(), "republication") {
		t.Fatalf("the failure was not logged with its cause; log:\n%s", logs.String())
	}

	// The retry: once publication works, the same rows complete. The event was already announced
	// on the failing tick and the announcement is durable, so the retry publishes and stamps
	// without putting a second policy.expired on the bus.
	healthy := &countingRepublisher{}
	sw.Republisher = healthy
	if _, err := sw.Tick(ctx); err != nil {
		t.Fatalf("retry tick: %v", err)
	}
	if healthy.calls != 1 {
		t.Fatalf("retry published %d times, want 1", healthy.calls)
	}
	if due, _ = s.ExpiredPolicies(ctx, time.Now().UTC()); len(due) != 0 {
		t.Fatalf("%d rows still due after the retry, want 0", len(due))
	}
}

// TestNoPublicationPathStampsNothing closes the quiet version of the same hole: a process wired
// without a publisher must say so, not stamp rows on the strength of an event nobody acts on.
func TestNoPublicationPathStampsNothing(t *testing.T) {
	ctx := context.Background()
	s := store(t)
	bus := events.NewBus(64)
	defer bus.Close()
	tempPolicy(t, s, "pol-exp", "expiring", time.Now().UTC().Add(-time.Minute))

	sw := &expirysweep.Sweeper{Store: s, Bus: bus}
	if _, err := sw.Tick(ctx); err == nil {
		t.Fatal("tick succeeded with no Republisher wired, so the marker claims an expiry the data plane never heard")
	}
	due, err := s.ExpiredPolicies(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("due: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("due = %+v, want the unstamped row", due)
	}
}

// TestStuckPublicationAnnouncesOnce is the announcement bound beside the unbounded retry. The
// publication is deliberately retried on every tick until the operator fixes the cause, but the
// event is not: a row is announced on the first tick that finds it due, and the retry that
// follows must not announce it again. Without that gate N expired policies put N events on the
// bus every interval, forever; at DefaultCapacity=1024 two stuck policies displace the whole
// retrieval window in about eight hours, and every other event an operator's tooling needs is
// gone with it.
//
// The ring here is deliberately smaller than the real one and the tick count shorter: the
// property is the ratio, and six ticks of two policies is twelve events, more than this ring
// holds - exactly as eight hours of them is more than 1024 holds. The marker published before
// the retry stands for every other event in the ring, and it must still be there afterwards.
func TestStuckPublicationAnnouncesOnce(t *testing.T) {
	ctx := context.Background()
	s := store(t)
	bus := events.NewBus(8)
	defer bus.Close()
	sub, err := bus.Subscribe(0, events.SubscribeOptions{Buffer: 64})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer sub.Close()

	past := time.Now().UTC().Add(-time.Minute)
	tempPolicy(t, s, "pol-a", "a", past)
	tempPolicy(t, s, "pol-b", "b", past)

	if _, err := bus.Publish(events.TypeFeedStale, map[string]any{"marker": "published-before-the-retry"}); err != nil {
		t.Fatalf("publish marker: %v", err)
	}

	broken := &countingRepublisher{err: errors.New("generation refused: digest mismatch")}
	sw := &expirysweep.Sweeper{Store: s, Bus: bus, Republisher: broken}
	for i := 1; i <= 6; i++ {
		if _, err := sw.Tick(ctx); err == nil {
			t.Fatalf("tick %d succeeded against a failing publication", i)
		}
	}
	if broken.calls != 6 {
		t.Fatalf("the publication was retried %d times over six ticks, want 6: the retry is the part that must keep going", broken.calls)
	}

	// What the bus delivered, counted from the subscriber rather than the ring, so an eviction
	// cannot hide announcements behind a shorter window.
	delivered := 0
drain:
	for {
		select {
		case ev, open := <-sub.C():
			if !open {
				break drain
			}
			if ev.Type == events.TypePolicyExpired {
				var p struct {
					Generation uint64 `json:"generation"`
					IncidentID string `json:"incident_id"`
				}
				if err := json.Unmarshal(ev.Payload, &p); err != nil {
					t.Fatalf("decode policy.expired: %v", err)
				}
				if p.IncidentID != "inc-1" || p.Generation != 7 {
					t.Fatalf("policy.expired = %+v, want incident inc-1 and generation 7", p)
				}
				delivered++
			}
		default:
			break drain
		}
	}
	if delivered != 2 {
		t.Fatalf("6 failing ticks over 2 expired policies delivered %d policy.expired events, want 2: "+
			"the announcement must happen once, on the tick that first finds the row due, while the "+
			"publication retries; %d events is the retrieval window wiped by two stuck policies", delivered, delivered)
	}

	// The other events in the ring survive the six-tick retry. With one announcement per policy
	// the marker is still retained; a second and later announcement every tick would have pushed
	// it out of this window.
	retained, truncated := bus.Since(0)
	if truncated {
		t.Fatalf("the ring reported truncation after a six-tick retry")
	}
	marker := false
	for _, ev := range retained {
		if ev.Type == events.TypeFeedStale {
			marker = true
		}
	}
	if !marker {
		t.Fatalf("the marker published before the retry is no longer in the ring (%d retained events): "+
			"the repeated announcement displaced every other event, which is the operator's whole "+
			"window", len(retained))
	}

	// And the announcement marker is a database fact, not process memory: the row read back from
	// the database is still unpublished and already announced, so a fresh Sweeper over the same
	// store retries the publication without announcing it again. This is what the extra column
	// buys; an in-memory announced set would re-announce here. (TestRestartDoesNotReEmit is the
	// restart the marker has to survive: close, reopen, new bus.)
	stillDue, err := s.ExpiredPolicies(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("due: %v", err)
	}
	if len(stillDue) != 2 {
		t.Fatalf("due = %+v, want both policies still unpublished", stillDue)
	}
	for _, p := range stillDue {
		if !p.Announced {
			t.Fatalf("%s reads announced=false after six ticks: the durable stamp is what keeps "+
				"the retry from re-announcing", p.ID)
		}
	}
	restarted := &expirysweep.Sweeper{Store: s, Bus: bus, Republisher: broken}
	if _, err := restarted.Tick(ctx); err == nil {
		t.Fatal("the restarted sweep succeeded against the still-failing publication")
	}
	after := 0
drainAfter:
	for {
		select {
		case ev, open := <-sub.C():
			if !open {
				break drainAfter
			}
			if ev.Type == events.TypePolicyExpired {
				after++
			}
		default:
			break drainAfter
		}
	}
	if after != 0 {
		t.Fatalf("a restarted sweep re-announced %d policy.expired events for rows it had already "+
			"announced: the announcement marker must be durable, not process state", after)
	}
}
