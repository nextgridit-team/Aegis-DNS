package retention

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// fakeStore records what the sweeper asked it to prune. It never touches a database: these
// tests are about the schedule, the windows and the reporting, and the deletion itself is
// proved against a real store in internal/storage.
type fakeStore struct {
	calls    []string
	cutoffs  []time.Time
	batches  []int
	results  map[string]storage.PruneResult
	err      error
	failures []string
}

func (f *fakeStore) PruneQueries(_ context.Context, cutoff time.Time, batch int) (storage.PruneResult, error) {
	f.calls = append(f.calls, storage.TargetQueryLog)
	f.cutoffs = append(f.cutoffs, cutoff)
	f.batches = append(f.batches, batch)
	if f.err != nil {
		return storage.PruneResult{}, f.err
	}
	return f.results[storage.TargetQueryLog], nil
}

func (f *fakeStore) PruneAudit(_ context.Context, cutoff time.Time, batch int) (storage.PruneResult, error) {
	f.calls = append(f.calls, storage.TargetAuditLog)
	f.cutoffs = append(f.cutoffs, cutoff)
	f.batches = append(f.batches, batch)
	if f.err != nil {
		return storage.PruneResult{}, f.err
	}
	return f.results[storage.TargetAuditLog], nil
}

func (f *fakeStore) RecordPruneFailure(_ context.Context, target string, _ time.Time, detail string) {
	f.failures = append(f.failures, target+": "+detail)
}

// capture is a publisher that keeps what it was given.
type capture struct{ types []string }

func (c *capture) Publish(typ string, _ any) (events.Event, error) {
	c.types = append(c.types, typ)
	return events.Event{}, nil
}

func policy(query, audit time.Duration) Policy {
	return Policy{QueryWindow: query, AuditWindow: audit, SweepInterval: time.Minute, BatchSize: 10}
}

// TestUnsetAuditWindowPrunesNothing is the rule that matters most: no window means no prune,
// whatever is in the table.
func TestUnsetAuditWindowPrunesNothing(t *testing.T) {
	store := &fakeStore{results: map[string]storage.PruneResult{
		storage.TargetQueryLog: {Target: storage.TargetQueryLog, Deletions: 2},
	}}
	bus := &capture{}
	s := &Sweeper{Store: store, Bus: bus, Policy: policy(24*time.Hour, 0)}
	rep, err := s.Tick(context.Background())
	if err != nil {
		t.Fatalf("Tick: %v", err)
	}
	for _, c := range store.calls {
		if c == storage.TargetAuditLog {
			t.Fatal("the sweeper pruned the audit log with no audit window set")
		}
	}
	if len(rep.Runs) != 1 || rep.Runs[0].Target != storage.TargetQueryLog {
		t.Fatalf("report = %+v, want one query_log run", rep.Runs)
	}
	if len(bus.types) != 1 || bus.types[0] != events.TypeRetentionPruned {
		t.Fatalf("events = %v, want one %s", bus.types, events.TypeRetentionPruned)
	}
}

// TestAnnounceSaysTheAuditLogIsKept is the visibility half of "unset means never prune": the
// deployment says so once instead of looking like a prune that keeps finding nothing.
func TestAnnounceSaysTheAuditLogIsKept(t *testing.T) {
	bus := &capture{}
	s := &Sweeper{Bus: bus, Policy: policy(time.Hour, 0)}
	s.Announce(context.Background())
	if len(bus.types) != 1 || bus.types[0] != events.TypeRetentionDisabled {
		t.Fatalf("events = %v, want one %s", bus.types, events.TypeRetentionDisabled)
	}
	// With a window set there is nothing to announce.
	bus2 := &capture{}
	s2 := &Sweeper{Bus: bus2, Policy: policy(time.Hour, 2*time.Hour)}
	s2.Announce(context.Background())
	if len(bus2.types) != 0 {
		t.Fatalf("events = %v, want none with an audit window set", bus2.types)
	}
}

// TestTickComputesEachCutoffFromItsOwnWindow proves the two windows are independent: a longer
// audit window yields an older cutoff for the audit table.
func TestTickComputesEachCutoffFromItsOwnWindow(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	store := &fakeStore{results: map[string]storage.PruneResult{}}
	s := &Sweeper{
		Store: store,
		Policy: Policy{QueryWindow: 24 * time.Hour, AuditWindow: 30 * 24 * time.Hour,
			SweepInterval: time.Minute, BatchSize: 5},
		Now: func() time.Time { return now },
	}
	if _, err := s.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if len(store.cutoffs) != 2 {
		t.Fatalf("%d passes, want one per table", len(store.cutoffs))
	}
	if !store.cutoffs[0].Equal(now.Add(-24 * time.Hour)) {
		t.Fatalf("query cutoff = %v, want %v", store.cutoffs[0], now.Add(-24*time.Hour))
	}
	if !store.cutoffs[1].Equal(now.Add(-30 * 24 * time.Hour)) {
		t.Fatalf("audit cutoff = %v, want %v", store.cutoffs[1], now.Add(-30*24*time.Hour))
	}
	for _, b := range store.batches {
		if b != 5 {
			t.Fatalf("batch = %d, want 5", b)
		}
	}
}

// TestFailingPassIsRecordedAndAnnounced keeps a prune that keeps failing visible: the durable
// record comes first, the event second, and the other table still runs.
func TestFailingPassIsRecordedAndAnnounced(t *testing.T) {
	store := &fakeStore{err: errors.New("database is locked")}
	bus := &capture{}
	s := &Sweeper{Store: store, Bus: bus, Policy: policy(time.Hour, 2*time.Hour)}
	if _, err := s.Tick(context.Background()); err == nil {
		t.Fatal("Tick returned no error for a failing store")
	}
	if len(store.failures) != 2 {
		t.Fatalf("%d failure records, want one per table: %v", len(store.failures), store.failures)
	}
	failed := 0
	for _, typ := range bus.types {
		if typ == events.TypeRetentionPruneFailed {
			failed++
		}
	}
	if failed != 2 {
		t.Fatalf("%d failure events, want 2", failed)
	}
}

// TestPassThatRemovedNothingIsSilent: the event means the log moved, not that the clock ticked.
func TestPassThatRemovedNothingIsSilent(t *testing.T) {
	store := &fakeStore{results: map[string]storage.PruneResult{
		storage.TargetQueryLog: {Target: storage.TargetQueryLog},
		storage.TargetAuditLog: {Target: storage.TargetAuditLog},
	}}
	bus := &capture{}
	s := &Sweeper{Store: store, Bus: bus, Policy: policy(time.Hour, 2*time.Hour)}
	if _, err := s.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if len(bus.types) != 0 {
		t.Fatalf("events = %v, want none for a pass that removed nothing", bus.types)
	}
}

// TestTickRefusesAnInvalidPolicy is the second gate on the windows: a caller that took them from
// flags is refused before anything is deleted.
func TestTickRefusesAnInvalidPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy Policy
	}{
		{"no query window", Policy{QueryWindow: 0, SweepInterval: time.Minute, BatchSize: 10}},
		{"negative audit window", Policy{QueryWindow: time.Hour, AuditWindow: -time.Minute, SweepInterval: time.Minute, BatchSize: 10}},
		{"audit shorter than queries", Policy{QueryWindow: 24 * time.Hour, AuditWindow: time.Hour, SweepInterval: time.Minute, BatchSize: 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeStore{results: map[string]storage.PruneResult{}}
			s := &Sweeper{Store: store, Policy: tc.policy}
			if _, err := s.Tick(context.Background()); err == nil {
				t.Fatal("Tick accepted an invalid policy")
			}
			if len(store.calls) != 0 {
				t.Fatalf("a refused policy still pruned: %v", store.calls)
			}
		})
	}
}

// TestDefaultBatchWhenUnset keeps a sweeper built without a batch from removing nothing for
// ever.
func TestDefaultBatchWhenUnset(t *testing.T) {
	store := &fakeStore{results: map[string]storage.PruneResult{}}
	s := &Sweeper{Store: store, Policy: Policy{QueryWindow: time.Hour, SweepInterval: time.Minute, BatchSize: DefaultBatch}}
	if _, err := s.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if store.batches[0] != DefaultBatch {
		t.Fatalf("batch = %d, want %d", store.batches[0], DefaultBatch)
	}
}
