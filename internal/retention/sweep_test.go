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
	res := f.results[storage.TargetQueryLog]
	if res.Target == "" {
		res.Target = storage.TargetQueryLog
	}
	return res, nil
}

func (f *fakeStore) PruneAudit(_ context.Context, cutoff time.Time, batch int) (storage.PruneResult, error) {
	f.calls = append(f.calls, storage.TargetAuditLog)
	f.cutoffs = append(f.cutoffs, cutoff)
	f.batches = append(f.batches, batch)
	if f.err != nil {
		return storage.PruneResult{}, f.err
	}
	res := f.results[storage.TargetAuditLog]
	if res.Target == "" {
		res.Target = storage.TargetAuditLog
	}
	return res, nil
}

func (f *fakeStore) PruneFindings(_ context.Context, cutoff time.Time, batch int) (storage.PruneResult, error) {
	f.calls = append(f.calls, storage.TargetFindings)
	f.cutoffs = append(f.cutoffs, cutoff)
	f.batches = append(f.batches, batch)
	if f.err != nil {
		return storage.PruneResult{}, f.err
	}
	res := f.results[storage.TargetFindings]
	if res.Target == "" {
		res.Target = storage.TargetFindings
	}
	return res, nil
}

func (f *fakeStore) PruneEvidence(_ context.Context, cutoff time.Time, batch int) (storage.PruneResult, error) {
	f.calls = append(f.calls, storage.TargetEvidence)
	f.cutoffs = append(f.cutoffs, cutoff)
	f.batches = append(f.batches, batch)
	if f.err != nil {
		return storage.PruneResult{}, f.err
	}
	res := f.results[storage.TargetEvidence]
	if res.Target == "" {
		res.Target = storage.TargetEvidence
	}
	return res, nil
}

func (f *fakeStore) RecordPruneFailure(_ context.Context, target string, _ time.Time, detail string) {
	f.failures = append(f.failures, target+": "+detail)
}

// capture is a publisher that keeps what it was given.
type capture struct {
	types    []string
	payloads []any
}

func (c *capture) Publish(typ string, payload any) (events.Event, error) {
	c.types = append(c.types, typ)
	c.payloads = append(c.payloads, payload)
	return events.Event{}, nil
}

func policy(query, audit time.Duration) Policy {
	return Policy{QueryWindow: query, AuditWindow: audit, FindingWindow: 30 * 24 * time.Hour,
		EvidenceWindow: 30 * 24 * time.Hour, SweepInterval: time.Minute, BatchSize: 10}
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
	if len(rep.Runs) != 3 || rep.Runs[0].Target != storage.TargetQueryLog ||
		rep.Runs[1].Target != storage.TargetFindings || rep.Runs[2].Target != storage.TargetEvidence {
		t.Fatalf("report = %+v, want a query_log, findings and evidence run", rep.Runs)
	}
	if len(bus.types) != 1 || bus.types[0] != events.TypeRetentionPruned {
		t.Fatalf("events = %v, want one %s", bus.types, events.TypeRetentionPruned)
	}
}

// TestFindingsPruneRunsUnconditionallyAndNamesItsTarget pins the third table's place in the
// pass: unlike the audit log, the findings window has no zero sentinel, so the pass runs
// whatever the audit policy says, and the event it publishes names the findings table.
func TestFindingsPruneRunsUnconditionallyAndNamesItsTarget(t *testing.T) {
	store := &fakeStore{results: map[string]storage.PruneResult{
		storage.TargetFindings: {Target: storage.TargetFindings, Deletions: 2},
	}}
	bus := &capture{}
	s := &Sweeper{Store: store, Bus: bus, Policy: policy(24*time.Hour, 0)}
	rep, err := s.Tick(context.Background())
	if err != nil {
		t.Fatalf("Tick: %v", err)
	}
	found := false
	for _, run := range rep.Runs {
		if run.Target == storage.TargetFindings {
			found = true
		}
	}
	if !found {
		t.Fatalf("report = %+v, want a findings run beside the query_log one", rep.Runs)
	}
	for i, typ := range bus.types {
		if typ != events.TypeRetentionPruned {
			continue
		}
		if p, ok := bus.payloads[i].(Payload); ok && p.Target == storage.TargetFindings {
			return
		}
	}
	t.Fatalf("no %s event named the findings target: %v", events.TypeRetentionPruned, bus.types)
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
			FindingWindow: 7 * 24 * time.Hour, EvidenceWindow: 3 * 24 * time.Hour,
			SweepInterval: time.Minute, BatchSize: 5},
		Now: func() time.Time { return now },
	}
	if _, err := s.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if len(store.cutoffs) != 4 {
		t.Fatalf("%d passes, want one per table", len(store.cutoffs))
	}
	if !store.cutoffs[0].Equal(now.Add(-24 * time.Hour)) {
		t.Fatalf("query cutoff = %v, want %v", store.cutoffs[0], now.Add(-24*time.Hour))
	}
	if !store.cutoffs[1].Equal(now.Add(-30 * 24 * time.Hour)) {
		t.Fatalf("audit cutoff = %v, want %v", store.cutoffs[1], now.Add(-30*24*time.Hour))
	}
	if !store.cutoffs[2].Equal(now.Add(-7 * 24 * time.Hour)) {
		t.Fatalf("findings cutoff = %v, want %v", store.cutoffs[2], now.Add(-7*24*time.Hour))
	}
	if !store.cutoffs[3].Equal(now.Add(-3 * 24 * time.Hour)) {
		t.Fatalf("evidence cutoff = %v, want %v", store.cutoffs[3], now.Add(-3*24*time.Hour))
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
	if len(store.failures) != 4 {
		t.Fatalf("%d failure records, want one per table: %v", len(store.failures), store.failures)
	}
	failed := 0
	for _, typ := range bus.types {
		if typ == events.TypeRetentionPruneFailed {
			failed++
		}
	}
	if failed != 4 {
		t.Fatalf("%d failure events, want 4", failed)
	}
}

// TestPassThatRemovedNothingIsSilent: the event means the log moved, not that the clock ticked.
func TestPassThatRemovedNothingIsSilent(t *testing.T) {
	store := &fakeStore{results: map[string]storage.PruneResult{
		storage.TargetQueryLog: {Target: storage.TargetQueryLog},
		storage.TargetAuditLog: {Target: storage.TargetAuditLog},
		storage.TargetFindings: {Target: storage.TargetFindings},
		storage.TargetEvidence: {Target: storage.TargetEvidence},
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
		{"no query window", Policy{QueryWindow: 0, FindingWindow: time.Hour, EvidenceWindow: time.Hour, SweepInterval: time.Minute, BatchSize: 10}},
		{"negative audit window", Policy{QueryWindow: time.Hour, AuditWindow: -time.Minute, FindingWindow: time.Hour, EvidenceWindow: time.Hour, SweepInterval: time.Minute, BatchSize: 10}},
		{"audit shorter than queries", Policy{QueryWindow: 24 * time.Hour, AuditWindow: time.Hour, FindingWindow: time.Hour, EvidenceWindow: time.Hour, SweepInterval: time.Minute, BatchSize: 10}},
		{"no finding window", Policy{QueryWindow: time.Hour, FindingWindow: 0, EvidenceWindow: time.Hour, SweepInterval: time.Minute, BatchSize: 10}},
		{"no evidence window", Policy{QueryWindow: time.Hour, FindingWindow: time.Hour, EvidenceWindow: 0, SweepInterval: time.Minute, BatchSize: 10}},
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
	s := &Sweeper{Store: store, Policy: Policy{QueryWindow: time.Hour, FindingWindow: time.Hour, EvidenceWindow: time.Hour, SweepInterval: time.Minute, BatchSize: DefaultBatch}}
	if _, err := s.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if store.batches[0] != DefaultBatch {
		t.Fatalf("batch = %d, want %d", store.batches[0], DefaultBatch)
	}
}
