package detection

// The runtime's contract, tested against the real storage seam: the pass feeds rows past
// the durable cursor in recorded order, the restart replay rebuilds state without
// re-firing findings, per-client state stays bounded and reports its evictions, a
// panicking detector is isolated, a blocked pass does not stop the query log from
// recording, and every window computation reads the injected clock.

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// stubDetector is a detector the tests can drive: it records what it observed, can
// panic, can block, and keeps its state in a bounded per-client map the way a real one
// must.
type stubDetector struct {
	name    string
	version string
	window  time.Duration

	observedMu sync.Mutex
	observed   []Record
	candidates []Candidate

	panics bool
	block  chan struct{}
	enter  chan struct{}

	clients *Bounded[int]
}

func newStubDetector(name string, window time.Duration, cap int) *stubDetector {
	return &stubDetector{
		name:    name,
		version: "1.0.0",
		window:  window,
		clients: newBounded[int](name+" clients", cap),
	}
}

func (d *stubDetector) Describe() Descriptor {
	return Descriptor{Name: d.name, Version: d.version, Window: d.window}
}

func (d *stubDetector) Observe(batch []Record, _ time.Time) []Candidate {
	if d.enter != nil {
		d.enter <- struct{}{}
	}
	if d.block != nil {
		<-d.block
	}
	if d.panics {
		panic(d.name + " faulted on purpose")
	}
	d.observedMu.Lock()
	defer d.observedMu.Unlock()
	d.observed = append(d.observed, batch...)
	for _, rec := range batch {
		// The per-client state a real detector keeps: one entry per client, capped.
		if rec.ClientID != "" {
			d.clients.Entry(rec.ClientID, func() int { return 0 })
		}
	}
	var out []Candidate
	for _, rec := range batch {
		if rec.Name == "flagged.example.com" {
			out = append(out, Candidate{
				ClientID: rec.ClientID, ClientTag: rec.ClientTag, Domain: rec.Name,
				WindowSeconds: 3600, FirstSeen: rec.At, LastSeen: rec.At,
				Severity: "low", Confidence: "low",
				Evidence: []Evidence{{Metric: "count", Value: 1, Threshold: 1, Comparator: ">="}},
			})
		}
	}
	d.candidates = out
	return out
}

func (d *stubDetector) Structures() []Structure {
	if d.clients == nil {
		return nil
	}
	return []Structure{d.clients.report()}
}

func (d *stubDetector) observedCount() int {
	d.observedMu.Lock()
	defer d.observedMu.Unlock()
	return len(d.observed)
}

// recordingFindings keeps what each pass committed and passes it on to the store, so the cursor
// moves as it does in production.
type recordingFindings struct {
	store  *storage.Store
	mu     sync.Mutex
	got    []storage.FindingRow
	errors int
}

func (c *recordingFindings) CommitFindingPass(ctx context.Context, p storage.FindingPass) (storage.FindingPassResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.errors > 0 {
		c.errors--
		return storage.FindingPassResult{}, fmt.Errorf("commit failed on purpose")
	}
	res, err := c.store.CommitFindingPass(ctx, p)
	if err != nil {
		return res, err
	}
	c.got = append(c.got, p.Raised...)
	return res, nil
}

func openDetectionStore(t testing.TB) *storage.Store {
	t.Helper()
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return store
}

// seedRows records one query per client in names, at minute spacing from start.
func seedRows(t testing.TB, store *storage.Store, start time.Time, clients []string, name string) {
	t.Helper()
	rows := make([]storage.QueryRow, len(clients))
	for i, c := range clients {
		rows[i] = storage.QueryRow{
			At: start.Add(time.Duration(i) * time.Minute), ClientID: c, ClientTag: "tag-" + c,
			Name: name, QType: 1, Action: "allow",
		}
	}
	if _, err := store.RecordQueries(context.Background(), rows); err != nil {
		t.Fatalf("record: %v", err)
	}
}

func newRuntime(store *storage.Store, dets []Detector, cfg Config, now *time.Time) *Runtime {
	return &Runtime{
		Rows:      store,
		Cursor:    store,
		Detectors: dets,
		Config:    cfg,
		Now:       func() time.Time { return *now },
	}
}

// TestPassFeedsRecordsPastTheCursorAndAdvances pins the pass's main path: rows reach
// the detectors from the management plane's query-log path, in recorded order, only
// once, and the cursor advances durably.
func TestPassFeedsRecordsPastTheCursorAndAdvances(t *testing.T) {
	store := openDetectionStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedRows(t, store, now, []string{"c1", "c2", "c3"}, "q.example.com")

	det := newStubDetector("tunnel.test", time.Hour, 100)
	rt := newRuntime(store, []Detector{det}, DefaultConfig(), &now)
	if err := rt.Tick(ctx); err != nil {
		t.Fatalf("first tick: %v", err)
	}
	if got := det.observedCount(); got != 3 {
		t.Fatalf("detector observed %d records, want 3", got)
	}
	// In the recorded order.
	det.observedMu.Lock()
	for i := 1; i < len(det.observed); i++ {
		if det.observed[i].ID <= det.observed[i-1].ID {
			t.Fatalf("records out of id order at %d", i)
		}
	}
	det.observedMu.Unlock()
	got, err := store.DetectionCursor(ctx)
	if err != nil {
		t.Fatalf("cursor read: %v", err)
	}
	if got == 0 {
		t.Fatal("cursor did not advance after a committed pass")
	}
	s := rt.Status()
	if s.LastPass == nil || s.LastPass.Outcome != "ran" || s.LastPass.Rows != 3 {
		t.Fatalf("last pass = %+v, want 3 rows ran", s.LastPass)
	}

	// An idle tick re-feeds nothing.
	before := det.observedCount()
	if err := rt.Tick(ctx); err != nil {
		t.Fatalf("idle tick: %v", err)
	}
	if got := det.observedCount(); got != before {
		t.Fatalf("idle tick fed %d more records: rows past the cursor must be read once", got-before)
	}
	s = rt.Status()
	if s.LastPass.Outcome != "idle" {
		t.Fatalf("idle tick outcome = %q, want idle", s.LastPass.Outcome)
	}

	// New rows reach the detector; old ones are not re-fed.
	seedRows(t, store, now.Add(time.Hour), []string{"c4"}, "q.example.com")
	if err := rt.Tick(ctx); err != nil {
		t.Fatalf("second tick: %v", err)
	}
	if got := det.observedCount(); got != 4 {
		t.Fatalf("detector observed %d records after new rows, want 4", got)
	}
	got, err = store.DetectionCursor(ctx)
	if err != nil {
		t.Fatalf("cursor read: %v", err)
	}
	if got == 0 {
		t.Fatal("cursor did not advance for the new rows")
	}
}

// TestPassStampsTheDetectorNameOnCandidates: a candidate cannot misname its source.
func TestPassStampsTheDetectorNameOnCandidates(t *testing.T) {
	store := openDetectionStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedRows(t, store, now, []string{"c1"}, "flagged.example.com")

	det := newStubDetector("tunnel.test", time.Hour, 100)
	col := &recordingFindings{store: store}
	rt := newRuntime(store, []Detector{det}, DefaultConfig(), &now)
	rt.Findings = col
	if err := rt.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	if len(col.got) != 1 {
		t.Fatalf("the store got %d candidates, want 1", len(col.got))
	}
	if col.got[0].Detector != "tunnel.test" {
		t.Fatalf("candidate detector = %q, want tunnel.test", col.got[0].Detector)
	}
	if col.got[0].ClientID != "c1" || col.got[0].ClientTag != "tag-c1" {
		t.Fatalf("candidate identity = %q/%q, want c1/tag-c1", col.got[0].ClientID, col.got[0].ClientTag)
	}
}

// TestAFailedCommitLeavesTheCursorAlone pins the commit order: a pass whose
// commit fails must not advance, so the rows are retried rather than lost.
func TestAFailedCommitLeavesTheCursorAlone(t *testing.T) {
	store := openDetectionStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedRows(t, store, now, []string{"c1"}, "flagged.example.com")

	det := newStubDetector("tunnel.test", time.Hour, 100)
	col := &recordingFindings{store: store, errors: 1}
	rt := newRuntime(store, []Detector{det}, DefaultConfig(), &now)
	rt.Findings = col
	if err := rt.Tick(ctx); err == nil {
		t.Fatal("a failing commit must fail the pass")
	}
	got, err := store.DetectionCursor(ctx)
	if err != nil {
		t.Fatalf("cursor read: %v", err)
	}
	if got != 0 {
		t.Fatalf("cursor = %d after a failed pass, want 0: failed passes must not commit", got)
	}
	// The retry collects: the rows were never committed as processed.
	if err := rt.Tick(ctx); err != nil {
		t.Fatalf("retry tick: %v", err)
	}
	if len(col.got) != 1 {
		t.Fatalf("the store got %d candidates after retry, want 1", len(col.got))
	}
}

// TestWarmUpReplayRebuildsStateWithoutRefiringFindings pins the restart contract: the
// replay feeds rows at or behind the cursor to rebuild windows, discards their
// candidates, and the first pass after it feeds only rows past the cursor — so no row
// is observed twice and no finding is minted twice from one row.
func TestWarmUpReplayRebuildsStateWithoutRefiringFindings(t *testing.T) {
	store := openDetectionStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedRows(t, store, now, []string{"c1", "c2", "c3"}, "flagged.example.com")

	// A first runtime processes everything; it stored three candidates.
	first := newRuntime(store, []Detector{newStubDetector("tunnel.test", time.Hour, 100)}, DefaultConfig(), &now)
	colA := &recordingFindings{store: store}
	first.Findings = colA
	if err := first.Tick(ctx); err != nil {
		t.Fatalf("first runtime tick: %v", err)
	}
	if len(colA.got) != 3 {
		t.Fatalf("the first runtime stored %d candidates, want 3", len(colA.got))
	}

	// A restart: a new runtime over the same store, cold in-memory state.
	det := newStubDetector("tunnel.test", time.Hour, 100)
	restart := newRuntime(store, []Detector{det}, DefaultConfig(), &now)
	colB := &recordingFindings{store: store}
	restart.Findings = colB
	cursor, err := store.DetectionCursor(ctx)
	if err != nil {
		t.Fatalf("cursor read: %v", err)
	}
	restart.cursor = cursor
	restart.warmUp(ctx)

	// The replay rebuilt state: the detector observed the three committed rows...
	if got := det.observedCount(); got != 3 {
		t.Fatalf("detector observed %d rows in the replay, want 3", got)
	}
	// ...but collected none of their findings again.
	if len(colB.got) != 0 {
		t.Fatalf("the restart stored %d replayed candidates, want 0: a replay that re-fired findings would double every finding on every restart", len(colB.got))
	}

	// The first pass after the restart feeds only rows past the cursor.
	seedRows(t, store, now.Add(2*time.Hour), []string{"c9"}, "flagged.example.com")
	if err := restart.Tick(ctx); err != nil {
		t.Fatalf("restart tick: %v", err)
	}
	if got := det.observedCount(); got != 4 {
		t.Fatalf("detector observed %d rows total after the restart pass, want 4: the replay plus exactly the new row", got)
	}
	if len(colB.got) != 1 {
		t.Fatalf("the restart stored %d candidates, want 1: only the new row's finding", len(colB.got))
	}
	if colB.got[0].ClientID != "c9" {
		t.Fatalf("restarted candidate came from %q, want c9", colB.got[0].ClientID)
	}
	// The replay is reported in status.
	s := restart.Status()
	if s.Warmup.Rows != 3 || s.Warmup.Skipped {
		t.Fatalf("warmup status = %+v, want 3 rows replayed and not skipped", s.Warmup)
	}
}

// TestWarmUpIsBoundedByTheWidestWindowAndTheRowBudget pins the replay's bounds.
func TestWarmUpIsBoundedByTheWidestWindowAndTheRowBudget(t *testing.T) {
	store := openDetectionStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	// Six rows, one per minute, ending one minute before now.
	clients := []string{"c1", "c2", "c3", "c4", "c5", "c6"}
	seedRows(t, store, now.Add(-6*time.Minute), clients, "q.example.com")

	det := newStubDetector("tunnel.test", 3*time.Minute, 100)
	rt := newRuntime(store, []Detector{det}, DefaultConfig(), &now)
	// Process everything, then restart against the same rows.
	if err := rt.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	cursor, err := store.DetectionCursor(ctx)
	if err != nil {
		t.Fatalf("cursor read: %v", err)
	}
	restart := newRuntime(store, []Detector{newStubDetector("tunnel.test", 3*time.Minute, 100)}, DefaultConfig(), &now)
	restart.cursor = cursor
	restart.warmUp(ctx)
	s := restart.Status()
	// The window bound: only the rows inside the last three minutes replay.
	if s.Warmup.Rows != 3 {
		t.Fatalf("replay rows = %d, want 3: the widest window is three minutes and the older rows must not be replayed", s.Warmup.Rows)
	}

	// The row budget bound: a budget of 2 keeps the two rows nearest the cursor.
	restart2 := newRuntime(store, []Detector{newStubDetector("tunnel.test", time.Hour, 100)}, DefaultConfig(), &now)
	restart2.Config.WarmupRows = 2
	restart2.cursor = cursor
	restart2.warmUp(ctx)
	s = restart2.Status()
	if s.Warmup.Rows != 2 || !s.Warmup.Capped {
		t.Fatalf("budgeted replay = %+v, want 2 rows and capped", s.Warmup)
	}
}

// TestPerClientStateStaysBounded pins the memory bound: a client that queries random
// names across thousands of clients shows up as an eviction count beside the cap, not
// as memory that grows without limit.
func TestPerClientStateStaysBounded(t *testing.T) {
	store := openDetectionStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	const cap = 64
	det := newStubDetector("tunnel.test", time.Hour, cap)
	rt := newRuntime(store, []Detector{det}, DefaultConfig(), &now)

	// 400 batches of 25 distinct clients: 10,000 clients asking for one name each.
	perBatch := 25
	for b := 0; b < 400; b++ {
		clients := make([]string, perBatch)
		for i := range clients {
			clients[i] = fmt.Sprintf("c-%d-%d", b, i)
		}
		seedRows(t, store, now, clients, "random.example.com")
		if err := rt.Tick(ctx); err != nil {
			t.Fatalf("tick %d: %v", b, err)
		}
	}
	if got := det.clients.Len(); got != cap {
		t.Fatalf("per-client state holds %d entries, want %d: state must stay at its cap, not grow with the client population", got, cap)
	}
	if evictions := det.clients.Evictions(); evictions < 9000 {
		t.Fatalf("evictions = %d, want at least 9000: every client past the cap must be counted, never silently held", evictions)
	}
	// The bound is visible in the status read, beside the evictions that produced it.
	s := rt.Status()
	if len(s.Detectors) != 1 || len(s.Detectors[0].Structures) != 1 {
		t.Fatalf("status detectors = %+v", s.Detectors)
	}
	st := s.Detectors[0].Structures[0]
	if st.Cap != cap || st.Len != cap || st.Evictions < 9000 {
		t.Fatalf("reported structure = %+v, want cap %d, len %d, evictions >= 9000", st, cap, cap)
	}
}

// TestPanickingDetectorIsIsolated pins the fault boundary: a detector that panics is
// counted and named in status, and the pass — and every other detector — keeps going.
func TestPanickingDetectorIsIsolated(t *testing.T) {
	store := openDetectionStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedRows(t, store, now, []string{"c1", "c2"}, "flagged.example.com")

	broken := newStubDetector("broken.test", time.Hour, 100)
	broken.panics = true
	healthy := newStubDetector("tunnel.test", time.Hour, 100)
	col := &recordingFindings{store: store}
	rt := newRuntime(store, []Detector{broken, healthy}, DefaultConfig(), &now)
	rt.Findings = col

	if err := rt.Tick(ctx); err != nil {
		t.Fatalf("a panicking detector must not fail the pass: %v", err)
	}
	if got := healthy.observedCount(); got != 2 {
		t.Fatalf("healthy detector observed %d records, want 2: one detector's fault must not stop the others", got)
	}
	if len(col.got) != 2 {
		t.Fatalf("the store got %d candidates, want 2: the healthy detector's findings still flow", len(col.got))
	}
	s := rt.Status()
	if s.Detectors[0].Name != "broken.test" || s.Detectors[0].Faults != 1 || s.Detectors[0].LastFault == "" {
		t.Fatalf("faulting detector status = %+v, want the fault counted and named", s.Detectors[0])
	}
	if s.Detectors[1].Faults != 0 {
		t.Fatalf("healthy detector faults = %d, want 0", s.Detectors[1].Faults)
	}
	if s.LastPass.Faults != 1 {
		t.Fatalf("last pass faults = %d, want 1", s.LastPass.Faults)
	}
	// The cursor still advanced: the fault is a hole for that detector, not a stalled
	// pipeline.
	got, err := store.DetectionCursor(ctx)
	if err != nil {
		t.Fatalf("cursor read: %v", err)
	}
	if got == 0 {
		t.Fatal("cursor did not advance past a detector fault")
	}
}

// TestABlockedPassDoesNotStopRecording pins the isolation that matters most: while a
// detector sits inside a pass, the query log still records — the pass shares no lock
// with the management plane's write path, which is what keeps detection from ever
// delaying the drain or the resolver.
func TestABlockedPassDoesNotStopRecording(t *testing.T) {
	store := openDetectionStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedRows(t, store, now, []string{"c1"}, "q.example.com")

	slow := newStubDetector("slow.test", time.Hour, 100)
	slow.enter = make(chan struct{}, 1)
	slow.block = make(chan struct{})
	rt := newRuntime(store, []Detector{slow}, DefaultConfig(), &now)

	done := make(chan error, 1)
	go func() { done <- rt.Tick(ctx) }()
	<-slow.enter // the pass is now inside the detector

	// The drain's write path is free while the pass runs.
	recorded := make(chan error, 1)
	go func() {
		_, err := store.RecordQueries(ctx, []storage.QueryRow{{
			At: now.Add(time.Minute), ClientID: "c2", Name: "q.example.com", QType: 1, Action: "allow",
		}})
		recorded <- err
	}()
	select {
	case err := <-recorded:
		if err != nil {
			t.Fatalf("recording while a pass runs: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the query log could not record while a detection pass ran: the pass must never hold the drain's path")
	}

	close(slow.block)
	if err := <-done; err != nil {
		t.Fatalf("blocked pass: %v", err)
	}
}

// TestStatusAgesWithTheInjectedClock pins that every window computation reads the
// injected clock: the cursor age moves with it, and a detector reads as warming until
// its fed history covers its window.
func TestStatusAgesWithTheInjectedClock(t *testing.T) {
	store := openDetectionStore(t)
	ctx := context.Background()
	base := time.Unix(1_800_000_000, 0).UTC()
	now := base
	rt := newRuntime(store, []Detector{newStubDetector("tunnel.test", 10*time.Minute, 100)}, DefaultConfig(), &now)

	seedRows(t, store, base, []string{"c1"}, "q.example.com")
	if err := rt.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	s := rt.Status()
	if s.CursorAgeMS != 0 {
		t.Fatalf("cursor age = %d ms at the moment of the pass, want 0", s.CursorAgeMS)
	}
	if !s.Detectors[0].Warming {
		t.Fatal("detector not warming right after the pass: five minutes of history cannot fill a ten-minute window")
	}
	// Five minutes of injected time: still warming, age visible.
	now = base.Add(5 * time.Minute)
	s = rt.Status()
	if s.CursorAgeMS != int64(5*time.Minute/time.Millisecond) {
		t.Fatalf("cursor age = %d ms, want 300000: the age must move with the injected clock, not the wall clock", s.CursorAgeMS)
	}
	if !s.Detectors[0].Warming {
		t.Fatal("detector not warming at five minutes of a ten-minute window")
	}
	// Past the window: warmed, on the injected clock alone.
	now = base.Add(11 * time.Minute)
	s = rt.Status()
	if s.Detectors[0].Warming {
		t.Fatal("detector still warming at eleven minutes: the window has been covered")
	}
}

// TestRunDropsTicksWhileAPassRuns pins single-flight: ticks that fire during a running
// pass are dropped, not queued, so a slow detector delays the next pass rather than
// piling passes up.
func TestRunDropsTicksWhileAPassRuns(t *testing.T) {
	store := openDetectionStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	base := time.Unix(1_800_000_000, 0).UTC()
	now := base

	slow := newStubDetector("slow.test", time.Hour, 100)
	slow.enter = make(chan struct{}, 64)
	slow.block = make(chan struct{})
	rt := newRuntime(store, []Detector{slow}, DefaultConfig(), &now)
	rt.Config.Interval = 10 * time.Millisecond
	seedRows(t, store, base, []string{"c1"}, "q.example.com")

	runDone := make(chan struct{})
	go func() { rt.Run(ctx); close(runDone) }()
	<-slow.enter // first pass is inside the detector
	// Let enough time pass for many ticks to have fired.
	for i := 0; i < 20; i++ {
		now = base.Add(time.Duration(i) * time.Second)
		time.Sleep(10 * time.Millisecond)
	}
	close(slow.block)

	// Wait for the first pass to commit — the durable cursor, which idle passes cannot
	// overwrite — before tearing anything down, so the assertions observe the pass,
	// not the race with its own completion.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := store.DetectionCursor(context.Background()); err == nil && c != 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if c, err := store.DetectionCursor(context.Background()); err != nil || c == 0 {
		t.Fatalf("the blocked pass never committed: cursor %d, err %v", c, err)
	}
	cancel()
	<-runDone

	// Exactly one pass ran: the ticks that fired while it ran were dropped.
	if got := slow.observedCount(); got != 1 {
		t.Fatalf("detector observed %d passes' worth of records, want 1: ticks must not queue behind a running pass", got)
	}
}

// TestConfigValidate rejects the configurations that would break the bounds.
func TestConfigValidate(t *testing.T) {
	for _, cfg := range []Config{
		{Enabled: true, Interval: 0, Batch: 1, MaxClients: 1, MaxDomains: 1},
		{Enabled: true, Interval: time.Minute, Batch: 0, MaxClients: 1, MaxDomains: 1},
		{Enabled: true, Interval: time.Minute, Batch: 1, WarmupRows: -1, MaxClients: 1, MaxDomains: 1},
		{Enabled: true, Interval: time.Minute, Batch: 1, MaxClients: 0, MaxDomains: 1},
		{Enabled: true, Interval: time.Minute, Batch: 1, MaxClients: 1, MaxDomains: 0},
		{Enabled: true, Interval: time.Minute, Batch: 1, MaxClients: 1, MaxDomains: 1, UpdateEventWindow: 30 * time.Second},
	} {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("config %+v validated, want rejection", cfg)
		}
	}
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatalf("default config rejected: %v", err)
	}
}
