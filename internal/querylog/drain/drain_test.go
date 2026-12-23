package drain_test

// Part (b) of the ingest proof, plus the two bounds on the drainer: one
// transaction per batch, and a shutdown that drains only inside its deadline and counts the
// rest. The store tests are against a real SQLite file; the deadline test uses a recorder that
// refuses to finish in time, which is exactly the case the deadline exists for.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/querylog"
	"github.com/nextgridit-team/aegis-dns/internal/querylog/drain"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func fact(name string) dns.QueryEvent {
	return dns.QueryEvent{
		At: time.Now().UTC(), Name: name, QType: 1, Rcode: 3,
		Action: policy.ActionNXDomain, Generation: 7, Elapsed: 1500 * time.Microsecond,
	}
}

// recorder is the storage seam, counted: how many calls, how many rows in each.
type recorder struct {
	mu    sync.Mutex
	calls [][]storage.QueryRow
	err   error
	block time.Duration
}

func (r *recorder) RecordQueries(ctx context.Context, rows []storage.QueryRow) (int, error) {
	if r.block > 0 {
		select {
		case <-time.After(r.block):
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return 0, r.err
	}
	r.calls = append(r.calls, append([]storage.QueryRow(nil), rows...))
	return len(rows), nil
}

func (r *recorder) snapshot() [][]storage.QueryRow {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]storage.QueryRow(nil), r.calls...)
}

// TestDrainedBatchLandsInQueryLogAndStatsCountsIt is part (b) end to end: facts go
// into the sink, the drainer takes them in one batch, they land in query_log through
// RecordQueries, and a Stats query over that window counts them. Nothing here is stubbed except
// the data plane's own emit.
func TestDrainedBatchLandsInQueryLogAndStatsCountsIt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	sink := querylog.New(64)
	done := make(chan struct{})
	go func() {
		defer close(done)
		drain.Run(ctx, drain.Options{Sink: sink, Recorder: store, Batch: 4, Flush: 10 * time.Millisecond})
	}()

	for _, n := range []string{"ads.example", "ads.example", "tracker.example"} {
		sink.Emit(fact(n))
	}
	// Wait for the flush ticker to move them rather than sleeping a guessed interval.
	deadline := time.Now().Add(2 * time.Second)
	for {
		rows, err := store.ListQueries(ctx, storage.QueryListFilter{}, 10)
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		if len(rows) == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("drained rows = %d, want 3", len(rows))
		}
		time.Sleep(5 * time.Millisecond)
	}

	agg, err := store.QueryStats(ctx, storage.QueryStatsFilter{Since: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour), Top: 10})
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if agg.Total != 3 || agg.Blocked != 3 {
		t.Fatalf("stats total/blocked = %d/%d, want 3/3 from the drained batch", agg.Total, agg.Blocked)
	}
	if len(agg.TopBlocked) != 2 || agg.TopBlocked[0].Name != "ads.example" || agg.TopBlocked[0].Count != 2 {
		t.Fatalf("top blocked = %+v, want ads.example x2 first", agg.TopBlocked)
	}
	// The stored row keeps what the answer path recorded, not a re-derived guess.
	rows, err := store.ListQueries(ctx, storage.QueryListFilter{}, 1)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if rows[0].Generation != 7 || rows[0].Rcode != 3 || rows[0].ElapsedUS != 1500 {
		t.Fatalf("stored row = %+v, want generation 7, rcode 3, 1500us", rows[0])
	}
	if rows[0].ClientID != "" || rows[0].ClientTag != "" {
		t.Fatalf("stored row client = %q/%q, want empty/empty: these facts carry no identity", rows[0].ClientID, rows[0].ClientTag)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("drainer did not stop")
	}
	if got := sink.Dropped(); got != 0 {
		t.Fatalf("dropped = %d, want 0: nothing was lost", got)
	}
}

// TestDrainedRowCarriesTheClientsItResolvedTo is the client-id handoff end to end: an
// event that resolved to a bound client lands in query_log with that client's id and
// tag, an event from an unbound source lands with both empty, and the stats read can
// then answer "how much did this client query" by either spelling.
func TestDrainedRowCarriesTheClientsItResolvedTo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	sink := querylog.New(64)
	done := make(chan struct{})
	go func() {
		defer close(done)
		drain.Run(ctx, drain.Options{Sink: sink, Recorder: store, Batch: 8, Flush: 10 * time.Millisecond})
	}()

	bound := fact("bound.example")
	bound.ClientTag, bound.ClientID = "lab", "lab-1"
	other := fact("other.example")
	other.ClientTag, other.ClientID = "guest", "guest-2"
	unbound := fact("unbound.example")
	sink.Emit(bound)
	sink.Emit(bound)
	sink.Emit(other)
	sink.Emit(unbound)

	deadline := time.Now().Add(2 * time.Second)
	for {
		rows, err := store.ListQueries(ctx, storage.QueryListFilter{}, 10)
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		if len(rows) == 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("drained rows = %d, want 4", len(rows))
		}
		time.Sleep(5 * time.Millisecond)
	}

	lo, hi := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	byID, err := store.QueryStats(ctx, storage.QueryStatsFilter{Since: lo, Until: hi, ClientID: "lab-1", Top: 10})
	if err != nil {
		t.Fatalf("stats by client id: %v", err)
	}
	if byID.Total != 2 || byID.Blocked != 2 {
		t.Fatalf("stats for lab-1 = %d/%d, want 2/2: the client's own queries only", byID.Total, byID.Blocked)
	}
	byTag, err := store.QueryStats(ctx, storage.QueryStatsFilter{Since: lo, Until: hi, ClientTag: "lab", Top: 10})
	if err != nil {
		t.Fatalf("stats by client tag: %v", err)
	}
	if byTag.Total != 2 {
		t.Fatalf("stats for tag lab = %d, want 2: the tag names the same rows the id does", byTag.Total)
	}
	unknown, err := store.QueryStats(ctx, storage.QueryStatsFilter{Since: lo, Until: hi, ClientID: "nobody", Top: 10})
	if err != nil {
		t.Fatalf("stats for unknown client: %v", err)
	}
	if unknown.Total != 0 {
		t.Fatalf("stats for unknown client = %d, want 0, not everyone's traffic", unknown.Total)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("drainer did not stop")
	}
}

// TestDrainerWritesOneBatchPerTransaction is the batch bound: three facts queued ahead of the
// first flush go to the recorder as ONE call, so the storage layer sees one transaction.
func TestDrainerWritesOneBatchPerTransaction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rec := &recorder{}
	sink := querylog.New(16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		drain.Run(ctx, drain.Options{Sink: sink, Recorder: rec, Batch: 8, Flush: 5 * time.Millisecond})
	}()
	for i := 0; i < 3; i++ {
		sink.Emit(fact("a.example"))
	}
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	calls := rec.snapshot()
	if len(calls) != 1 {
		t.Fatalf("recorder called %d times for one queued batch, want 1", len(calls))
	}
	if len(calls[0]) != 3 {
		t.Fatalf("batch carried %d rows, want 3", len(calls[0]))
	}
}

// TestShutdownCountsWhatItCannotWrite is the drain deadline, with the real shape of the
// problem: more records queued than the deadline can absorb. The drainer writes what fits,
// counts the rest as dropped, and returns — it never waits for the queue to empty, because a
// shutdown blocked on a slow database is the same failure as a query blocked on one.
func TestShutdownCountsWhatItCannotWrite(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	// 5ms per batch, one row per batch, 25ms of deadline: a handful are written and the rest
	// cannot be.
	rec := &recorder{block: 5 * time.Millisecond}
	sink := querylog.New(256)
	const facts = 50
	done := make(chan struct{})
	go func() {
		defer close(done)
		drain.Run(ctx, drain.Options{
			Sink: sink, Recorder: rec, Batch: 1, Flush: time.Hour, Deadline: 25 * time.Millisecond,
		})
	}()
	for i := 0; i < facts; i++ {
		sink.Emit(fact("a.example"))
	}
	start := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown waited past its deadline")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("shutdown took %v with a 25ms deadline", elapsed)
	}
	written := 0
	for _, call := range rec.snapshot() {
		written += len(call)
	}
	dropped := int(sink.Dropped())
	if dropped == 0 {
		t.Fatalf("dropped = 0 with %d facts and a 25ms deadline: the leftovers were not counted", facts)
	}
	if written+dropped != facts {
		t.Fatalf("written %d + dropped %d = %d, want all %d facts accounted for", written, dropped, written+dropped, facts)
	}
}

// TestFailedWriteIsCountedNotSwallowed: a database that refuses a batch must surface as dropped
// records. The alternative — clearing the batch and reporting nothing — is the silent gap the
// Dropped field exists to make impossible.
func TestFailedWriteIsCountedNotSwallowed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rec := &recorder{err: errors.New("disk is on fire")}
	sink := querylog.New(16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		drain.Run(ctx, drain.Options{Sink: sink, Recorder: rec, Batch: 2, Flush: 5 * time.Millisecond})
	}()
	for i := 0; i < 4; i++ {
		sink.Emit(fact("a.example"))
	}
	deadline := time.Now().Add(2 * time.Second)
	for sink.Dropped() != 4 {
		if time.Now().After(deadline) {
			t.Fatalf("dropped = %d after a failing recorder, want 4", sink.Dropped())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}
