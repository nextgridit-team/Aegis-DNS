package detection

// The per-record benchmark the detection design asks for: one pass over one batch
// through a stateful detector, reported as nanoseconds per record fed, so a change that
// makes the pass heavier shows up against a per-record budget rather than an opaque
// per-batch total.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// benchBatch is the batch each measured pass reads. A smaller batch makes the per-record
// number carry more fixed per-pass cost (read, cursor write); 500 keeps that honest
// without an unreasonably long benchmark.
const benchBatch = 500

func BenchmarkPassPerRecord(b *testing.B) {
	ctx := context.Background()
	store, err := storage.Open(ctx, b.TempDir()+"/aegis.db")
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.Migrate(ctx); err != nil {
		b.Fatalf("migrate: %v", err)
	}

	now := time.Now().UTC()
	det := newStubDetector("bench.test", time.Hour, 4096)
	rt := newRuntime(store, []Detector{det}, DefaultConfig(), &now)

	clients := make([]string, benchBatch)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Seed outside the timer: the benchmark measures the pass, not the recording.
		b.StopTimer()
		for j := range clients {
			clients[j] = fmt.Sprintf("c-%d-%d", i, j)
		}
		seedRows(b, store, now.Add(time.Duration(i)*time.Minute), clients, "q.example.com")
		b.StartTimer()
		if err := rt.Tick(ctx); err != nil {
			b.Fatalf("tick: %v", err)
		}
	}
	b.StopTimer()
	// Per record fed, not per batch: the number a detector's budget reasons about.
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*benchBatch), "ns_per_record")
}
