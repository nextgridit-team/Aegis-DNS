package storage_test

// RecordQueries is the ingest path's write: one transaction per batch. The batch is all-or-
// nothing, and this is the test that says so — a version that wrote row by row would leave the
// good rows behind when one row is refused, and every Stats answer would count traffic the
// drainer never got to.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func TestRecordQueriesWritesTheWholeBatch(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := time.Now().UTC()
	rows := []storage.QueryRow{
		{At: now, Name: "one.example", Action: "nxdomain", Generation: 1},
		{At: now, Name: "two.example", Action: "allow", Upstream: "1.1.1.1", Generation: 1},
	}
	n, err := store.RecordQueries(ctx, rows)
	if err != nil {
		t.Fatalf("RecordQueries: %v", err)
	}
	if n != 2 {
		t.Fatalf("wrote %d rows, want 2", n)
	}
	got, err := store.ListQueries(ctx, storage.QueryListFilter{}, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("query_log holds %d rows, want 2", len(got))
	}
}

func TestRecordQueriesIsOneTransaction(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := time.Now().UTC()
	// The second row is refused (no name). If the insert were per-row rather than one
	// transaction, the first row would survive the failure.
	_, err = store.RecordQueries(ctx, []storage.QueryRow{
		{At: now, Name: "kept.example", Action: "nxdomain", Generation: 1},
		{At: now, Name: "", Action: "nxdomain", Generation: 1},
	})
	if err == nil {
		t.Fatal("a batch with a nameless row was accepted")
	}
	got, err := store.ListQueries(ctx, storage.QueryListFilter{}, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("a refused batch left %d rows behind: %s is not one transaction", len(got), fmt.Sprint(got))
	}
}
