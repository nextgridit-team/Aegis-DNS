package storage_test

// QuerySamples is the preview window's read, and these tests pin the two properties an
// impact preview depends on: the window is grouped with the query count each group stands
// for, and the bound is the caller's — not a paging clamp that silently understates every
// number built on it (issue 57).

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func openSampleStore(t *testing.T) *storage.Store {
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

// TestQuerySamplesCountsQueriesPerGroup pins what Hits means: the number of recorded
// queries the group stands for, so a replay of the window counts queries, not groups.
func TestQuerySamplesCountsQueriesPerGroup(t *testing.T) {
	store := openSampleStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	rows := []storage.QueryRow{
		{At: now, ClientID: "c1", Name: "busy.example", QType: 1},
		{At: now, ClientID: "c1", Name: "busy.example", QType: 1},
		{At: now, ClientID: "c1", Name: "busy.example", QType: 1},
		{At: now, ClientID: "c1", Name: "busy.example", QType: 1},
		{At: now, ClientID: "c1", Name: "busy.example", QType: 1},
		{At: now, ClientID: "c2", Name: "busy.example", QType: 1},
		{At: now, ClientID: "c2", Name: "busy.example", QType: 1},
		{At: now, ClientID: "c1", Name: "quiet.example", QType: 28},
	}
	if _, err := store.RecordQueries(ctx, rows); err != nil {
		t.Fatalf("record: %v", err)
	}
	got, truncated, err := store.QuerySamples(ctx, now.Add(-time.Hour), 50)
	if err != nil {
		t.Fatalf("samples: %v", err)
	}
	if truncated {
		t.Fatal("truncated = true for a window that fits the bound")
	}
	type key struct {
		name string
		qt   uint16
		id   string
	}
	byGroup := map[key]int64{}
	for _, r := range got {
		byGroup[key{r.Name, r.QType, r.ClientID}] = r.Hits
	}
	want := map[key]int64{
		{"busy.example", 1, "c1"}:   5,
		{"busy.example", 1, "c2"}:   2,
		{"quiet.example", 28, "c1"}: 1,
	}
	if len(byGroup) != len(want) {
		t.Fatalf("groups = %v, want %v", byGroup, want)
	}
	for k, hits := range want {
		if byGroup[k] != hits {
			t.Fatalf("group %+v counted %d queries, want %d", k, byGroup[k], hits)
		}
	}
}

// TestQuerySamplesHonoursABoundAboveThePagingClamp is the storage half of issue 57: the old
// read clamped every limit to the paging maximum, so a caller asking for the preview's
// documented window got 500 groups and an impact preview that understated itself. The bound
// is the caller's; 550 groups asked for 600 must all come back.
func TestQuerySamplesHonoursABoundAboveThePagingClamp(t *testing.T) {
	store := openSampleStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	rows := make([]storage.QueryRow, 0, 550)
	for i := 0; i < 550; i++ {
		rows = append(rows, storage.QueryRow{
			At: now, ClientID: "c1", Name: fmt.Sprintf("n%d.example", i), QType: 1,
		})
	}
	if _, err := store.RecordQueries(ctx, rows); err != nil {
		t.Fatalf("record: %v", err)
	}
	got, truncated, err := store.QuerySamples(ctx, now.Add(-time.Hour), 600)
	if err != nil {
		t.Fatalf("samples: %v", err)
	}
	if len(got) != 550 {
		t.Fatalf("returned %d groups, want 550: the bound is the caller's, not the paging clamp", len(got))
	}
	if truncated {
		t.Fatal("truncated = true for a window under the bound asked for")
	}
}

// TestQuerySamplesReportsTruncationAndKeepsTheLargestGroups: a window that overflows the
// bound is reported as truncated, and the groups kept are the ones with the most queries,
// so a truncated window still carries the traffic an impact estimate cares about.
func TestQuerySamplesReportsTruncationAndKeepsTheLargestGroups(t *testing.T) {
	store := openSampleStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	rows := []storage.QueryRow{
		{At: now, ClientID: "c1", Name: "big.example", QType: 1},
		{At: now, ClientID: "c1", Name: "big.example", QType: 1},
		{At: now, ClientID: "c1", Name: "big.example", QType: 1},
		{At: now, ClientID: "c1", Name: "mid.example", QType: 1},
		{At: now, ClientID: "c1", Name: "mid.example", QType: 1},
		{At: now, ClientID: "c1", Name: "small.example", QType: 1},
	}
	if _, err := store.RecordQueries(ctx, rows); err != nil {
		t.Fatalf("record: %v", err)
	}
	got, truncated, err := store.QuerySamples(ctx, now.Add(-time.Hour), 2)
	if err != nil {
		t.Fatalf("samples: %v", err)
	}
	if !truncated {
		t.Fatal("truncated = false for a window that overflowed the bound")
	}
	if len(got) != 2 {
		t.Fatalf("returned %d groups, want the bound's 2", len(got))
	}
	if got[0].Name != "big.example" || got[0].Hits != 3 {
		t.Fatalf("largest group = %+v, want big.example with 3 queries", got[0])
	}
	if got[1].Name != "mid.example" || got[1].Hits != 2 {
		t.Fatalf("second group = %+v, want mid.example with 2 queries", got[1])
	}
}

// TestQuerySamplesNormalisesTheLimit: a zero or negative limit reads as the paging floor
// (50), and a limit that would overflow the probe row is clamped to the storage ceiling
// rather than wrapping negative — a negative LIMIT in SQLite means "no limit", which would
// turn a windowed read into the whole table.
func TestQuerySamplesNormalisesTheLimit(t *testing.T) {
	store := openSampleStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	rows := make([]storage.QueryRow, 0, 60)
	for i := 0; i < 60; i++ {
		rows = append(rows, storage.QueryRow{
			At: now, ClientID: "c1", Name: fmt.Sprintf("n%d.example", i), QType: 1,
		})
	}
	if _, err := store.RecordQueries(ctx, rows); err != nil {
		t.Fatalf("record: %v", err)
	}
	got, truncated, err := store.QuerySamples(ctx, now.Add(-time.Hour), 0)
	if err != nil {
		t.Fatalf("samples with limit 0: %v", err)
	}
	if len(got) != 50 || !truncated {
		t.Fatalf("limit 0 returned %d groups (truncated=%v), want the floor's 50 (truncated=true)", len(got), truncated)
	}
	// math.MaxInt would overflow limit+1; the ceiling must take it before that.
	got, truncated, err = store.QuerySamples(ctx, now.Add(-time.Hour), math.MaxInt)
	if err != nil {
		t.Fatalf("samples with limit MaxInt: %v", err)
	}
	if len(got) != 60 || truncated {
		t.Fatalf("limit MaxInt returned %d groups (truncated=%v), want all 60 (truncated=false)", len(got), truncated)
	}
}

// TestQuerySamplesStaysInsideTheWindow: the bound since is a wall, not a hint — rows older
// than it are not sampled, so the preview's window is the window it asked for.
func TestQuerySamplesStaysInsideTheWindow(t *testing.T) {
	store := openSampleStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	rows := []storage.QueryRow{
		{At: now.Add(-2 * time.Hour), ClientID: "c1", Name: "stale.example", QType: 1},
		{At: now, ClientID: "c1", Name: "fresh.example", QType: 1},
	}
	if _, err := store.RecordQueries(ctx, rows); err != nil {
		t.Fatalf("record: %v", err)
	}
	got, _, err := store.QuerySamples(ctx, now.Add(-time.Hour), 50)
	if err != nil {
		t.Fatalf("samples: %v", err)
	}
	if len(got) != 1 || got[0].Name != "fresh.example" {
		t.Fatalf("window = %+v, want only fresh.example", got)
	}
}
