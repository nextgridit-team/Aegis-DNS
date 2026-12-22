package storage

// Detection's reads and writes of the query log, pinned to the contract the detector
// runtime's pass depends on: the cursor starts at zero, advances durably, and reads
// return rows in id order with the bounds the pass sets — nothing re-ordered by
// insertion quirks, nothing beyond the caller's limit, and no replay row past the
// cursor.

import (
	"context"
	"testing"
	"time"
)

func openDetectionStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return store
}

// seedDetectionQueries records n queries, one per second, beginning at start, and
// returns their recorded rows so callers can read the ids the database assigned.
func seedDetectionQueries(t *testing.T, s *Store, start time.Time, n int) []QueryRow {
	t.Helper()
	rows := make([]QueryRow, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, QueryRow{
			At:       start.Add(time.Duration(i) * time.Second),
			ClientID: "c1",
			Name:     "q.example.com",
			QType:    1,
			Action:   "allow",
		})
	}
	written, err := s.RecordQueries(context.Background(), rows)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if written != n {
		t.Fatalf("recorded %d rows, want %d", written, n)
	}
	all, err := s.RowsAfterID(context.Background(), 0, n)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	return all
}

func TestDetectionCursorStartsAtZeroAndAdvances(t *testing.T) {
	s := openDetectionStore(t)
	ctx := context.Background()
	got, err := s.DetectionCursor(ctx)
	if err != nil {
		t.Fatalf("fresh cursor: %v", err)
	}
	if got != 0 {
		t.Fatalf("fresh cursor = %d, want 0: no pass has committed, so the first pass must read from the first row", got)
	}
	if err := s.AdvanceDetectionCursor(ctx, 42); err != nil {
		t.Fatalf("advance: %v", err)
	}
	got, err = s.DetectionCursor(ctx)
	if err != nil {
		t.Fatalf("cursor after advance: %v", err)
	}
	if got != 42 {
		t.Fatalf("cursor after advance = %d, want 42", got)
	}
	// A later pass advances forward again.
	if err := s.AdvanceDetectionCursor(ctx, 90); err != nil {
		t.Fatalf("advance again: %v", err)
	}
	got, err = s.DetectionCursor(ctx)
	if err != nil {
		t.Fatalf("cursor read: %v", err)
	}
	if got != 90 {
		t.Fatalf("cursor after second advance = %d, want 90", got)
	}
}

func TestAdvanceDetectionCursorRejectsNegativeIDs(t *testing.T) {
	s := openDetectionStore(t)
	if err := s.AdvanceDetectionCursor(context.Background(), -1); err == nil {
		t.Fatal("advancing to a negative row id must fail: the cursor only ever moves past real rows")
	}
}

func TestRowsAfterIDReturnsIDOrderAndHonoursLimit(t *testing.T) {
	s := openDetectionStore(t)
	ctx := context.Background()
	all := seedDetectionQueries(t, s, time.Now().UTC(), 5)
	if len(all) != 5 {
		t.Fatalf("seeded %d rows, want 5", len(all))
	}
	got, err := s.RowsAfterID(ctx, 0, 10)
	if err != nil {
		t.Fatalf("rows after 0: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("rows after 0 = %d, want 5", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i].ID <= got[i-1].ID {
			t.Fatalf("rows not in id order at %d: %d then %d — a detector's state depends on the drain's write order", i, got[i-1].ID, got[i].ID)
		}
	}
	// Rows past the cursor only.
	after := all[2].ID
	got, err = s.RowsAfterID(ctx, after, 10)
	if err != nil {
		t.Fatalf("rows after %d: %v", after, err)
	}
	if len(got) != 2 {
		t.Fatalf("rows after %d = %d, want 2", after, len(got))
	}
	for _, row := range got {
		if row.ID <= after {
			t.Fatalf("row %d is not past cursor %d", row.ID, after)
		}
	}
	// The caller's limit is the bound.
	got, err = s.RowsAfterID(ctx, 0, 2)
	if err != nil {
		t.Fatalf("limited read: %v", err)
	}
	if len(got) != 2 || got[0].ID != all[0].ID || got[1].ID != all[1].ID {
		t.Fatalf("limited read returned the wrong rows: %+v", got)
	}
	// A non-positive limit reads nothing rather than everything.
	got, err = s.RowsAfterID(ctx, 0, 0)
	if err != nil {
		t.Fatalf("zero limit: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("zero limit returned %d rows, want none", len(got))
	}
}

func TestRowsAtOrBehindReturnsNewestRowsWithinWindowAscending(t *testing.T) {
	s := openDetectionStore(t)
	ctx := context.Background()
	start := time.Now().UTC().Add(-time.Hour)
	all := seedDetectionQueries(t, s, start, 10)
	before := all[9].ID

	// The whole replayable range, newest-first bound by the cursor: all ten rows,
	// ascending.
	got, err := s.RowsAtOrBehind(ctx, before, start, 10)
	if err != nil {
		t.Fatalf("rows at or behind: %v", err)
	}
	if len(got) != 10 {
		t.Fatalf("got %d rows, want 10", len(got))
	}

	// A row budget of 3 keeps the three rows closest to the cursor, not the three
	// oldest in the window.
	got, err = s.RowsAtOrBehind(ctx, before, start, 3)
	if err != nil {
		t.Fatalf("budgeted read: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("budgeted read = %d rows, want 3", len(got))
	}
	want := []int64{all[7].ID, all[8].ID, all[9].ID}
	for i, row := range got {
		if row.ID != want[i] {
			t.Fatalf("budgeted read row %d = id %d, want %d: the replay must feed the rows nearest the cursor", i, row.ID, want[i])
		}
	}

	// The since bound drops rows older than the horizon.
	horizon := start.Add(5 * time.Second)
	got, err = s.RowsAtOrBehind(ctx, before, horizon, 10)
	if err != nil {
		t.Fatalf("windowed read: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("windowed read = %d rows, want 5", len(got))
	}
	for _, row := range got {
		if row.At.Before(horizon) {
			t.Fatalf("row at %s is older than the horizon %s", row.At, horizon)
		}
		if row.ID > before {
			t.Fatalf("row %d is past the cursor %d: the replay must never feed a row the pass will process", row.ID, before)
		}
	}
}

func TestRetentionPrunesAcceptsFindingsTarget(t *testing.T) {
	s := openDetectionStore(t)
	ctx := context.Background()
	// The migration rebuilt the target check to accept findings, so the sweep can
	// record a prune of that table beside the other two when it starts sweeping it.
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO retention_prunes (target, cutoff, pruned_at, outcome)
		VALUES ('findings', '2026-01-01T00:00:00Z', '2026-01-01T00:05:00Z', 'pruned')`)
	if err != nil {
		t.Fatalf("inserting a findings prune: %v — the retention target check must accept the findings table", err)
	}
	// The two shipped targets still record.
	for _, target := range []string{TargetQueryLog, TargetAuditLog} {
		_, err := s.db.ExecContext(ctx, `
			INSERT INTO retention_prunes (target, cutoff, pruned_at, outcome)
			VALUES (?, '2026-01-01T00:00:00Z', '2026-01-01T00:05:00Z', 'pruned')`, target)
		if err != nil {
			t.Fatalf("inserting a %s prune after the rebuild: %v", target, err)
		}
	}
	// Anything else is still rejected.
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO retention_prunes (target, cutoff, pruned_at, outcome)
		VALUES ('bogus', '2026-01-01T00:00:00Z', '2026-01-01T00:05:00Z', 'pruned')`)
	if err == nil {
		t.Fatal("inserting an unknown target must fail: the check still enumerates its targets")
	}
	// Rows recorded before the rebuild survive it.
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM retention_prunes`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 3 {
		t.Fatalf("retention_prunes holds %d rows after the rebuild, want 3: the rebuild must carry history over", n)
	}
}
