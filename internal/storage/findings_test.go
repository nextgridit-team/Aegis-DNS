package storage

// Tests for the findings store: the listing order and filters the route table names, the
// lifecycle the design allows, and the two facts a read must compute rather than trust a
// stamp for - evidence_rows_retained against the oldest query row, and the closed finding's
// immutability. Findings use synthetic clients and names only.

import (
	"context"
	"errors"
	"testing"
	"time"
)

// mustFinding stores one valid finding with the caller's overrides applied to a complete
// base, so each test names only the fields it cares about.
func mustFinding(t *testing.T, s *Store, id string, mutate func(*FindingRow)) FindingRow {
	t.Helper()
	r := FindingRow{
		ID: id, Detector: "tunnel.label_shape", DetectorVersion: "1",
		ClientID: "client-a", ClientTag: "tag-a", Domain: "tunnelled.synthetic.test",
		WindowSeconds: 300,
		FirstSeen:     time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC),
		LastSeen:      time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		Occurrences:   1, Severity: "high", Confidence: "medium", Status: FindingOpen,
		Evidence: []FindingEvidence{{Metric: "label_entropy", Value: 3.9, Threshold: 3.5, Comparator: ">"}},
		Coverage: "complete",
		OpenedAt: time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC),
	}
	if mutate != nil {
		mutate(&r)
	}
	out, err := s.CreateFinding(context.Background(), r)
	if err != nil {
		t.Fatalf("CreateFinding %s: %v", id, err)
	}
	return out
}

func TestFindingsListNewestFirstWithFiltersAndCursor(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	mustFinding(t, s, "det_1", func(r *FindingRow) {
		r.LastSeen = base.Add(-1 * time.Hour)
	})
	mustFinding(t, s, "det_2", func(r *FindingRow) {
		r.LastSeen = base
		r.Status = FindingAcknowledged
		r.Detector = "dga.nxdomain_run"
		r.Domain = ""
		r.Severity = "low"
	})
	mustFinding(t, s, "det_3", func(r *FindingRow) {
		r.LastSeen = base.Add(-30 * time.Minute)
		r.ClientID = "client-b"
		r.Domain = "beaconed.synthetic.test"
	})

	// Newest behaviour first, and the keyset tie-break is id when last_seen collides: the
	// order is a total order, so pages cannot interleave.
	rows, err := s.ListFindings(ctx, FindingFilter{})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(rows))
	}
	if rows[0].ID != "det_2" || rows[1].ID != "det_3" || rows[2].ID != "det_1" {
		t.Fatalf("order = %s,%s,%s; want det_2,det_3,det_1 (last_seen desc)", rows[0].ID, rows[1].ID, rows[2].ID)
	}

	// Each equality filter narrows on its own column, including the two this issue adds on
	// top of the design's route-table set.
	for name, f := range map[string]FindingFilter{
		"status":   {Status: FindingAcknowledged},
		"detector": {Detector: "dga.nxdomain_run"},
		"client":   {ClientID: "client-b"},
		"domain":   {Domain: "tunnelled.synthetic.test"},
		"severity": {Severity: "low"},
	} {
		rows, err := s.ListFindings(ctx, f)
		if err != nil {
			t.Fatalf("ListFindings %s: %v", name, err)
		}
		if len(rows) != 1 {
			t.Fatalf("filter %s returned %d rows, want 1", name, len(rows))
		}
	}

	// since/until bound the behaviour window by last_seen: [since, until).
	rows, err = s.ListFindings(ctx, FindingFilter{
		Since: base.Add(-45 * time.Minute), Until: base.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("ListFindings window: %v", err)
	}
	if len(rows) != 2 || rows[0].ID != "det_2" || rows[1].ID != "det_3" {
		t.Fatalf("windowed rows = %v, want det_2 and det_3", rows)
	}

	// The cursor pages: page one holds the newest row, the cursor is its keyset position, and
	// page two starts below it without skipping or repeating.
	page1, err := s.ListFindings(ctx, FindingFilter{Limit: 1})
	if err != nil || len(page1) != 1 {
		t.Fatalf("page 1 = %v (%v)", page1, err)
	}
	if page1[0].ID != "det_2" {
		t.Fatalf("page 1 first = %s, want det_2", page1[0].ID)
	}
	cur := FindingCursor(page1[0])
	page2, err := s.ListFindings(ctx, FindingFilter{Cursor: cur, Limit: 1})
	if err != nil || len(page2) != 1 {
		t.Fatalf("page 2 = %v (%v)", page2, err)
	}
	if page2[0].ID != "det_3" {
		t.Fatalf("page 2 first = %s, want det_3; the cursor did not advance the keyset", page2[0].ID)
	}

	// GetFinding returns the same row a listing showed, and names the missing id.
	got, err := s.GetFinding(ctx, "det_3")
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if got.ClientID != "client-b" || len(got.Evidence) != 1 || got.Evidence[0].Metric != "label_entropy" {
		t.Fatalf("GetFinding decoded row = %+v", got)
	}
	if _, err := s.GetFinding(ctx, "det_nope"); !errors.Is(err, ErrNoFinding) {
		t.Fatalf("GetFinding missing = %v, want ErrNoFinding", err)
	}
}

func TestFindingStatusChangesFollowTheLifecycle(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	closedAt := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)

	mustFinding(t, s, "det_a", nil)
	got, err := s.SetFindingStatus(ctx, "det_a", FindingAcknowledged, closedAt)
	if err != nil {
		t.Fatalf("acknowledge: %v", err)
	}
	if got.Status != FindingAcknowledged || got.ClosedAt != nil {
		t.Fatalf("acknowledged row = %s/%v; acknowledging stamps no close", got.Status, got.ClosedAt)
	}
	// Acknowledging twice is the same state, not an error: the caller asked for the state it
	// already has, and the answer is the row as it stands.
	if _, err := s.SetFindingStatus(ctx, "det_a", FindingAcknowledged, closedAt); err != nil {
		t.Fatalf("re-acknowledge: %v", err)
	}
	got, err = s.SetFindingStatus(ctx, "det_a", FindingClosed, closedAt)
	if err != nil {
		t.Fatalf("close: %v", err)
	}
	if got.Status != FindingClosed || got.ClosedAt == nil || !got.ClosedAt.Equal(closedAt) || got.CloseReason != CloseReasonOperator {
		t.Fatalf("closed row = %s/%v/%s; want closed at the stamp with the operator reason",
			got.Status, got.ClosedAt, got.CloseReason)
	}
	// A closed finding is immutable history: both directions refuse it, and an open finding
	// may close without acknowledging first, because the design's lifecycle allows it.
	if _, err := s.SetFindingStatus(ctx, "det_a", FindingAcknowledged, closedAt); !errors.Is(err, ErrFindingClosed) {
		t.Fatalf("acknowledge a closed finding = %v, want ErrFindingClosed", err)
	}
	if _, err := s.SetFindingStatus(ctx, "det_a", FindingClosed, closedAt); !errors.Is(err, ErrFindingClosed) {
		t.Fatalf("re-close a closed finding = %v, want ErrFindingClosed", err)
	}

	mustFinding(t, s, "det_b", nil)
	got, err = s.SetFindingStatus(ctx, "det_b", FindingClosed, closedAt)
	if err != nil {
		t.Fatalf("close from open: %v", err)
	}
	if got.Status != FindingClosed || got.CloseReason != CloseReasonOperator {
		t.Fatalf("direct close = %s/%s", got.Status, got.CloseReason)
	}

	// A status nobody may set is refused here as well, not just by the service layer.
	if _, err := s.SetFindingStatus(ctx, "det_b", "reopened", closedAt); err == nil {
		t.Fatal("an unknown status was accepted")
	}
	if _, err := s.SetFindingStatus(ctx, "det_nope", FindingClosed, closedAt); !errors.Is(err, ErrNoFinding) {
		t.Fatalf("status of a missing finding = %v, want ErrNoFinding", err)
	}
}

// TestFindingEvidenceRowsRetained proves the computed column rather than trusting its
// description: retained is true while the query log holds a row at or after the finding's
// last observation, and flips false once the oldest retained row predates the window - which
// is exactly what a query-log prune does to a finding that predates the cutoff.
func TestFindingEvidenceRowsRetained(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for _, q := range []struct {
		id    string
		delta time.Duration
	}{
		{"det_fresh", 0}, {"det_old", -48 * time.Hour},
	} {
		r := mustFinding(t, s, q.id, func(r *FindingRow) {
			r.LastSeen = at.Add(q.delta)
			r.FirstSeen = at.Add(q.delta - time.Hour)
			r.OpenedAt = at.Add(q.delta - time.Hour)
		})
		if r.EvidenceRowsRetained {
			t.Fatalf("%s: evidence_rows_retained is true over an empty query log; an empty log holds no window", q.id)
		}
	}
	// One query row older than det_old's window and one inside det_fresh's: both findings
	// still have rows at or after their last observation, because the oldest row predates
	// both windows.
	if _, err := s.RecordQuery(ctx, QueryRow{At: at.Add(-96 * time.Hour), ClientID: "client-a", Name: "a.synthetic.test"}); err != nil {
		t.Fatalf("record query: %v", err)
	}
	if _, err := s.RecordQuery(ctx, QueryRow{At: at.Add(-30 * time.Minute), ClientID: "client-a", Name: "b.synthetic.test"}); err != nil {
		t.Fatalf("record query: %v", err)
	}
	for _, id := range []string{"det_fresh", "det_old"} {
		got, err := s.GetFinding(ctx, id)
		if err != nil {
			t.Fatalf("GetFinding %s: %v", id, err)
		}
		if !got.EvidenceRowsRetained {
			t.Fatalf("%s: evidence_rows_retained is false while the log holds the window", id)
		}
	}

	// Prune everything older than 24h: the old row goes, the 30-minute-old row stays, and
	// det_old - whose last observation predates it - now says so.
	if _, err := s.PruneQueries(ctx, at.Add(-24*time.Hour), 100); err != nil {
		t.Fatalf("PruneQueries: %v", err)
	}
	got, err := s.GetFinding(ctx, "det_old")
	if err != nil {
		t.Fatalf("GetFinding det_old: %v", err)
	}
	if got.EvidenceRowsRetained {
		t.Fatal("evidence_rows_retained is still true after the window's rows were pruned")
	}
	got, err = s.GetFinding(ctx, "det_fresh")
	if err != nil {
		t.Fatalf("GetFinding det_fresh: %v", err)
	}
	if !got.EvidenceRowsRetained {
		t.Fatal("evidence_rows_retained is false while a row covers the window")
	}
}

// TestPruneFindingsKeepsLiveFindings is the retention criterion the design singles out: the
// prune key is closed_at, and open and acknowledged findings are never due, however old they
// are. A closed finding is pruned oldest close first, one bounded batch at a time.
func TestPruneFindingsKeepsLiveFindings(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	oldClose := at.Add(-90 * 24 * time.Hour)
	newClose := at.Add(-time.Hour)
	closed := func(r *FindingRow, at time.Time) {
		r.Status = FindingClosed
		r.ClosedAt = &at
		r.CloseReason = CloseReasonQuiet
	}
	mustFinding(t, s, "det_live_open", func(r *FindingRow) {
		r.LastSeen = oldClose
	})
	mustFinding(t, s, "det_live_ack", func(r *FindingRow) {
		r.LastSeen = oldClose
		r.Status = FindingAcknowledged
	})
	mustFinding(t, s, "det_closed_old", func(r *FindingRow) { closed(r, oldClose) })
	mustFinding(t, s, "det_closed_new", func(r *FindingRow) { closed(r, newClose) })

	res, err := s.PruneFindings(ctx, at.Add(-30*24*time.Hour), 10)
	if err != nil {
		t.Fatalf("PruneFindings: %v", err)
	}
	if res.Deletions != 1 {
		t.Fatalf("deletions = %d, want 1 (the one closed finding past the cutoff)", res.Deletions)
	}
	if res.OldestRetained == nil || !res.OldestRetained.Equal(newClose) {
		t.Fatalf("oldest retained = %v, want the recent close", res.OldestRetained)
	}
	if res.More {
		t.Fatal("more = true for a pass that emptied its batch with one row")
	}
	for _, id := range []string{"det_live_open", "det_live_ack", "det_closed_new"} {
		if _, err := s.GetFinding(ctx, id); err != nil {
			t.Fatalf("live finding %s did not survive the prune: %v", id, err)
		}
	}
	if _, err := s.GetFinding(ctx, "det_closed_old"); !errors.Is(err, ErrNoFinding) {
		t.Fatalf("the due closed finding survived: %v", err)
	}

	// The pass is recorded like the other two tables, with the findings target the widened
	// check now accepts.
	state, err := s.RetentionState(ctx)
	if err != nil {
		t.Fatalf("RetentionState: %v", err)
	}
	if state.FindingsOldest == nil || !state.FindingsOldest.Equal(newClose) {
		t.Fatalf("findings oldest = %v, want the retained close boundary", state.FindingsOldest)
	}
	found := false
	for _, p := range state.Last {
		if p.Target == TargetFindings && p.Deletions == 1 && p.Outcome == "pruned" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no findings row in the last-pass record: %+v", state.Last)
	}
}

// TestFindingCreationGuards pins the schema's guards by driving them: a duplicate id is
// refused by the primary key, and a finding with no passes behind it is refused by the
// occurrences check. These are the constraints the migration wrote, read back through the
// store's own writes.
func TestFindingCreationGuards(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	mustFinding(t, s, "det_dup", nil)
	if _, err := s.CreateFinding(ctx, FindingRow{
		ID: "det_dup", Detector: "tunnel.label_shape", DetectorVersion: "1",
		WindowSeconds: 300, FirstSeen: time.Now(), LastSeen: time.Now(),
		Occurrences: 1, Severity: "low", Confidence: "low", Status: FindingOpen,
		Coverage: "complete", OpenedAt: time.Now(),
	}); err == nil {
		t.Fatal("a duplicate finding id was accepted")
	}
	if _, err := s.CreateFinding(ctx, FindingRow{
		ID: "det_zero", Detector: "tunnel.label_shape", DetectorVersion: "1",
		WindowSeconds: 300, FirstSeen: time.Now(), LastSeen: time.Now(),
		Occurrences: 0, Severity: "low", Confidence: "low", Status: FindingOpen,
		Coverage: "complete", OpenedAt: time.Now(),
	}); err == nil {
		t.Fatal("a finding with zero occurrences was accepted; a finding exists because a pass raised it")
	}
}
