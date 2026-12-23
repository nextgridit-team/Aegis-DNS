package storage

import (
	"context"
	"reflect"
	"testing"
	"time"
)

var passAt = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// proposal is one finding a pass raises, before the store has decided whether it is new.
func proposal(id string, mutate func(*FindingRow)) FindingRow {
	r := FindingRow{
		ID: id, Detector: "tunnel.label_shape", DetectorVersion: "1", ClientID: "client-a",
		ClientTag: "tag-a", Domain: "tunnelled.synthetic.test", WindowSeconds: 300,
		FirstSeen: passAt.Add(-time.Hour), LastSeen: passAt, Severity: "medium", Confidence: "medium",
		Coverage: CoverageComplete,
		Evidence: []FindingEvidence{{Metric: "distinct_labels", Value: 16, Threshold: 16, Comparator: ">=", Examples: []string{"q7zk", "x9wv"}}},
	}
	if mutate != nil {
		mutate(&r)
	}
	return r
}

func commitPass(t *testing.T, s *Store, p FindingPass) FindingPassResult {
	t.Helper()
	if p.At.IsZero() {
		p.At = passAt
	}
	res, err := s.CommitFindingPass(context.Background(), p)
	if err != nil {
		t.Fatalf("CommitFindingPass: %v", err)
	}
	return res
}

func allFindings(t *testing.T, s *Store) []FindingRow {
	t.Helper()
	rows, err := s.ListFindings(context.Background(), FindingFilter{Limit: 100})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	return rows
}

func TestAMergeKeepsTheWorstAndTheLatest(t *testing.T) {
	s, _ := testStore(t)
	commitPass(t, s, FindingPass{Cursor: 1, Raised: []FindingRow{proposal("det_1", nil)}})
	if got := allFindings(t, s); len(got) != 1 || !reflect.DeepEqual(got[0].Evidence, proposal("", nil).Evidence) {
		t.Fatalf("stored %+v, want every evidence field, examples included", got)
	}
	if _, err := s.SetFindingStatus(context.Background(), "det_1", FindingAcknowledged, passAt); err != nil {
		t.Fatal(err)
	}
	latest := []FindingEvidence{{Metric: "distinct_labels", Value: 20, Threshold: 16, Comparator: ">="}}
	commitPass(t, s, FindingPass{Cursor: 2, At: passAt.Add(time.Hour), Raised: []FindingRow{proposal("det_2", func(r *FindingRow) {
		r.DetectorVersion, r.ClientTag, r.WindowSeconds = "2", "tag-b", 600
		r.FirstSeen, r.LastSeen = passAt, passAt.Add(time.Hour)
		r.Severity, r.Confidence, r.Coverage, r.Evidence = "low", "low", CoveragePartial, latest
	})}})
	got := allFindings(t, s)
	if len(got) != 1 {
		t.Fatalf("%d findings, want the repeat merged", len(got))
	}
	want := proposal("det_1", func(r *FindingRow) {
		r.DetectorVersion, r.ClientTag, r.WindowSeconds = "2", "tag-b", 600
		r.LastSeen, r.Occurrences, r.Status, r.OpenedAt = passAt.Add(time.Hour), 2, FindingAcknowledged, passAt
		r.Confidence, r.Coverage, r.Evidence = "low", CoveragePartial, latest
	})
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("merged into\n%+v, want\n%+v", got[0], want)
	}
	// An older observation widens the span backwards and never moves last_seen back.
	commitPass(t, s, FindingPass{Cursor: 3, Raised: []FindingRow{proposal("det_3", func(r *FindingRow) {
		r.FirstSeen, r.LastSeen, r.Severity = passAt.Add(-5*time.Hour), passAt.Add(-4*time.Hour), "high"
	})}})
	if f := allFindings(t, s)[0]; !f.FirstSeen.Equal(passAt.Add(-5*time.Hour)) || !f.LastSeen.Equal(passAt.Add(time.Hour)) || f.Severity != "high" {
		t.Errorf("finding %+v, want the wider span and the higher severity", f)
	}
}

func TestEachPartOfTheKeySeparatesFindings(t *testing.T) {
	s, _ := testStore(t)
	commitPass(t, s, FindingPass{Cursor: 1, Raised: []FindingRow{
		proposal("det_1", nil),
		proposal("det_2", func(r *FindingRow) { r.Detector = "dga.nxdomain_run" }),
		proposal("det_3", func(r *FindingRow) { r.ClientID = "client-b" }),
		proposal("det_4", func(r *FindingRow) { r.Domain = "" }),
	}})
	if got := allFindings(t, s); len(got) != 4 {
		t.Fatalf("%d findings, want 4", len(got))
	}
}

func TestAClosedFindingIsNotMergedInto(t *testing.T) {
	s, _ := testStore(t)
	commitPass(t, s, FindingPass{Cursor: 1, Raised: []FindingRow{proposal("det_1", nil)}})
	if _, err := s.SetFindingStatus(context.Background(), "det_1", FindingClosed, passAt); err != nil {
		t.Fatal(err)
	}
	commitPass(t, s, FindingPass{Cursor: 2, Raised: []FindingRow{proposal("det_2", nil)}})
	open, err := s.ListFindings(context.Background(), FindingFilter{Status: FindingOpen})
	if err != nil || len(open) != 1 || open[0].ID != "det_2" || open[0].Occurrences != 1 {
		t.Fatalf("open findings %+v (%v), want a new one", open, err)
	}
}

// TestAFailedPassWritesNothing covers all three writes: an earlier finding that would have closed,
// one that would have opened, and the position.
func TestAFailedPassWritesNothing(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	commitPass(t, s, FindingPass{Cursor: 1, Raised: []FindingRow{proposal("det_1", nil)}})
	before := allFindings(t, s)
	_, err := s.CommitFindingPass(ctx, FindingPass{
		Cursor: 2, At: passAt, QuietBefore: passAt.Add(time.Hour),
		Raised: []FindingRow{
			proposal("det_2", func(r *FindingRow) { r.ClientID = "client-b" }),
			proposal("det_3", func(r *FindingRow) { r.ClientID, r.Severity = "client-c", "urgent" }),
		},
	})
	if err == nil {
		t.Fatal("a finding the schema refuses was committed")
	}
	if got := allFindings(t, s); !reflect.DeepEqual(got, before) {
		t.Errorf("the failed pass left %+v, want %+v", got, before)
	}
	if at, err := s.DetectionCursor(ctx); err != nil || at != 1 {
		t.Errorf("the failed pass left the position at %d (%v), want 1", at, err)
	}
}

func TestACommittedPassIsNotAppliedAgain(t *testing.T) {
	s, _ := testStore(t)
	p := FindingPass{Cursor: 5, Raised: []FindingRow{proposal("det_1", nil)}}
	commitPass(t, s, p)
	commitPass(t, s, p)
	if got := allFindings(t, s); len(got) != 1 || got[0].Occurrences != 1 {
		t.Fatalf("the same pass twice left %+v, want one finding seen once", got)
	}
}

// TestAPassReportsWhatItChanged pins the result a caller announces: a pass that opens,
// merges and closes reports each of those, and a pass the store had already applied — the
// commit whose answer was lost — reports nothing, so no caller announces a change twice.
func TestAPassReportsWhatItChanged(t *testing.T) {
	s, _ := testStore(t)
	opened := commitPass(t, s, FindingPass{Cursor: 1, Raised: []FindingRow{proposal("det_1", nil)}})
	if len(opened.Opened) != 1 || opened.Opened[0].ID != "det_1" || opened.Opened[0].Occurrences != 1 {
		t.Fatalf("first pass opened %+v, want det_1 with one occurrence", opened.Opened)
	}
	if len(opened.Updated) != 0 || len(opened.Closed) != 0 {
		t.Fatalf("first pass also reported updates %+v and closes %+v", opened.Updated, opened.Closed)
	}
	merged := commitPass(t, s, FindingPass{Cursor: 2, At: passAt.Add(time.Hour), Raised: []FindingRow{
		proposal("det_2", func(r *FindingRow) { r.Severity, r.LastSeen = "high", passAt.Add(time.Hour) }),
	}})
	if len(merged.Updated) != 1 || merged.Updated[0].ID != "det_1" || merged.Updated[0].Occurrences != 2 ||
		merged.Updated[0].Severity != "high" || !merged.Updated[0].LastSeen.Equal(passAt.Add(time.Hour)) {
		t.Fatalf("second pass merged into %+v, want det_1 at two occurrences, high, span grown", merged.Updated)
	}
	if len(merged.Opened) != 0 || len(merged.Closed) != 0 {
		t.Fatalf("second pass also reported openings %+v and closes %+v", merged.Opened, merged.Closed)
	}
	quiet := commitPass(t, s, FindingPass{Cursor: 3, At: passAt.Add(48 * time.Hour),
		QuietBefore: passAt.Add(40 * time.Hour)})
	if len(quiet.Closed) != 1 || quiet.Closed[0] != "det_1" {
		t.Fatalf("the quiet pass closed %+v, want det_1", quiet.Closed)
	}
	replay, err := s.CommitFindingPass(context.Background(), FindingPass{
		Cursor: 3, At: passAt.Add(49 * time.Hour), Raised: []FindingRow{proposal("det_9", nil)}})
	if err != nil {
		t.Fatalf("replaying the committed position: %v", err)
	}
	if len(replay.Opened) != 0 || len(replay.Updated) != 0 || len(replay.Closed) != 0 {
		t.Fatalf("a pass behind the stored position reported %+v, want nothing", replay)
	}
}

func TestARepeatAMarkSuppressesReportsNothing(t *testing.T) {
	s, _ := testStore(t)
	opened := commitPass(t, s, FindingPass{Cursor: 1, Raised: []FindingRow{proposal("det_1", nil)}})
	if len(opened.Opened) != 1 || opened.Opened[0].ID != "det_1" {
		t.Fatalf("first pass opened %+v, want det_1", opened.Opened)
	}
	mark(t, s, "exp_1", "det_1")
	later := passAt.Add(2 * time.Hour)
	suppressed := commitPass(t, s, FindingPass{Cursor: 2, At: later, Raised: []FindingRow{
		proposal("det_2", func(r *FindingRow) { r.LastSeen = later }),
	}})
	if len(suppressed.Opened) != 0 || len(suppressed.Updated) != 0 || len(suppressed.Closed) != 0 {
		t.Fatalf("a pass a mark suppressed reported %+v, want nothing to announce", suppressed)
	}
}
