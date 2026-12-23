package storage

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// mark marks a finding for a day from passAt.
func mark(t *testing.T, s *Store, id, finding string) FindingMark {
	t.Helper()
	m, _, err := s.MarkFindingExpected(context.Background(), FindingMark{
		ID: id, FindingID: finding, Note: "the building's heating controller",
		MarkedAt: passAt, ExpiresAt: passAt.Add(24 * time.Hour)})
	if err != nil {
		t.Fatalf("MarkFindingExpected: %v", err)
	}
	return m
}

func marksAt(t *testing.T, s *Store, at time.Time) []FindingMark {
	t.Helper()
	got, err := s.ListFindingMarks(context.Background(), at, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// raise commits one pass with one proposal and returns how many findings are live after it.
func raise(t *testing.T, s *Store, cursor int64, at time.Time, r FindingRow) (live int) {
	t.Helper()
	r.ID, r.LastSeen = fmt.Sprintf("det_%d", cursor), at
	commitPass(t, s, FindingPass{Cursor: cursor, At: at, Raised: []FindingRow{r}})
	for _, f := range allFindings(t, s) {
		if f.Status != FindingClosed {
			live++
		}
	}
	return live
}

func TestAMarkedFindingEndsAndItsRepeatsAreCounted(t *testing.T) {
	s, _ := testStore(t)
	raise(t, s, 1, passAt, proposal("", nil))
	m := mark(t, s, "exp_1", "det_1")
	if m.Detector != "tunnel.label_shape" || m.ClientID != "client-a" || m.ClientTag != "tag-a" ||
		m.Domain != "tunnelled.synthetic.test" || m.Severity != "medium" || m.FindingID != "det_1" || m.Repeats != 0 || m.LastRepeatAt != nil {
		t.Fatalf("mark %+v, want the finding's key and severity", m)
	}
	if f := allFindings(t, s); f[0].Status != FindingClosed || f[0].CloseReason != CloseReasonOperator {
		t.Fatalf("the marked finding is %+v, want it closed by an operator", f[0])
	}
	later := passAt.Add(2 * time.Hour)
	for i, at := range []time.Time{later, passAt.Add(time.Hour)} {
		if live := raise(t, s, int64(2+i), at, proposal("", nil)); live != 0 {
			t.Fatalf("a repeat opened %d findings", live)
		}
	}
	got := marksAt(t, s, passAt)
	if len(got) != 1 || got[0].Repeats != 2 || got[0].LastRepeatAt == nil || !got[0].LastRepeatAt.Equal(later) {
		t.Fatalf("marks %+v, want two repeats, the latest at %s", got, later)
	}
}

func TestWhatAMarkDoesNotCover(t *testing.T) {
	for name, tc := range map[string]struct {
		after  time.Duration
		change func(*FindingRow)
	}{
		"another client":    {time.Hour, func(r *FindingRow) { r.ClientID = "client-b" }},
		"another domain":    {time.Hour, func(r *FindingRow) { r.Domain = "other.synthetic.test" }},
		"no domain":         {time.Hour, func(r *FindingRow) { r.Domain = "" }},
		"another detector":  {time.Hour, func(r *FindingRow) { r.Detector = "beacon.fixed_interval" }},
		"a higher severity": {time.Hour, func(r *FindingRow) { r.Severity = "high" }},
		"after it expired":  {24 * time.Hour, func(*FindingRow) {}},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := testStore(t)
			raise(t, s, 1, passAt, proposal("", nil))
			mark(t, s, "exp_1", "det_1")
			if live := raise(t, s, 2, passAt.Add(tc.after), proposal("", tc.change)); live != 1 {
				t.Errorf("%d live findings, want one", live)
			}
			if got := marksAt(t, s, passAt); got[0].Repeats != 0 {
				t.Errorf("counted %d repeats", got[0].Repeats)
			}
		})
	}
}

// TestAFindingAboveItsMarkStaysWhole pins that once a higher severity opened a finding, what
// follows belongs to it, whatever its severity.
func TestAFindingAboveItsMarkStaysWhole(t *testing.T) {
	s, _ := testStore(t)
	raise(t, s, 1, passAt, proposal("", nil))
	mark(t, s, "exp_1", "det_1")
	raise(t, s, 2, passAt.Add(time.Hour), proposal("", func(r *FindingRow) { r.Severity = "high" }))
	raise(t, s, 3, passAt.Add(2*time.Hour), proposal("", func(r *FindingRow) { r.Severity = "low" }))
	if f := allFindings(t, s); f[0].ID != "det_2" || f[0].Occurrences != 2 {
		t.Fatalf("findings %+v, want the repeat merged into det_2", f)
	}
	// The old finding no longer says what is happening; the new one raises the mark and keeps
	// its id and count.
	_, _, err := s.MarkFindingExpected(context.Background(), FindingMark{ID: "exp_2", FindingID: "det_1", Note: "n", MarkedAt: passAt, ExpiresAt: passAt.Add(time.Hour)})
	if !errors.Is(err, ErrNewerFinding) {
		t.Fatalf("marking the closed finding: %v, want ErrNewerFinding", err)
	}
	raised := mark(t, s, "exp_3", "det_2")
	if raised.ID != "exp_1" || raised.Severity != "high" || raised.FindingID != "det_2" || len(marksAt(t, s, passAt)) != 1 {
		t.Errorf("mark %+v, want exp_1 raised to high", raised)
	}
	if live := raise(t, s, 4, passAt.Add(3*time.Hour), proposal("", func(r *FindingRow) { r.Severity = "high" })); live != 0 {
		t.Errorf("%d live findings after marking the higher severity", live)
	}
}

func TestAClosedFindingCanBeMarked(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	raise(t, s, 1, passAt, proposal("", nil))
	if _, err := s.SetFindingStatus(ctx, "det_1", FindingClosed, passAt.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	before := allFindings(t, s)[0]
	_, closed, err := s.MarkFindingExpected(ctx, FindingMark{ID: "exp_1", FindingID: "det_1", Note: "n", MarkedAt: passAt, ExpiresAt: passAt.Add(time.Hour)})
	if err != nil || closed {
		t.Fatalf("closed %v, error %v", closed, err)
	}
	if after := allFindings(t, s)[0]; !after.ClosedAt.Equal(*before.ClosedAt) {
		t.Error("the mark changed a closed finding")
	}
}

func TestRefusedMarks(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	raise(t, s, 1, passAt, proposal("", func(r *FindingRow) { r.ClientID = "" }))
	raise(t, s, 2, passAt, proposal("", nil))
	try := func(finding string) error {
		_, _, err := s.MarkFindingExpected(ctx, FindingMark{ID: "exp_x", FindingID: finding, Note: "n", MarkedAt: passAt, ExpiresAt: passAt.Add(time.Hour)})
		return err
	}
	if err := try("det_none"); !errors.Is(err, ErrNoFinding) {
		t.Errorf("a missing finding: %v", err)
	}
	if err := try("det_1"); !errors.Is(err, ErrFindingWithoutClient) {
		t.Errorf("a finding without a client: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `
		WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO finding_marks (id, finding_id, detector, client_id, severity, note, marked_at, expires_at)
		SELECT 'fill_' || i, 'f', 'd', 'c' || i, 'low', 'n', ?, ? FROM n`,
		MaxFindingMarks, formatTime(passAt), formatTime(passAt.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := try("det_2"); !errors.Is(err, ErrTooManyFindingMarks) {
		t.Errorf("one mark too many: %v", err)
	}
	for _, f := range allFindings(t, s) {
		if f.Status != FindingOpen {
			t.Errorf("a refused mark closed %s", f.ID)
		}
	}
	// A renewal is not one more.
	if err := s.RemoveFindingMark(ctx, "fill_1"); err != nil {
		t.Fatal(err)
	}
	mark(t, s, "exp_1", "det_2")
	if err := try("det_2"); err != nil {
		t.Errorf("a renewal at the limit: %v", err)
	}
}

func TestExpiredMarksAreListedOnceAndDropped(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	raise(t, s, 1, passAt, proposal("", nil))
	m := mark(t, s, "exp_1", "det_1")
	at := func(d time.Duration) int {
		got, err := s.ExpiredFindingMarks(ctx, m.ExpiresAt.Add(d))
		if err != nil {
			t.Fatal(err)
		}
		return len(got)
	}
	if at(-time.Second) != 0 || at(500*time.Millisecond) != 1 {
		t.Error("a mark expires at its expiry time, not before")
	}
	if got := append(marksAt(t, s, m.ExpiresAt), marksAt(t, s, m.ExpiresAt.Add(time.Hour))...); len(got) != 0 {
		t.Errorf("the listing still shows %d expired marks", len(got))
	}
	if err := s.DropExpiredFindingMark(ctx, m.ID, m.ExpiresAt.Add(-time.Second)); err != nil || len(marksAt(t, s, passAt)) != 1 {
		t.Errorf("a valid mark was dropped (%v)", err)
	}
	if err := s.DropExpiredFindingMark(ctx, m.ID, m.ExpiresAt); err != nil || len(marksAt(t, s, passAt)) != 0 {
		t.Errorf("the expired mark is still there (%v)", err)
	}
	if err := s.RemoveFindingMark(ctx, m.ID); !errors.Is(err, ErrNoFindingMark) {
		t.Errorf("removing it again: %v", err)
	}
}

func TestMarksArePagedNewestFirst(t *testing.T) {
	s, _ := testStore(t)
	for i := range 3 {
		raise(t, s, int64(i+1), passAt, proposal("", func(r *FindingRow) { r.ClientID = fmt.Sprint("c", i) }))
		mark(t, s, fmt.Sprint("exp_", i), fmt.Sprint("det_", i+1))
	}
	var ids []string
	for cursor := ""; ; {
		page, err := s.ListFindingMarks(context.Background(), passAt, cursor, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		ids, cursor = append(ids, page[0].ID), FindingMarkCursor(page[0])
	}
	if fmt.Sprint(ids) != "[exp_2 exp_1 exp_0]" {
		t.Errorf("paged %v", ids)
	}
}
