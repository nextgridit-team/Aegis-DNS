package detection

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

var findingsStart = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)

// findingsRuntime is a runtime over a real store whose one detector raises on every lookup of
// flagged.example.com.
func findingsRuntime(t *testing.T, now *time.Time) (*Runtime, *storage.Store) {
	t.Helper()
	store := openDetectionStore(t)
	rt := newRuntime(store, []Detector{newStubDetector("tunnel.test", time.Hour, 100)}, DefaultConfig(), now)
	rt.Findings = store
	return rt, store
}

// tickAt runs one pass at a moment.
func tickAt(t *testing.T, rt *Runtime, now *time.Time, at time.Time) {
	t.Helper()
	*now = at
	if err := rt.Tick(context.Background()); err != nil {
		t.Fatalf("pass at %s: %v", at, err)
	}
}

func findingsOf(t *testing.T, store *storage.Store) []storage.FindingRow {
	t.Helper()
	rows, err := store.ListFindings(context.Background(), storage.FindingFilter{Limit: 100})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	return rows
}

func TestRepeatsBecomeOneFinding(t *testing.T) {
	now := findingsStart
	rt, store := findingsRuntime(t, &now)
	for i := range 3 {
		at := findingsStart.Add(time.Duration(i) * time.Hour)
		seedRows(t, store, at, []string{"c1"}, "flagged.example.com")
		tickAt(t, rt, &now, at.Add(time.Minute))
	}
	tickAt(t, rt, &now, now.Add(time.Minute)) // an idle pass is not an occurrence
	got := findingsOf(t, store)
	if len(got) != 1 {
		t.Fatalf("three passes stored %d findings, want 1", len(got))
	}
	f := got[0]
	if f.Occurrences != 3 || !f.FirstSeen.Equal(findingsStart) || !f.LastSeen.Equal(findingsStart.Add(2*time.Hour)) || f.Status != storage.FindingOpen {
		t.Errorf("finding %+v does not span the three passes", f)
	}
	if f.Detector != "tunnel.test" || f.DetectorVersion != "1.0.0" || f.ClientID != "c1" || f.Coverage != storage.CoverageComplete || !strings.HasPrefix(f.ID, "det_") || !f.OpenedAt.Equal(findingsStart.Add(time.Minute)) {
		t.Errorf("finding %+v does not say what raised it, about whom and when", f)
	}
}

// TestALostAnswerDoesNotDoubleAFinding commits a pass and then reports failure, as a connection
// that breaks after the commit would. The next pass reads the same rows again.
func TestALostAnswerDoesNotDoubleAFinding(t *testing.T) {
	now := findingsStart
	rt, store := findingsRuntime(t, &now)
	rt.Findings = &lostAnswer{store: store}
	seedRows(t, store, findingsStart, []string{"c1"}, "flagged.example.com")
	if err := rt.Tick(context.Background()); err == nil {
		t.Fatal("the pass reported success")
	}
	tickAt(t, rt, &now, findingsStart.Add(time.Minute))
	if got := findingsOf(t, store); len(got) != 1 || got[0].Occurrences != 1 {
		t.Fatalf("the repeated pass left %+v, want one finding seen once", got)
	}
}

type lostAnswer struct {
	store *storage.Store
	calls int
}

func (l *lostAnswer) CommitFindingPass(ctx context.Context, p storage.FindingPass) (storage.FindingPassResult, error) {
	l.calls++
	res, err := l.store.CommitFindingPass(ctx, p)
	if err != nil || l.calls > 1 {
		return res, err
	}
	return res, errors.New("the answer was lost on purpose")
}

func TestQuietFindingsClose(t *testing.T) {
	now := findingsStart
	rt, store := findingsRuntime(t, &now)
	seedRows(t, store, findingsStart, []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Minute))
	tickAt(t, rt, &now, findingsStart.Add(24*time.Hour))
	if got := findingsOf(t, store); got[0].Status != storage.FindingOpen {
		t.Fatalf("finding %+v closed at the interval, want after it", got[0])
	}
	tickAt(t, rt, &now, findingsStart.Add(24*time.Hour+time.Minute))
	got := findingsOf(t, store)
	if got[0].Status != storage.FindingClosed || got[0].CloseReason != storage.CloseReasonQuiet || got[0].ClosedAt == nil || !got[0].ClosedAt.Equal(now) {
		t.Fatalf("finding %+v, want closed as quiet by the idle pass", got[0])
	}
	// Behaviour that resumes is a new finding, also when the pass that would have closed the
	// old one never ran.
	for i := range 2 {
		at := findingsStart.Add(time.Duration(i+2) * 48 * time.Hour)
		seedRows(t, store, at, []string{"c1"}, "flagged.example.com")
		tickAt(t, rt, &now, at.Add(time.Minute))
		if got := findingsOf(t, store); len(got) != i+2 || got[0].Status != storage.FindingOpen || got[1].Status != storage.FindingClosed {
			t.Fatalf("return %d left %+v, want a new open finding beside closed ones", i+1, got)
		}
	}
}

// TestAPassThatIsBehindDoesNotCloseByTheClock covers a runtime working through a backlog: the
// rows it has not read yet continue the finding.
func TestAPassThatIsBehindDoesNotCloseByTheClock(t *testing.T) {
	now := findingsStart
	rt, store := findingsRuntime(t, &now)
	rt.Config.Batch = 1
	for i := range 4 {
		seedRows(t, store, findingsStart.Add(time.Duration(i)*20*time.Hour), []string{"c1"}, "flagged.example.com")
	}
	for range 4 {
		tickAt(t, rt, &now, findingsStart.Add(61*time.Hour))
	}
	if got := findingsOf(t, store); len(got) != 1 || got[0].Occurrences != 4 || got[0].Status != storage.FindingOpen {
		t.Fatalf("the backlog left %+v, want one open finding seen four times", got)
	}
}

// TestARowFromTheFutureClosesNothing covers a resolver whose clock is wrong.
func TestARowFromTheFutureClosesNothing(t *testing.T) {
	now := findingsStart
	rt, store := findingsRuntime(t, &now)
	seedRows(t, store, findingsStart, []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Minute))
	seedRows(t, store, findingsStart.Add(365*24*time.Hour), []string{"c2"}, "other.example.com")
	tickAt(t, rt, &now, findingsStart.Add(2*time.Minute))
	if got := findingsOf(t, store); len(got) != 1 || got[0].Status != storage.FindingOpen {
		t.Fatalf("a row dated next year left %+v, want the finding still open", got)
	}
}

// TestALossCountsOnlyInsideTheFindingsWindow has a second detector whose longer window keeps the
// loss remembered.
func TestALossCountsOnlyInsideTheFindingsWindow(t *testing.T) {
	now, lost := findingsStart, int64(0)
	rt, _ := findingsRuntime(t, &now)
	rt.Detectors = append(rt.Detectors, newStubDetector("slow.test", 24*time.Hour, 100))
	rt.Dropped = func() int64 { return lost }
	rt.noteLosses(now)
	lost = 5
	rt.noteLosses(now)
	for window, want := range map[int]string{3600: storage.CoverageComplete, 3 * 3600: storage.CoveragePartial} {
		if got := rt.finding(Candidate{WindowSeconds: window, LastSeen: now.Add(2 * time.Hour)}).Coverage; got != want {
			t.Errorf("a window of %d s ending two hours after the loss reads %s, want %s", window, got, want)
		}
	}
}

func TestLostRecordsMakeAFindingPartial(t *testing.T) {
	now, lost := findingsStart, int64(40)
	rt, store := findingsRuntime(t, &now)
	rt.Dropped = func() int64 { return lost }
	for i, step := range []struct {
		counter int64 // the running count when the pass starts
		after   time.Duration
		want    float64 // what the finding says was lost
	}{
		{40, 0, 0}, // where the count starts says nothing about this window
		{47, 10 * time.Minute, 7},
		{50, 20 * time.Minute, 10},
		{2, 30 * time.Minute, 12}, // the counter was restarted
		{2, 85 * time.Minute, 2},  // the first losses are older than the window
		{2, 3 * time.Hour, 0},
	} {
		lost = step.counter
		at := findingsStart.Add(step.after)
		seedRows(t, store, at, []string{"c1"}, "flagged.example.com")
		tickAt(t, rt, &now, at)
		f, dropped := findingsOf(t, store)[0], 0.0
		for _, e := range f.Evidence {
			if e.Metric == "records_dropped" {
				dropped = e.Value
			}
		}
		if dropped != step.want || (f.Coverage == storage.CoveragePartial) != (step.want > 0) {
			t.Errorf("pass %d: coverage %s with %v dropped, want %v", i, f.Coverage, dropped, step.want)
		}
	}
}

func TestRememberedLossesAreBounded(t *testing.T) {
	now, lost := findingsStart, int64(0)
	rt, _ := findingsRuntime(t, &now)
	rt.Dropped = func() int64 { return lost }
	rt.noteLosses(now)
	for i := range 500 {
		lost++
		rt.noteLosses(now.Add(time.Duration(i) * time.Second))
	}
	if got := rt.losses.since(now); got != 500 || len(rt.losses.marks) != maxLosses {
		t.Errorf("%d marks add up to %d, want 500 in %d", len(rt.losses.marks), got, maxLosses)
	}
}

// malformed raises one candidate the store would refuse, beside a good one.
type malformed struct {
	*stubDetector
	bad func(*Candidate)
}

func (m malformed) Observe(batch []Record, now time.Time) []Candidate {
	good := m.stubDetector.Observe(batch, now)
	c := good[0]
	c.Domain, c.Evidence = "bad.example.com", []Evidence{{Metric: "count", Comparator: ">="}}
	m.bad(&c)
	return append([]Candidate{c}, good...)
}

func TestAMalformedCandidateDoesNotStopThePass(t *testing.T) {
	for name, bad := range map[string]func(*Candidate){
		"no window":    func(c *Candidate) { c.WindowSeconds = 0 },
		"severity":     func(c *Candidate) { c.Severity = "urgent" },
		"confidence":   func(c *Candidate) { c.Confidence = "" },
		"not a number": func(c *Candidate) { c.Evidence[0].Value = math.NaN() },
		"infinite":     func(c *Candidate) { c.Evidence[0].Threshold = math.Inf(1) },
	} {
		now := findingsStart
		rt, store := findingsRuntime(t, &now)
		rt.Detectors = []Detector{malformed{newStubDetector("tunnel.test", time.Hour, 100), bad}}
		seedRows(t, store, now, []string{"c1"}, "flagged.example.com")
		tickAt(t, rt, &now, now)
		got, s := findingsOf(t, store), rt.Status()
		if len(got) != 1 || got[0].Domain != "flagged.example.com" || s.Detectors[0].Faults != 1 || s.LastPass.Faults != 1 {
			t.Errorf("%s: stored %+v with %d faults, want the good finding and one fault", name, got, s.Detectors[0].Faults)
		}
	}
}

func TestQuietCloseMustOutlastAPass(t *testing.T) {
	cfg := DefaultConfig()
	cfg.QuietClose = cfg.Interval - time.Second
	if cfg.Validate() == nil {
		t.Error("a quiet-close interval shorter than a pass was accepted")
	}
}

// BenchmarkCommitFindings is the cost of one pass's write, with every finding new or every one
// merged.
func BenchmarkCommitFindings(b *testing.B) {
	for _, n := range []int{10, 200} {
		b.Run(fmt.Sprintf("merge-%d", n), func(b *testing.B) {
			store := openDetectionStore(b)
			rt := &Runtime{Config: DefaultConfig()}
			raised := make([]storage.FindingRow, n)
			for i := range raised {
				raised[i] = rt.finding(Candidate{
					Detector: "tunnel.test", DetectorVersion: "1", ClientID: fmt.Sprintf("c%d", i%50),
					Domain: fmt.Sprintf("d%d.example", i), WindowSeconds: 3600, FirstSeen: findingsStart,
					LastSeen: findingsStart, Severity: "low", Confidence: "low",
					Evidence: []Evidence{{Metric: "count", Value: 1, Threshold: 1, Comparator: ">="}},
				})
			}
			for i := 0; b.Loop(); i++ {
				p := storage.FindingPass{Cursor: int64(i) + 1, At: findingsStart, Raised: raised}
				if _, err := store.CommitFindingPass(context.Background(), p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
