package detection

// From candidates to stored findings: what a pass hands the store. The merge itself is the
// store's (see internal/storage/findings_pass.go), because it has to share a transaction with the
// cursor.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// store commits one pass that read rows. It returns what the committed pass changed, for
// the announcement the caller makes; a runtime wired without a findings store has nothing to
// report.
//
// Findings close by the log's time: one last seen a quiet interval before the oldest row of this
// batch had ended by then. The clock may be far ahead of a pass that is behind, and the rows it
// has not read yet may continue the finding. Only a pass with nothing left to read closes by the
// clock; see idle.
func (r *Runtime) store(ctx context.Context, rows []storage.QueryRow, raised []Candidate, now time.Time) (storage.FindingPassResult, error) {
	last, learners := rows[len(rows)-1].ID, r.learners()
	if r.Findings == nil {
		// Nothing is stored, so nothing may pile up waiting for it.
		saved(learners)
		return storage.FindingPassResult{}, r.Cursor.AdvanceDetectionCursor(ctx, last)
	}
	oldest := rows[0].At
	if oldest.After(now) {
		oldest = now
	}
	p := storage.FindingPass{Cursor: last, At: now, QuietBefore: oldest.Add(-r.Config.QuietClose)}
	for _, c := range raised {
		p.Raised = append(p.Raised, r.finding(c))
	}
	for _, l := range learners {
		name := l.Describe().Name
		for _, m := range l.Unsaved() {
			m.Detector = name
			p.Memory = append(p.Memory, m)
		}
	}
	res, err := r.Findings.CommitFindingPass(ctx, p)
	if err != nil {
		return res, err
	}
	saved(learners)
	return res, nil
}

func saved(learners []Learner) {
	for _, l := range learners {
		l.Saved()
	}
}

// learners returns the detectors that store what they learned.
func (r *Runtime) learners() []Learner {
	var out []Learner
	for _, d := range r.Detectors {
		if l, ok := d.(Learner); ok {
			out = append(out, l)
		}
	}
	return out
}

// restore hands every learner what it stored before a restart. One that cannot be read starts
// to learn again, which keeps it silent and shows as warming.
func (r *Runtime) restore(ctx context.Context) {
	if r.Memory == nil {
		return
	}
	for _, l := range r.learners() {
		name := l.Describe().Name
		rows, err := r.Memory.DetectionMemory(ctx, name)
		if err != nil {
			r.log().Warn("detector memory could not be read; it learns again", "detector", name, "error", err)
			continue
		}
		l.Remember(rows)
	}
	r.snapshotStructures()
}

// enrich lets detectors support each other's findings, behind the same panic boundary as
// Observe. It returns the number of faults.
func (r *Runtime) enrich(raised []Candidate, now time.Time) (faults int) {
	for i, d := range r.Detectors {
		e, ok := d.(Enricher)
		if !ok || len(raised) == 0 {
			continue
		}
		if fault := guard(func() { e.Enrich(raised) }); fault != nil {
			r.recordFault(i, d, fault, now)
			faults++
		}
	}
	return faults
}

// guard turns a panic into an error.
func guard(f func()) (fault error) {
	defer func() {
		if p := recover(); p != nil {
			fault = fmt.Errorf("%v", p)
		}
	}()
	f()
	return nil
}

// idle ends a pass that found no new rows. Behaviour that stopped still has to close, so the
// quiet closes of an idle pass are announced the same way a busy pass's are.
func (r *Runtime) idle(ctx context.Context, now time.Time) error {
	var res storage.FindingPassResult
	if r.Findings != nil {
		p := storage.FindingPass{At: now, QuietBefore: now.Add(-r.Config.QuietClose)}
		var err error
		if res, err = r.Findings.CommitFindingPass(ctx, p); err != nil {
			r.recordPass(now, passCounts{}, "failed", err)
			return err
		}
	}
	counts := passCounts{closed: len(res.Closed)}
	counts.suppressed = r.announce(res, now)
	r.recordPass(now, counts, "idle", nil)
	return nil
}

// finding renders a candidate as the row a new finding would be. When records were lost inside
// its window the numbers are lower bounds, and it says so.
func (r *Runtime) finding(c Candidate) storage.FindingRow {
	row := storage.FindingRow{
		ID: findingID(), Detector: c.Detector, DetectorVersion: c.DetectorVersion,
		ClientID: c.ClientID, ClientTag: c.ClientTag, Domain: c.Domain,
		WindowSeconds: c.WindowSeconds, FirstSeen: c.FirstSeen, LastSeen: c.LastSeen,
		Severity: c.Severity, Confidence: c.Confidence, Coverage: storage.CoverageComplete,
	}
	for _, e := range c.Evidence {
		row.Evidence = append(row.Evidence, storage.FindingEvidence(e))
	}
	window := time.Duration(c.WindowSeconds) * time.Second
	if lost := r.losses.since(c.LastSeen.Add(-window)); lost > 0 {
		row.Coverage = storage.CoveragePartial
		row.Evidence = append(row.Evidence, storage.FindingEvidence{
			Metric: "records_dropped", Value: float64(lost), Threshold: 0, Comparator: ">"})
	}
	return row
}

// storable reports whether a candidate is one the store can hold. One that is not is its
// detector's fault, and must not reach the store: the refusal would fail the pass, and every
// retry of it.
func (c Candidate) storable() bool {
	if c.WindowSeconds <= 0 || !isBand(c.Severity) || !isBand(c.Confidence) {
		return false
	}
	for _, e := range c.Evidence {
		for _, v := range [2]float64{e.Value, e.Threshold} {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return false
			}
		}
	}
	return true
}

func isBand(s string) bool { return s == "low" || s == "medium" || s == "high" }

// findingID mints an id. crypto/rand.Read does not return an error: it stops the process when
// the system cannot supply randomness.
func findingID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "det_" + hex.EncodeToString(b[:])
}

// maxLosses bounds how many separate moments of loss are remembered.
const maxLosses = 64

// lossLog remembers when recorded queries were lost, for as long as a detector's window can
// reach back.
type lossLog struct {
	started bool
	counter int64
	marks   []lossMark // oldest first
}

type lossMark struct {
	at    time.Time
	count int64
}

// noteLosses reads the drop counter. The first reading is only a starting point, because it
// does not say when those records were lost. A counter that fell was restarted.
func (r *Runtime) noteLosses(now time.Time) {
	if r.Dropped == nil {
		return
	}
	l, counter := &r.losses, r.Dropped()
	lost := counter - l.counter
	if lost < 0 {
		lost = counter
	}
	first := !l.started
	l.started, l.counter = true, counter
	horizon := now.Add(-r.widestWindow())
	l.marks = slices.DeleteFunc(l.marks, func(m lossMark) bool { return m.at.Before(horizon) })
	if first || lost == 0 {
		return
	}
	if len(l.marks) == maxLosses {
		// The two oldest become one, at the later time: a loss may read as more recent than
		// it was, never as absent.
		l.marks[1].count += l.marks[0].count
		l.marks = slices.Delete(l.marks, 0, 1)
	}
	l.marks = append(l.marks, lossMark{at: now, count: lost})
}

// since adds up the losses noted at or after a moment. A loss after the finding's last record
// counts too: a pass that is behind cannot tell which rows are missing.
func (l *lossLog) since(from time.Time) (lost int64) {
	for _, m := range l.marks {
		if !m.at.Before(from) {
			lost += m.count
		}
	}
	return lost
}
