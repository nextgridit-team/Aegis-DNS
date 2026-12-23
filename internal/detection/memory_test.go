package detection

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// passOver records rows and runs one pass over them.
func passOver(t *testing.T, rt *Runtime, store *storage.Store, now *time.Time, recs []Record) {
	t.Helper()
	recordAll(t, store, recs)
	tickAt(t, rt, now, recs[len(recs)-1].At.Add(time.Second))
}

func recordAll(t *testing.T, store *storage.Store, recs []Record) {
	t.Helper()
	rows := make([]storage.QueryRow, len(recs))
	for i, r := range recs {
		rows[i] = storage.QueryRow{At: r.At, ClientID: r.ClientID, ClientTag: r.ClientTag, Name: r.Name, QType: r.QType, Action: r.Action}
	}
	if _, err := store.RecordQueries(context.Background(), rows); err != nil {
		t.Fatalf("record: %v", err)
	}
}

// destinationRuntime is a runtime over a store with only the new-destination detector.
func destinationRuntime(store *storage.Store, now *time.Time) (*Runtime, *Destination) {
	d := newDestination()
	rt := newRuntime(store, []Detector{d}, DefaultConfig(), now)
	rt.Findings, rt.Memory = store, store
	return rt, d
}

// startUp lets Run prepare as in a new process and stops it before its first pass, which is a
// minute away.
func startUp(t *testing.T, rt *Runtime) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.Run(ctx)
	}()
	for deadline := time.Now().Add(20 * time.Second); rt.Status().Warmup.Rows == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Error("the start-up replay read nothing")
			break
		}
	}
	stop()
	<-done
}

// TestARestartDoesNotLearnAgain runs a learning week, builds a second runtime on the same store
// as a new process would, and lets a client call a new domain in the following night.
func TestARestartDoesNotLearnAgain(t *testing.T) {
	store := openDetectionStore(t)
	now := destinationStart
	first, _ := destinationRuntime(store, &now)
	passOver(t, first, store, &now, person("c1", 0, 3))
	if !first.Status().Detectors[0].Warming {
		t.Error("the status does not say that the detector is still learning")
	}
	passOver(t, first, store, &now, person("c1", 3, 11))
	if first.Status().Detectors[0].Warming {
		t.Error("warming after eleven days")
	}

	second, restored := destinationRuntime(store, &now)
	startUp(t, second)
	if restored.Learning() {
		t.Error("the restarted runtime learns again")
	}
	passOver(t, second, store, &now, inOrder(person("c1", 11, 12), calls("c1", "fresh.example.", 11, 20, 21, 22, 23)))
	if got := findingsOf(t, store); len(got) != 1 || got[0].Domain != "fresh.example" || got[0].Detector != destinationName {
		t.Errorf("stored %+v, want one finding about the new domain", got)
	}

	cold, empty := destinationRuntime(store, &now)
	cold.Memory = nil
	startUp(t, cold)
	if !empty.Learning() {
		t.Error("a runtime that remembers nothing claims to know what is usual")
	}
}

// refusing fails every commit until told otherwise.
type refusing struct {
	store   *storage.Store
	refuses bool
}

func (r *refusing) CommitFindingPass(ctx context.Context, p storage.FindingPass) (storage.FindingPassResult, error) {
	if r.refuses {
		return storage.FindingPassResult{}, errors.New("disk full")
	}
	return r.store.CommitFindingPass(ctx, p)
}

// TestWhatAFailedPassLearnedIsStoredByTheNext pins that a refused commit loses no memory, and
// that a runtime which stores nothing lets none pile up.
func TestWhatAFailedPassLearnedIsStoredByTheNext(t *testing.T) {
	store := openDetectionStore(t)
	now := destinationStart
	rt, d := destinationRuntime(store, &now)
	gate := &refusing{store: store, refuses: true}
	rt.Findings = gate
	recordAll(t, store, person("c1", 0, 1))
	now = now.Add(day)
	if err := rt.Tick(context.Background()); err == nil {
		t.Fatal("the pass reported success")
	}
	gate.refuses = false
	tickAt(t, rt, &now, now.Add(time.Minute))
	rows, err := store.DetectionMemory(context.Background(), destinationName)
	// The clock, one client and two domains.
	if err != nil || len(rows) != 4 {
		t.Errorf("%d rows stored (%v), want 4", len(rows), err)
	}

	rt.Findings = nil
	passOver(t, rt, store, &now, person("c1", 1, 2))
	if left := d.Unsaved(); len(left) != 0 {
		t.Errorf("%d changes wait for a store that is not there", len(left))
	}
}

// faultyEnricher panics when it is asked to support findings.
type faultyEnricher struct{ *stubDetector }

func (faultyEnricher) Enrich([]Candidate) { panic("on purpose") }

// TestAFaultWhileEnrichingDoesNotStopThePass pins the panic boundary.
func TestAFaultWhileEnrichingDoesNotStopThePass(t *testing.T) {
	now := findingsStart
	rt, store := findingsRuntime(t, &now)
	rt.Detectors = append(rt.Detectors, faultyEnricher{newStubDetector("enricher.test", time.Hour, 10)})
	seedRows(t, store, findingsStart, []string{"c1"}, "flagged.example.com")
	tickAt(t, rt, &now, findingsStart.Add(time.Minute))
	if len(findingsOf(t, store)) == 0 || rt.Status().Detectors[1].Faults != 1 || rt.Status().LastPass.Faults != 1 {
		t.Errorf("status %+v", rt.Status())
	}
}
