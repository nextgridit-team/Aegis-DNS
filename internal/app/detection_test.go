package app_test

// The status read's detection section: a wired runtime's picture reaches the operator
// whole — configuration, cursor age, the last pass, the detectors' bounded state — and a
// process that runs no detection reports no section rather than an empty one, because
// "not my question" and "nothing detected" must not read the same.

import (
	"context"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/detection"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// statusDetector is the smallest detector the status section can carry.
type statusDetector struct{}

func (statusDetector) Describe() detection.Descriptor {
	return detection.Descriptor{Name: "tunnel.label_shape", Version: "1.0.0", Window: 10 * time.Minute}
}

func (statusDetector) Observe(batch []detection.Record, _ time.Time) []detection.Candidate {
	var out []detection.Candidate
	for _, rec := range batch {
		if rec.Name == "flagged.example.com" {
			out = append(out, detection.Candidate{
				ClientID: rec.ClientID, Domain: rec.Name,
				FirstSeen: rec.At, LastSeen: rec.At, Severity: "low", Confidence: "low",
			})
		}
	}
	return out
}

func (statusDetector) Structures() []detection.Structure { return nil }

// TestStatusCarriesTheRuntimeDetectionSection wires the real runtime and reads the
// composite status: what the runtime reports is what the operator sees.
func TestStatusCarriesTheRuntimeDetectionSection(t *testing.T) {
	ctx := context.Background()
	clock := time.Unix(1_800_000_000, 0).UTC()
	var rt *detection.Runtime
	h := newHarnessWith(t, func() time.Time { return clock }, func(d *app.Deps) {
		store, err := storage.Open(ctx, t.TempDir()+"/detection.db")
		if err != nil {
			t.Fatalf("open detection store: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		if err := store.Migrate(ctx); err != nil {
			t.Fatalf("migrate detection store: %v", err)
		}
		rt = &detection.Runtime{
			Rows: store, Cursor: store,
			Detectors: []detection.Detector{statusDetector{}},
			Config:    detection.DefaultConfig(),
			Now:       func() time.Time { return clock },
		}
		d.Detection = rt
	})

	// One recorded query the pass processes.
	detStore, ok := rt.Rows.(*storage.Store)
	if !ok {
		t.Fatalf("rows source is %T, want *storage.Store", rt.Rows)
	}
	if _, err := detStore.RecordQueries(ctx, []storage.QueryRow{{
		At: clock, ClientID: "c1", ClientTag: "tag-c1", Name: "flagged.example.com", QType: 1, Action: "allow",
	}}); err != nil {
		t.Fatalf("record: %v", err)
	}
	if err := rt.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}

	st, err := h.services.Intelligence.PublishStatus(h.ctx(h.admin, "GET /api/v1/status"))
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.Detection == nil {
		t.Fatal("status carries no detection section for a wired runtime")
	}
	d := st.Detection
	if !d.Config.Enabled || d.Config.Interval != time.Minute || d.Config.Batch != 5000 {
		t.Fatalf("detection config = %+v, want the runtime's own reported configuration", d.Config)
	}
	if d.LastPass == nil || d.LastPass.Outcome != "ran" || d.LastPass.Rows != 1 {
		t.Fatalf("detection last pass = %+v, want one row ran", d.LastPass)
	}
	if d.LastRowAt == nil || !d.LastRowAt.Equal(clock) || d.CursorAgeMS != 0 {
		t.Fatalf("detection cursor = %v age %d ms, want the pass's own row at age 0", d.LastRowAt, d.CursorAgeMS)
	}
	if len(d.Detectors) != 1 || d.Detectors[0].Name != "tunnel.label_shape" {
		t.Fatalf("detection detectors = %+v, want the wired detector by name", d.Detectors)
	}
	if !d.Detectors[0].Warming {
		t.Fatal("detector not warming: ten minutes of history cannot be present at the moment of the first pass")
	}

	// The cursor's age moves with the clock the deployment runs on.
	clock = clock.Add(30 * time.Second)
	st, err = h.services.Intelligence.PublishStatus(h.ctx(h.admin, "GET /api/v1/status"))
	if err != nil {
		t.Fatalf("status again: %v", err)
	}
	if st.Detection.CursorAgeMS != 30000 {
		t.Fatalf("cursor age = %d ms after thirty seconds, want 30000", st.Detection.CursorAgeMS)
	}
}

// TestStatusOmitsDetectionWhenNotWired: a process that runs no detection pass reports no
// section, not an empty one.
func TestStatusOmitsDetectionWhenNotWired(t *testing.T) {
	h := newHarness(t)
	st, err := h.services.Intelligence.PublishStatus(h.ctx(h.admin, "GET /api/v1/status"))
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.Detection != nil {
		t.Fatalf("detection section = %+v, want none: this process runs no detection", st.Detection)
	}
}
