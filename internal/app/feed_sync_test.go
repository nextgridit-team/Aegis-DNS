package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// failingSyncer is the one seam no test could reach through the store: a sync that cannot be
// carried out at all, because recording or applying it failed.
type failingSyncer struct{ err error }

func (f failingSyncer) Sync(context.Context, storage.Feed) (ingest.Result, error) {
	return ingest.Result{}, f.err
}

// TestSyncAllReportsErrorOutcomeWhenASyncCannotBeCarriedOut is what keeps the published `error`
// verdict honest. The value is in the outcome enum and the schema, so something has to produce it:
// sync all does, per feed, when the syncer returns an error instead of a verdict — and the report
// carries the error's text, so the operator is told which feed and why.
func TestSyncAllReportsErrorOutcomeWhenASyncCannotBeCarriedOut(t *testing.T) {
	// The wire value is part of the published enum, so it is pinned here as well as in the
	// schema test: this is the only code path that produces it.
	if string(ingest.OutcomeError) != "error" {
		t.Fatalf("ingest.OutcomeError = %q, want the published value %q", ingest.OutcomeError, "error")
	}
	boom := errors.New("the store could not record the sync")
	h := newHarnessDeps(t, nil, config.ClientIdentity{}, func(d *app.Deps) {
		d.Syncer = failingSyncer{err: boom}
	})
	if _, err := h.services.Intelligence.CreateFeed(h.ctx(h.admin, "POST /api/v1/feeds"), app.FeedSpec{
		Name: "failing", URL: "https://example.com/list.txt", RefreshEvery: time.Hour,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/terms", AckBy: "test",
	}); err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	report, err := h.services.Intelligence.SyncAll(h.ctx(h.admin, "POST /api/v1/feeds/sync"))
	if err != nil {
		t.Fatalf("SyncAll: %v", err)
	}
	if len(report.Reports) != 1 {
		t.Fatalf("reports = %d, want 1: a feed that could not be synced still gets a report", len(report.Reports))
	}
	got := report.Reports[0]
	if got.Outcome != string(ingest.OutcomeError) {
		t.Fatalf("outcome = %q, want %q: a sync that could not be carried out is the error verdict",
			got.Outcome, ingest.OutcomeError)
	}
	if got.Detail != boom.Error() {
		t.Fatalf("detail = %q, want the syncer's error %q", got.Detail, boom.Error())
	}
	if report.Failed != 1 || report.OK != 0 {
		t.Fatalf("ok/failed = %d/%d, want 0/1", report.OK, report.Failed)
	}
}
