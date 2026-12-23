package app_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// TestPreviewCountsEveryMatchingQuery is the regression test for a preview that understated
// its own impact. The recorded window held more distinct (name, qtype, client) groups than
// the sample query's paging clamp returned, and the replay counted one hit per group however
// many queries that group stood for, so an operator could be shown a small number for a broad
// block. The candidate here matches everything recorded: 501 distinct names plus one name
// queried 30 times are 531 matching queries, not 500 groups, and the one client's hit count
// is the same 531.
func TestPreviewCountsEveryMatchingQuery(t *testing.T) {
	h := newHarness(t)
	rows := make([]storage.QueryRow, 0, 531)
	for i := 0; i < 501; i++ {
		rows = append(rows, storage.QueryRow{
			ClientID: "c1", Name: fmt.Sprintf("n%d.preview.example", i), QType: 1,
		})
	}
	for i := 0; i < 30; i++ {
		rows = append(rows, storage.QueryRow{
			ClientID: "c1", Name: "repeat.preview.example", QType: 1,
		})
	}
	if _, err := h.store.RecordQueries(context.Background(), rows); err != nil {
		t.Fatalf("record queries: %v", err)
	}
	preview, err := h.services.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), policy.PolicySpec{
		Name: "candidate", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{Pattern: "preview.example", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if preview.MatchedQueries != 531 {
		t.Fatalf("matched_queries = %d, want 531 (501 distinct names plus 30 queries of one name)", preview.MatchedQueries)
	}
	if len(preview.TopClients) != 1 || preview.TopClients[0].Hits24h != 531 {
		t.Fatalf("top clients = %+v, want one client with hits_24h 531", preview.TopClients)
	}
	if preview.HistoryTruncated {
		t.Fatal("history_truncated = true for a window well under the sample bound")
	}
}

// truncatingQueries is a store that reports a truncated window, so the wiring test can
// prove the flag storage returns is the flag the response carries. The alternative —
// recording more than policy.PreviewMaxSamples groups — is a quarter-million-row insert
// that tests the same one line.
type truncatingQueries struct{ app.QueryStore }

func (truncatingQueries) QuerySamples(context.Context, time.Time, int) ([]storage.SampleRow, bool, error) {
	return []storage.SampleRow{{Name: "a.preview.example", QType: 1, ClientID: "c1", Hits: 4}}, true, nil
}

// TestPreviewSaysWhenStorageCutTheWindow: the window can be cut below the pure preview's own
// bound — storage's probe saw more groups than the limit returned — and the response must
// carry that, because every count in it is a lower bound either way.
func TestPreviewSaysWhenStorageCutTheWindow(t *testing.T) {
	h := newHarness(t)
	broken, err := app.New(app.Deps{
		Feeds: h.store, Policies: h.store, Audit: h.store, Queries: truncatingQueries{h.store},
		Tokens: h.store, System: h.store, Publisher: h.compiler, Auth: nil,
		Syncer:      ingest.NewSyncer(h.store, ingest.NewFetcher("test"), ingest.NewHostsAdapter, time.Now),
		Idempotency: h.store, Approvals: h.store, ApprovalTTL: time.Hour, Webhooks: h.store, Evidence: h.store,
		Now: func() time.Time { return time.Now().UTC() }, CompilerVersion: "0.1.0", MaxTempTTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	preview, err := broken.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), policy.PolicySpec{
		Name: "candidate", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{Pattern: "preview.example", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !preview.HistoryTruncated {
		t.Fatal("history_truncated = false when storage reported the window was cut")
	}
	if preview.MatchedQueries != 4 {
		t.Fatalf("matched_queries = %d, want the 4 queries the truncated window carried", preview.MatchedQueries)
	}
}
