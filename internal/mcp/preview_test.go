package mcp

// The policies.preview tool must answer the same body the REST route does, so the impact
// preview's two load-bearing facts hold on this face too (issue 57): matched_queries counts
// queries, and history_truncated says when the window was cut.

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func TestPreviewToolCountsQueriesAndSaysWhenTruncated(t *testing.T) {
	f := newFixture(t)
	rows := make([]storage.QueryRow, 0, 531)
	for i := 0; i < 501; i++ {
		rows = append(rows, storage.QueryRow{
			ClientID: "c1", Name: fmt.Sprintf("n%d.preview.example", i), QType: 1,
			At: time.Now().UTC(),
		})
	}
	for i := 0; i < 30; i++ {
		rows = append(rows, storage.QueryRow{
			ClientID: "c1", Name: "repeat.preview.example", QType: 1,
			At: time.Now().UTC(),
		})
	}
	if _, err := f.store.RecordQueries(context.Background(), rows); err != nil {
		t.Fatalf("record queries: %v", err)
	}
	preview := toolByName(t, "policies.preview")
	pctx := f.toolCtx(t, "read", preview)
	out, err := preview.Call(pctx, f.svcs, json.RawMessage(`{
		"name":"candidate","mode":"enforce",
		"rules":[{"pattern":"preview.example","match":"subdomains","action":"nxdomain"}]}`))
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal preview result: %v", err)
	}
	var body struct {
		MatchedQueries   int64 `json:"matched_queries"`
		HistoryTruncated bool  `json:"history_truncated"`
		TopClients       []struct {
			ClientID string `json:"client_id"`
			Hits24h  int64  `json:"hits_24h"`
		} `json:"top_clients"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode preview %s: %v", raw, err)
	}
	if body.MatchedQueries != 531 {
		t.Fatalf("matched_queries = %d, want 531 (501 distinct names plus 30 queries of one name)", body.MatchedQueries)
	}
	if body.HistoryTruncated {
		t.Fatal("history_truncated = true for a window well under the sample bound")
	}
	if len(body.TopClients) != 1 || body.TopClients[0].Hits24h != 531 {
		t.Fatalf("top clients = %+v, want one client with hits_24h 531", body.TopClients)
	}
}
