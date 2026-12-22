package api_test

// POST /api/v1/policies/preview answers the impact preview over HTTP, and this test pins
// the two facts an operator's decision rests on at the REST face (issue 57): matched_queries
// counts queries — a name queried many times counts that many times — and the body says
// history_truncated when the window was cut, because every count in it is then a lower
// bound.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func TestHTTPPreviewCountsQueriesAndSaysWhenTruncated(t *testing.T) {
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
	code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies/preview", f.tokens["read"],
		map[string]any{"name": "candidate", "mode": "enforce",
			"rules": []map[string]any{{"pattern": "preview.example", "match": "subdomains", "action": "nxdomain"}}})
	if code != http.StatusOK {
		t.Fatalf("preview = %d (%s)", code, truncate(body))
	}
	var preview struct {
		MatchedQueries   int64 `json:"matched_queries"`
		HistoryTruncated bool  `json:"history_truncated"`
		TopClients       []struct {
			ClientID string `json:"client_id"`
			Hits24h  int64  `json:"hits_24h"`
		} `json:"top_clients"`
	}
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if preview.MatchedQueries != 531 {
		t.Fatalf("matched_queries = %d, want 531 (501 distinct names plus 30 queries of one name)", preview.MatchedQueries)
	}
	if preview.HistoryTruncated {
		t.Fatal("history_truncated = true for a window well under the sample bound")
	}
	if len(preview.TopClients) != 1 || preview.TopClients[0].Hits24h != 531 {
		t.Fatalf("top clients = %+v, want one client with hits_24h 531", preview.TopClients)
	}
}
