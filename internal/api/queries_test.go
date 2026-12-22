package api_test

// GET /api/v1/queries over the real router. The list itself is proved in internal/app; what
// this holds is the wire: the client_id filter a caller sends is the one the answer honours,
// and a row that recorded a bound client carries that client's id and tag back out.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// TestQueriesListReturnsAClientsQueriesForItsClientID is the acceptance the client id was
// recorded for: filtering by the client the row names returns that client's rows, an unknown
// client returns an empty page rather than everyone's, and the entry echoes the id and tag
// the resolver's resolution recorded with the query.
func TestQueriesListReturnsAClientsQueriesForItsClientID(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC()
	add := func(client, tag, name string) {
		t.Helper()
		if _, err := f.store.RecordQuery(context.Background(), storage.QueryRow{
			At: now.Add(-time.Minute), ClientID: client, ClientTag: tag, Name: name, QType: 1,
			Action: "nxdomain", Generation: 1,
		}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	add("tv", "media", "ads.example.test")
	add("tv", "media", "tracker.example.test")
	add("laptop", "staff", "mail.example.test")

	var page struct {
		Queries []struct {
			ClientID  string `json:"client_id"`
			ClientTag string `json:"client_tag"`
			Name      string `json:"name"`
		} `json:"queries"`
	}
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/queries?client_id=tv", f.tokens["read"], nil)
	if code != http.StatusOK {
		t.Fatalf("queries(client_id=tv) = %d (%s)", code, truncate(body))
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode: %v (%s)", err, truncate(body))
	}
	if len(page.Queries) != 2 {
		t.Fatalf("queries(client_id=tv) = %d rows, want tv's 2 (laptop's row is not tv's)", len(page.Queries))
	}
	for _, q := range page.Queries {
		if q.ClientID != "tv" || q.ClientTag != "media" {
			t.Fatalf("row = %s/%s, want tv/media: the recorded client fields come back out", q.ClientID, q.ClientTag)
		}
	}

	code, body, _ = f.do(t, http.MethodGet, "/api/v1/queries?client_id=nobody", f.tokens["read"], nil)
	if code != http.StatusOK {
		t.Fatalf("queries(client_id=nobody) = %d (%s)", code, truncate(body))
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode: %v (%s)", err, truncate(body))
	}
	if len(page.Queries) != 0 {
		t.Fatalf("queries(client_id=nobody) = %d rows, want 0: an unknown client is nobody's traffic", len(page.Queries))
	}
}
