package api_test

// GET /api/v1/stats over the real router. The aggregation itself is proved in internal/app;
// what this holds is the wire: the query string, the field names an agent reads, and that the
// answer comes from the service layer rather than a second tally in the handler.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func TestStatsOverREST(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC()
	for i := 0; i < 4; i++ {
		if _, err := f.store.RecordQuery(context.Background(), storage.QueryRow{
			At: now.Add(-time.Minute), ClientID: "c1", Name: "ads.example", QType: 1,
			Action: "nxdomain", Generation: 1,
		}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	if _, err := f.store.RecordQuery(context.Background(), storage.QueryRow{
		At: now.Add(-time.Minute), ClientID: "c1", Name: "ok.example", QType: 1,
		Action: "allow", Upstream: "1.1.1.1", Generation: 1,
	}); err != nil {
		t.Fatalf("record: %v", err)
	}

	code, body, _ := f.do(t, http.MethodGet, "/api/v1/stats?window=15m", f.tokens["read"], nil)
	if code != http.StatusOK {
		t.Fatalf("stats = %d (%s)", code, truncate(body))
	}
	var got struct {
		Total         int64   `json:"total"`
		Blocked       int64   `json:"blocked"`
		CacheHitPct   float64 `json:"cache_hit_pct"`
		Dropped       int64   `json:"dropped"`
		WindowSeconds int     `json:"window_seconds"`
		TopBlocked    []struct {
			Name  string `json:"name"`
			Count int64  `json:"count"`
		} `json:"top_blocked"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v (%s)", err, truncate(body))
	}
	// The fixture's own bootstrap has already recorded a query or two, so the absolute totals
	// are the wrong thing to pin; what must hold is that this test's five rows are in them and
	// the blocked name leads.
	if got.Total < 5 || got.Blocked < 4 {
		t.Fatalf("total/blocked = %d/%d, want at least 5/4", got.Total, got.Blocked)
	}
	if got.WindowSeconds != 900 {
		t.Fatalf("window_seconds = %d, want 900 for ?window=15m", got.WindowSeconds)
	}
	if len(got.TopBlocked) == 0 || got.TopBlocked[0].Name != "ads.example" || got.TopBlocked[0].Count != 4 {
		t.Fatalf("top_blocked = %+v, want ads.example x4 first", got.TopBlocked)
	}
	for i := 1; i < len(got.TopBlocked); i++ {
		if got.TopBlocked[i].Count > got.TopBlocked[i-1].Count {
			t.Fatalf("top_blocked is not ordered by count desc: %+v", got.TopBlocked)
		}
	}
	if got.CacheHitPct < 0 || got.CacheHitPct > 100 {
		t.Fatalf("cache_hit_pct = %v, want a percentage", got.CacheHitPct)
	}

	// The window the answer used is the window the caller asked for, including a clamp: an
	// agent that asks for 5s is told it was served 60s rather than being left to guess.
	code, body, _ = f.do(t, http.MethodGet, "/api/v1/stats?window=5s", f.tokens["read"], nil)
	if code != http.StatusOK {
		t.Fatalf("stats(5s) = %d (%s)", code, truncate(body))
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.WindowSeconds != 60 {
		t.Fatalf("window_seconds = %d for ?window=5s, want the 60s floor", got.WindowSeconds)
	}
}

// TestStatsClientIDIsTheFilterTheWireDeclares is the filter the route declares, at the wire:
// the route declares `client_id` ("Keep only queries from this client"), so a request carrying
// it must answer that client's rows and a request carrying an unknown one must answer zeros.
func TestStatsClientIDIsTheFilterTheWireDeclares(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC()
	add := func(client, name string) {
		t.Helper()
		if _, err := f.store.RecordQuery(context.Background(), storage.QueryRow{
			At: now.Add(-time.Minute), ClientID: client, Name: name, QType: 1,
			Action: "nxdomain", Generation: 1,
		}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	add("probe-1", "one.example")
	add("probe-1", "one.example")
	add("probe-2", "two.example")

	var got struct {
		Total      int64 `json:"total"`
		Blocked    int64 `json:"blocked"`
		TopBlocked []struct {
			Name  string `json:"name"`
			Count int64  `json:"count"`
		} `json:"top_blocked"`
	}
	for _, c := range []struct {
		client    string
		wantTotal int64
		wantTop   string
	}{
		{"probe-1", 2, "one.example"},
		// Unknown: zeros, never every client's traffic. This is what a handler that parsed
		// the filter and dropped it before aggregating produced.
		{"nobody", 0, ""},
	} {
		code, body, _ := f.do(t, http.MethodGet, "/api/v1/stats?window=15m&client_id="+c.client, f.tokens["read"], nil)
		if code != http.StatusOK {
			t.Fatalf("stats(client_id=%s) = %d (%s)", c.client, code, truncate(body))
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("decode: %v (%s)", err, truncate(body))
		}
		if got.Total != c.wantTotal || got.Blocked != c.wantTotal {
			t.Fatalf("stats(client_id=%s) total/blocked = %d/%d, want %d/%d",
				c.client, got.Total, got.Blocked, c.wantTotal, c.wantTotal)
		}
		if c.wantTop == "" {
			if len(got.TopBlocked) != 0 {
				t.Fatalf("stats(client_id=%s) top_blocked = %+v, want empty", c.client, got.TopBlocked)
			}
			continue
		}
		if len(got.TopBlocked) != 1 || got.TopBlocked[0].Name != c.wantTop {
			t.Fatalf("stats(client_id=%s) top_blocked = %+v, want only %s", c.client, got.TopBlocked, c.wantTop)
		}
	}
}

// TestStatsNeedsOnlyReadScope keeps the declaration honest: it is a read, so a read credential
// is enough and no wider scope is quietly required.
func TestStatsNeedsOnlyReadScope(t *testing.T) {
	f := newFixture(t)
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/stats", f.tokens["read"], nil)
	if code != http.StatusOK {
		t.Fatalf("stats with a read credential = %d (%s)", code, truncate(body))
	}
}

// TestStatsIgnoresUntilBecauseAQueryStringIsNotASchema holds the asymmetry with the MCP tool as a
// decision rather than an oversight: `until` is `to`'s old name, the query string is a bag of
// hints, so this route ignores the surplus parameter and answers the default window instead of
// refusing the request. The MCP face refuses it, because there the arguments are a declared
// document. What must never happen on either face is `until` being read as a synonym for `to`:
// that would put two names on one filter again.
func TestStatsIgnoresUntilBecauseAQueryStringIsNotASchema(t *testing.T) {
	f := newFixture(t)
	past := time.Now().UTC().Add(-30 * time.Minute).Format(time.RFC3339)
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/stats?until="+past, f.tokens["read"], nil)
	if code != http.StatusOK {
		t.Fatalf("stats?until= = %d (%s), want 200: an unknown query parameter is ignored on this "+
			"route, it is not a request error", code, truncate(body))
	}
	var got struct {
		WindowSeconds int `json:"window_seconds"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v (%s)", err, truncate(body))
	}
	if got.WindowSeconds != 900 {
		t.Fatalf("window_seconds = %d for ?until=..., want the 900s default: `until` must be "+
			"ignored, not honoured as `to` (that would put two names on one filter)",
			got.WindowSeconds)
	}
}

// TestStatsClientTagIsTheFilterTheWireDeclares is the tag spelling on REST: the same
// window, narrowed by the binding tag an operator knows the client by, with the same
// zeros-not-everyone rule client_id carries.
func TestStatsClientTagIsTheFilterTheWireDeclares(t *testing.T) {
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
	add("tv", "media", "ads.example")
	add("tv", "media", "ads.example")
	add("laptop", "staff", "mail.example")

	var got struct {
		Total   int64 `json:"total"`
		Blocked int64 `json:"blocked"`
	}
	for _, c := range []struct {
		tag       string
		wantTotal int64
	}{
		{"media", 2},
		{"nobody", 0},
	} {
		code, body, _ := f.do(t, http.MethodGet, "/api/v1/stats?window=15m&client_tag="+c.tag, f.tokens["read"], nil)
		if code != http.StatusOK {
			t.Fatalf("stats(client_tag=%s) = %d (%s)", c.tag, code, truncate(body))
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("decode: %v (%s)", err, truncate(body))
		}
		if got.Total != c.wantTotal || got.Blocked != c.wantTotal {
			t.Fatalf("stats(client_tag=%s) total/blocked = %d/%d, want %d/%d",
				c.tag, got.Total, got.Blocked, c.wantTotal, c.wantTotal)
		}
	}
}
