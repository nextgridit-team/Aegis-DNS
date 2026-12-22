package api_test

// GET /api/v1/domains/{domain}/clients over the real router. The aggregation itself is proved
// in internal/app; what this holds is the wire: the path parameter, the query string, the
// field names an agent reads, and that the answer comes from the service layer rather than a
// second tally in the handler.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// domainClientsBody mirrors the wire shape an agent reads, so the field names are pinned by
// the test rather than by habit.
type domainClientsBody struct {
	Domain            string `json:"domain"`
	IncludeSubdomains bool   `json:"include_subdomains"`
	WindowSeconds     int    `json:"window_seconds"`
	Truncated         bool   `json:"truncated"`
	Clients           []struct {
		ClientID  string    `json:"client_id"`
		ClientTag string    `json:"client_tag"`
		FirstSeen time.Time `json:"first_seen"`
		LastSeen  time.Time `json:"last_seen"`
		Queries   int64     `json:"queries"`
		Allowed   int64     `json:"allowed"`
		Blocked   int64     `json:"blocked"`
	} `json:"clients"`
}

func TestDomainClientsOverREST(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC()
	// tv asked twice, most recently half a minute ago, so it leads on most-recent-activity
	// rather than on the client_id tiebreak.
	for _, at := range []time.Time{now.Add(-time.Minute), now.Add(-30 * time.Second)} {
		if _, err := f.store.RecordQuery(context.Background(), storage.QueryRow{
			At: at, ClientID: "tv", ClientTag: "media", Name: "ads.example.test",
			QType: 1, Action: "nxdomain", Generation: 1,
		}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	if _, err := f.store.RecordQuery(context.Background(), storage.QueryRow{
		At: now.Add(-time.Minute), ClientID: "laptop", Name: "ads.example.test",
		QType: 1, Action: "allow", Upstream: "1.1.1.1", Generation: 1,
	}); err != nil {
		t.Fatalf("record: %v", err)
	}

	code, body, _ := f.do(t, http.MethodGet, "/api/v1/domains/ads.example.test/clients", f.tokens["read"], nil)
	if code != http.StatusOK {
		t.Fatalf("domain clients = %d (%s)", code, truncate(body))
	}
	var got domainClientsBody
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v (%s)", err, truncate(body))
	}
	if got.Domain != "ads.example.test" || got.WindowSeconds != 900 || got.IncludeSubdomains || got.Truncated {
		t.Fatalf("answer header = %+v, want ads.example.test, 900s, exact, not truncated", got)
	}
	if len(got.Clients) != 2 {
		t.Fatalf("clients = %+v, want tv and laptop", got.Clients)
	}
	if got.Clients[0].ClientID != "tv" || got.Clients[1].ClientID != "laptop" {
		t.Fatalf("clients = %s, %s; want tv first: most recent activity leads", got.Clients[0].ClientID, got.Clients[1].ClientID)
	}
	if got.Clients[0].Queries != 2 || got.Clients[0].Blocked != 2 || got.Clients[0].Allowed != 0 {
		t.Fatalf("tv = %+v, want 2 blocked", got.Clients[0])
	}
	if got.Clients[0].ClientTag != "media" {
		t.Fatalf("tv tag = %q, want media", got.Clients[0].ClientTag)
	}
	if !got.Clients[0].FirstSeen.Equal(now.Add(-time.Minute)) || !got.Clients[0].LastSeen.Equal(now.Add(-30*time.Second)) {
		t.Fatalf("tv first/last = %s..%s, want the recorded minutes", got.Clients[0].FirstSeen, got.Clients[0].LastSeen)
	}
	if got.Clients[1].Queries != 1 || got.Clients[1].Allowed != 1 || got.Clients[1].Blocked != 0 {
		t.Fatalf("laptop = %+v, want 1 allowed", got.Clients[1])
	}
}

// TestDomainClientsSubdomainsOverREST is the route's widening switch at the wire: the same
// rows, read with and without the flag, answer different questions.
func TestDomainClientsSubdomainsOverREST(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC()
	for _, row := range []struct{ client, name string }{
		{"direct", "example.test"}, {"sub", "a.example.test"}, {"lookalike", "notexample.test"},
	} {
		if _, err := f.store.RecordQuery(context.Background(), storage.QueryRow{
			At: now.Add(-time.Minute), ClientID: row.client, Name: row.name,
			QType: 1, Action: "allow", Upstream: "1.1.1.1", Generation: 1,
		}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	clientsOf := func(t *testing.T, query string) []string {
		t.Helper()
		code, body, _ := f.do(t, http.MethodGet, "/api/v1/domains/example.test/clients"+query, f.tokens["read"], nil)
		if code != http.StatusOK {
			t.Fatalf("domain clients%s = %d (%s)", query, code, truncate(body))
		}
		var got domainClientsBody
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("decode: %v (%s)", err, truncate(body))
		}
		out := make([]string, 0, len(got.Clients))
		for _, c := range got.Clients {
			out = append(out, c.ClientID)
		}
		return out
	}
	if got := clientsOf(t, ""); len(got) != 1 || got[0] != "direct" {
		t.Fatalf("exact clients = %v, want direct only", got)
	}
	got := clientsOf(t, "?subdomains=true")
	if len(got) != 2 {
		t.Fatalf("subdomain clients = %v, want direct and sub", got)
	}
	saw := map[string]bool{}
	for _, c := range got {
		saw[c] = true
	}
	if !saw["direct"] || !saw["sub"] {
		t.Fatalf("subdomain clients = %v, want direct and sub", got)
	}
	if saw["lookalike"] {
		t.Fatal("notexample.test counted under example.test: the boundary is a substring match")
	}
	if clients := clientsOf(t, "?subdomains=yes"); len(clients) != 1 {
		t.Fatalf("?subdomains=yes = %v, want the exact answer: only true widens", clients)
	}
}

// TestDomainClientsRejectsImpossibleDomain is the 422 the OpenAPI document declares: a
// domain that cannot be a domain is a problem naming the field, not an empty 200 and not a
// 404 — the domain is a filter, not a resource.
func TestDomainClientsRejectsImpossibleDomain(t *testing.T) {
	f := newFixture(t)
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/domains/bad..name/clients", f.tokens["read"], nil)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("bad domain = %d (%s), want 422", code, truncate(body))
	}
	var problem struct {
		Code  string `json:"code"`
		Field string `json:"field"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode: %v (%s)", err, truncate(body))
	}
	if problem.Code != "invalid_argument" || problem.Field != "domain" {
		t.Fatalf("problem = %+v, want invalid_argument on domain", problem)
	}
	// A nonsense window is refused with the same shape the stats route uses.
	code, body, _ = f.do(t, http.MethodGet, "/api/v1/domains/example.test/clients?window=nonsense", f.tokens["read"], nil)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("bad window = %d (%s), want 422", code, truncate(body))
	}
}

// TestDomainClientsIgnoresSurplusParameters holds the route's side of the convention the
// stats route set: a query string is a bag of hints, so an unknown parameter is ignored
// rather than refused. The MCP face is strict (its arguments are a declared document); this
// asymmetry is the convention, and `until` is the historic case.
func TestDomainClientsIgnoresSurplusParameters(t *testing.T) {
	f := newFixture(t)
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/domains/example.test/clients?until=2020-01-01T00:00:00Z", f.tokens["read"], nil)
	if code != http.StatusOK {
		t.Fatalf("domain clients?until= = %d (%s), want 200: an unknown query parameter is ignored on this route", code, truncate(body))
	}
	var got domainClientsBody
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode: %v (%s)", err, truncate(body))
	}
	if got.WindowSeconds != 900 {
		t.Fatalf("window_seconds = %d for ?until=..., want the 900s default: `until` must be ignored, not honoured", got.WindowSeconds)
	}
}

// TestDomainClientsNeedsOnlyReadScope keeps the declaration honest: it is a read, so a read
// credential is enough and no wider scope is quietly required.
func TestDomainClientsNeedsOnlyReadScope(t *testing.T) {
	f := newFixture(t)
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/domains/example.test/clients", f.tokens["read"], nil)
	if code != http.StatusOK {
		t.Fatalf("domain clients with a read credential = %d (%s)", code, truncate(body))
	}
}
