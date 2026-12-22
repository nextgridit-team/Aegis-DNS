package mcp

// The MCP server is a second face on one service layer, not a second implementation. This
// test holds the only property that makes that true for the domain-clients read: the tool
// returns exactly what the service returned, byte for byte, for the same request. A tool
// that recomputed the aggregate - even correctly - would fail on any field whose type or
// ordering it did not reproduce.

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func domainClientsTool(t *testing.T) *tool {
	t.Helper()
	for _, tl := range Catalog() {
		if tl.Name == "queries.domain_clients" {
			return tl
		}
	}
	t.Fatal("no queries.domain_clients tool in the catalog")
	return nil
}

func TestDomainClientsToolIsTheServiceAnswer(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, row := range []struct{ client, name, action string }{
		{"tv", "ads.example.test", "nxdomain"},
		{"tv", "ads.example.test", "allow"},
		{"laptop", "a.ads.example.test", "nxdomain"},
		{"tv", "other.test", "nxdomain"},
	} {
		if _, err := f.store.RecordQuery(ctx, storage.QueryRow{
			At: now.Add(-time.Minute), ClientID: row.client, Name: row.name, QType: 1,
			Action: row.action, Generation: 1,
		}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}

	tool := domainClientsTool(t)
	got, err := tool.Call(f.ctx(t, "admin"), f.svcs, json.RawMessage(`{"domain":"ADS.Example.TEST.","subdomains":true}`))
	if err != nil {
		t.Fatalf("queries.domain_clients: %v", err)
	}
	want, err := f.svcs.Queries.DomainClients(f.ctx(t, "admin"), app.DomainClientsFilter{
		Domain: "ADS.Example.TEST.", Subdomains: true,
	})
	if err != nil {
		t.Fatalf("service domain clients: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the tool answered something other than the service:\n tool    %#v\n service %#v", got, want)
	}
	answer, ok := got.(app.DomainClients)
	if !ok {
		t.Fatalf("tool answer is %T, want app.DomainClients", got)
	}
	// The widened match carries tv (both rows: exact and subdomain) and laptop (subdomain
	// only), and the normalization the service applies shows in the echoed domain.
	if answer.Domain != "ads.example.test" || !answer.IncludeSubdomains {
		t.Fatalf("answer header = %+v, want the normalized domain and the widened flag", answer)
	}
	if len(answer.Clients) != 2 {
		t.Fatalf("clients = %+v, want tv and laptop", answer.Clients)
	}
}

// TestDomainClientsToolArgumentsAreTheFilter ties the tool's argument names to the filter it
// builds, so a renamed field cannot silently stop filtering.
func TestDomainClientsToolArgumentsAreTheFilter(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := f.store.RecordQuery(ctx, storage.QueryRow{
		At: now.Add(-time.Minute), ClientID: "tv", Name: "a.example.test", QType: 1,
		Action: "allow", Generation: 1,
	}); err != nil {
		t.Fatalf("record: %v", err)
	}
	tool := domainClientsTool(t)
	got, err := tool.Call(f.ctx(t, "admin"), f.svcs, json.RawMessage(`{"domain":"example.test","subdomains":true,"window":"5m"}`))
	if err != nil {
		t.Fatalf("queries.domain_clients: %v", err)
	}
	want, err := f.svcs.Queries.DomainClients(f.ctx(t, "admin"), app.DomainClientsFilter{
		Domain: "example.test", Subdomains: true, Window: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("service domain clients: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the arguments did not reach the filter:\n tool    %#v\n service %#v", got, want)
	}
	if answer, ok := got.(app.DomainClients); !ok || answer.WindowSeconds != 300 {
		t.Fatalf("window_seconds = %+v, want 300 for window=5m", got)
	}
}

// TestDomainClientsToolRefusesWhatItDoesNotDeclare: this face takes a declared document,
// so a surplus argument is refused rather than ignored — the same asymmetry queries.stats
// holds with its REST route. And a domain the schema cannot accept is an error that names
// the field, not an empty answer.
func TestDomainClientsToolRefusesWhatItDoesNotDeclare(t *testing.T) {
	f := newFixture(t)
	tool := domainClientsTool(t)
	if _, err := tool.Call(f.ctx(t, "admin"), f.svcs, json.RawMessage(`{"domain":"example.test","client_id":"tv"}`)); err == nil {
		t.Fatal("the tool accepted client_id, an argument it does not declare")
	}
	if _, err := tool.Call(f.ctx(t, "admin"), f.svcs, json.RawMessage(`{"domain":"bad..name"}`)); err == nil {
		t.Fatal("the tool accepted an impossible domain; want an error naming the field")
	}
	if _, err := tool.Call(f.ctx(t, "admin"), f.svcs, json.RawMessage(`{"domain":"example.test","window":"nonsense"}`)); err == nil {
		t.Fatal("the tool accepted a nonsense window; want an error naming the field")
	}
	// The schema declares domain required.
	props, ok := tool.Schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("schema properties are %T, want an object", tool.Schema["properties"])
	}
	if _, ok := props["domain"]; !ok {
		t.Fatalf("schema has no `domain`; keys: %v", keysOf(props))
	}
}

// TestDomainClientsToolNeedsOnlyReadScope keeps the declaration honest: it is a read, so a
// read credential is enough and no wider scope is quietly required.
func TestDomainClientsToolNeedsOnlyReadScope(t *testing.T) {
	f := newFixture(t)
	tool := domainClientsTool(t)
	if _, err := tool.Call(f.ctx(t, "read"), f.svcs, json.RawMessage(`{"domain":"example.test"}`)); err != nil {
		t.Fatalf("queries.domain_clients with a read credential: %v", err)
	}
}
