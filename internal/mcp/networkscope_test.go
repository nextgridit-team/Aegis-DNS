package mcp

// The network-scope half of the tool schemas: a candidate that arrives with a network
// scope must carry it into the preview (not silently drop it), and a scope spelled as
// an IPv4-mapped IPv6 prefix is refused naming the v4 spelling it means — on this face
// exactly as on the REST one.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// TestPreviewToolCarriesANetworkScope: this fixture's deployment declares no client
// bindings, so a recorded query has no reconstructable source and a network-scoped
// rule must report it unmatched — the honest no-address answer. The load-bearing
// assertion is the contrast with the unscoped preview of the same history: if the
// schema dropped networks on the way in, both would match.
func TestPreviewToolCarriesANetworkScope(t *testing.T) {
	f := newFixture(t)
	if _, err := f.store.RecordQuery(context.Background(), storage.QueryRow{
		At: time.Now().UTC(), ClientID: "c1", ClientTag: "lab", Name: "net.preview.example", QType: 1, Rcode: 0,
	}); err != nil {
		t.Fatalf("record query: %v", err)
	}
	preview := toolByName(t, "policies.preview")
	pctx := f.toolCtx(t, "read", preview)

	scoped, err := preview.Call(pctx, f.svcs, json.RawMessage(`{
		"name":"candidate","mode":"enforce","networks":["203.0.113.0/24"],
		"rules":[{"pattern":"net.preview.example","match":"subdomains","action":"nxdomain"}]}`))
	if err != nil {
		t.Fatalf("preview a network-scoped candidate: %v", err)
	}
	if got := matchedQueries(t, scoped); got != 0 {
		t.Fatalf("network-scoped preview matched %d queries, want 0 (no binding implies a source in scope)", got)
	}

	unscoped, err := preview.Call(pctx, f.svcs, json.RawMessage(`{
		"name":"candidate","mode":"enforce",
		"rules":[{"pattern":"net.preview.example","match":"subdomains","action":"nxdomain"}]}`))
	if err != nil {
		t.Fatalf("preview the unscoped candidate: %v", err)
	}
	if got := matchedQueries(t, unscoped); got != 1 {
		t.Fatalf("unscoped preview matched %d queries, want 1 (the history is the same; only the scope differs)", got)
	}
}

// TestPreviewToolRefusesAMappedPrefix: an IPv4-mapped IPv6 prefix is a scope that can
// never contain a source address, so the refusal names the v4 spelling the author
// meant rather than storing a dead scope.
func TestPreviewToolRefusesAMappedPrefix(t *testing.T) {
	f := newFixture(t)
	preview := toolByName(t, "policies.preview")
	pctx := f.toolCtx(t, "read", preview)

	_, err := preview.Call(pctx, f.svcs, json.RawMessage(`{
		"name":"candidate","mode":"enforce","networks":["::ffff:203.0.113.0/104"],
		"rules":[{"pattern":"net.preview.example","match":"subdomains","action":"nxdomain"}]}`))
	if err == nil {
		t.Fatal("a network scope spelled as an IPv4-mapped IPv6 prefix was accepted")
	}
	// /104 of a mapped prefix is /8 of the v4 address it spells (104 - 96).
	if !strings.Contains(err.Error(), "203.0.113.0/8") {
		t.Fatalf("error %q does not name the v4 spelling it means", err)
	}
}

// matchedQueries decodes one preview result's headline count.
func matchedQueries(t *testing.T, out any) int64 {
	t.Helper()
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal preview result: %v", err)
	}
	var body struct {
		MatchedQueries int64 `json:"matched_queries"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode preview %s: %v", raw, err)
	}
	return body.MatchedQueries
}
