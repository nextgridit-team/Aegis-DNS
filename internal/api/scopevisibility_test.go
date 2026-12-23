package api_test

// The REST face of the shared-tag visibility: the JSON an operator or agent reads over HTTP
// carries the same facts the service computes — client_tags on the create and update
// responses, client_coverage on the preview — with the field names the wire declares, so a
// reader approving a containment sees the tag-mates the compiled rule will govern.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/api"
	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/mcp"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// newClientsFixture is the route fixture over a deployment that declares client bindings:
// without a vocabulary, client_ids are refused and the surfaces under test never appear.
func newClientsFixture(t *testing.T, bindings []config.ClientBinding) *fixture {
	t.Helper()
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := func() time.Time { return time.Now().UTC() }
	clients := config.NewClientIdentity(bindings)
	comp := ingest.NewCompiler(store, t.TempDir(), "0.1.0", clients, now)
	manager := auth.NewManager(store, "", now)
	adapters := func(feed storage.Feed, body io.Reader) (intelligence.Adapter, error) {
		return intelligence.NewHosts(body, intelligence.Source{ID: feed.Name}), nil
	}
	bus := events.NewBus(128)
	svcs, err := app.New(app.Deps{
		Feeds: store, Policies: store, Audit: store, Queries: store,
		Tokens: store, System: store, Publisher: comp, Auth: manager,
		Idempotency: store, Approvals: store, Webhooks: store, Evidence: store,
		ApprovalTTL: time.Hour, Clients: clients,
		Syncer: ingest.NewSyncer(store, ingest.NewFetcher("0.1.0"), adapters, now),
		Bus:    bus, Now: now, CompilerVersion: "0.1.0",
	})
	if err != nil {
		t.Fatalf("services: %v", err)
	}
	f := &fixture{server: api.New(svcs, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), mcp.ToolInfos),
		store: store, path: t.TempDir() + "/aegis.db", app: svcs, tokens: map[string]string{}, bus: bus}
	admin, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	f.tokens["admin"] = admin.Secret
	return f
}

// TestSharedTagVisibilityOverREST pins the wire names an operator reads: the preview's
// client_coverage lists both desks sharing the tag, the create and update responses carry
// client_tags naming the tag each named client maps to, and an unscoped candidate has no
// coverage row — absent means everyone, not nobody.
func TestSharedTagVisibilityOverREST(t *testing.T) {
	f := newClientsFixture(t, []config.ClientBinding{
		{ID: "desk-17", Tag: "guest", Prefixes: []string{"192.0.2.21/32"}},
		{ID: "desk-18", Tag: "guest", Prefixes: []string{"192.0.2.22/32"}},
	})
	body := map[string]any{
		"name": "rest-shared-tag", "mode": "monitor", "priority": 10,
		"client_ids": []string{"desk-17"},
		"rules":      []map[string]any{{"pattern": "shared.example.test", "match": "exact", "action": "nxdomain"}},
	}

	code, raw, _ := f.do(t, http.MethodPost, "/api/v1/policies/preview", f.tokens["admin"], body)
	if code != http.StatusOK {
		t.Fatalf("preview = %d (%s)", code, truncate(raw))
	}
	var prev struct {
		ClientCoverage []struct {
			Tag         string   `json:"tag"`
			ClientCount int      `json:"client_count"`
			Clients     []string `json:"clients"`
		} `json:"client_coverage"`
	}
	if err := json.Unmarshal(raw, &prev); err != nil {
		t.Fatalf("decode preview: %v (%s)", err, truncate(raw))
	}
	if len(prev.ClientCoverage) != 1 {
		t.Fatalf("client_coverage rows = %d, want 1 (the guest tag)", len(prev.ClientCoverage))
	}
	cov := prev.ClientCoverage[0]
	if cov.Tag != "guest" || cov.ClientCount != 2 || len(cov.Clients) != 2 || cov.Clients[0] != "desk-17" || cov.Clients[1] != "desk-18" {
		t.Fatalf("client_coverage = %+v, want guest over desk-17 and desk-18", cov)
	}

	code, raw, _ = f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], body)
	if code != http.StatusCreated {
		t.Fatalf("create = %d (%s)", code, truncate(raw))
	}
	var created struct {
		ID         string `json:"id"`
		ClientTags []struct {
			ClientID string `json:"client_id"`
			Tag      string `json:"tag"`
		} `json:"client_tags"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatalf("decode create: %v (%s)", err, truncate(raw))
	}
	if len(created.ClientTags) != 1 || created.ClientTags[0].ClientID != "desk-17" || created.ClientTags[0].Tag != "guest" {
		t.Fatalf("client_tags = %+v, want desk-17 -> guest", created.ClientTags)
	}

	body["name"] = "rest-shared-tag"
	code, raw, _ = f.do(t, http.MethodPut, "/api/v1/policies/"+created.ID, f.tokens["admin"], body)
	if code != http.StatusOK {
		t.Fatalf("update = %d (%s)", code, truncate(raw))
	}
	var updated struct {
		ClientTags []struct {
			ClientID string `json:"client_id"`
			Tag      string `json:"tag"`
		} `json:"client_tags"`
	}
	if err := json.Unmarshal(raw, &updated); err != nil {
		t.Fatalf("decode update: %v (%s)", err, truncate(raw))
	}
	if len(updated.ClientTags) != 1 || updated.ClientTags[0].ClientID != "desk-17" || updated.ClientTags[0].Tag != "guest" {
		t.Fatalf("updated client_tags = %+v, want desk-17 -> guest", updated.ClientTags)
	}
}

// TestUnscopedPreviewOmitsCoverageOverREST pins the marker's meaning on the wire: an absent
// client_coverage says the candidate is unscoped and covers every client.
func TestUnscopedPreviewOmitsCoverageOverREST(t *testing.T) {
	f := newClientsFixture(t, []config.ClientBinding{
		{ID: "desk-17", Tag: "guest", Prefixes: []string{"192.0.2.21/32"}},
	})
	code, raw, _ := f.do(t, http.MethodPost, "/api/v1/policies/preview", f.tokens["admin"], map[string]any{
		"name": "rest-unscoped", "mode": "monitor",
		"rules": []map[string]any{{"pattern": "any.example.test", "match": "exact", "action": "nxdomain"}},
	})
	if code != http.StatusOK {
		t.Fatalf("preview = %d (%s)", code, truncate(raw))
	}
	var prev struct {
		ClientCoverage []json.RawMessage `json:"client_coverage"`
	}
	if err := json.Unmarshal(raw, &prev); err != nil {
		t.Fatalf("decode preview: %v (%s)", err, truncate(raw))
	}
	if len(prev.ClientCoverage) != 0 {
		t.Fatalf("client_coverage = %s, want absent: an unscoped candidate covers every client", prev.ClientCoverage)
	}
}
