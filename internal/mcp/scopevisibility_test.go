package mcp

// The MCP face of the shared-tag visibility: the tools an agent plans and executes a
// client-scoped policy through must return the same coverage facts the service computes —
// client_tags on the create response, client_coverage on the preview — so an agent working
// through MCP cannot be surprised by a tag-mate a REST operator was told about.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// newFixtureWithClients is newFixture over a deployment that declares client bindings, so
// client_ids resolve and the shared-tag surfaces under test can be produced at all.
func newFixtureWithClients(t *testing.T, bindings []config.ClientBinding) *fixture {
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
	bus := events.NewBus(256)
	svcs, err := app.New(app.Deps{
		Feeds: store, Policies: store, Audit: store, Queries: store,
		Tokens: store, System: store, Publisher: comp, Auth: manager,
		Syncer:    ingest.NewSyncer(store, ingest.NewFetcher("0.1.0"), adapters, now),
		Approvals: store, Webhooks: store, Evidence: store,
		Clients: clients,
		Bus:     bus, Now: now, CompilerVersion: "0.1.0",
	})
	if err != nil {
		t.Fatalf("services: %v", err)
	}
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	if os.Getenv("MCP_TEST_LOG") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	f := &fixture{svcs: svcs, store: store, bus: bus, tokens: map[string]string{},
		server: New(svcs, Options{Log: log})}
	t.Cleanup(f.server.Close)
	boot := app.WithRemoteIP(ctx, netip.MustParseAddr("127.0.0.1"))
	admin, err := svcs.Auth.IssueToken(boot, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	f.tokens["admin"] = admin.Secret
	return f
}

func scopeVisibilityTool(t *testing.T, name string) *tool {
	t.Helper()
	for _, tl := range Catalog() {
		if tl.Name == name {
			return tl
		}
	}
	t.Fatalf("no %s tool in the catalog", name)
	return nil
}

// TestPolicyToolsCarryTheSharedTagVisibility is the parity property: the preview tool's
// answer is the service's answer for the same candidate, and the create tool's response
// names the tag each named client maps to — the same fields, the same values, as the REST
// face returns from the same service call.
func TestPolicyToolsCarryTheSharedTagVisibility(t *testing.T) {
	f := newFixtureWithClients(t, []config.ClientBinding{
		{ID: "desk-17", Tag: "guest", Prefixes: []string{"192.0.2.21/32"}},
		{ID: "desk-18", Tag: "guest", Prefixes: []string{"192.0.2.22/32"}},
	})

	previewTool := scopeVisibilityTool(t, "policies.preview")
	got, err := previewTool.Call(f.ctx(t, "admin"), f.svcs, json.RawMessage(`{
		"name": "mcp-candidate", "mode": "monitor", "client_ids": ["desk-17"],
		"rules": [{"pattern": "shared.example.test", "match": "exact", "action": "nxdomain"}]
	}`))
	if err != nil {
		t.Fatalf("policies.preview: %v", err)
	}
	want, err := f.svcs.Policies.PreviewPolicy(f.ctx(t, "admin"), policy.PolicySpec{
		Name: "mcp-candidate", Mode: policy.ModeMonitor, ClientIDs: []string{"desk-17"},
		Rules: []policy.Rule{{Pattern: "shared.example.test", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("service preview: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the preview tool is not the service answer:\n tool    %#v\n service %#v", got, want)
	}
	if cov := want.ClientCoverage; len(cov) != 1 || cov[0].Tag != "guest" || cov[0].ClientCount != 2 {
		t.Fatalf("client coverage = %+v, want guest over both desks: the tool must carry the tag's membership", cov)
	}

	createTool := scopeVisibilityTool(t, "policies.create")
	created, err := createTool.Call(f.ctx(t, "admin"), f.svcs, json.RawMessage(`{
		"name": "mcp-created", "mode": "monitor", "client_ids": ["desk-17"],
		"rules": [{"pattern": "shared.example.test", "match": "exact", "action": "nxdomain"}]
	}`))
	if err != nil {
		t.Fatalf("policies.create: %v", err)
	}
	pol, ok := created.(policy.Policy)
	if !ok {
		t.Fatalf("policies.create returned %T, want a policy", created)
	}
	if len(pol.ClientTags) != 1 || pol.ClientTags[0].ClientID != "desk-17" || pol.ClientTags[0].Tag != "guest" {
		t.Fatalf("client_tags = %+v, want desk-17 -> guest on the tool's create response", pol.ClientTags)
	}
}
