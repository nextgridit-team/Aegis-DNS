package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/api"
	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/mcp"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// fixture is a live REST server over a temp store, exactly as aegisd wires it.
type fixture struct {
	server  *api.Server
	store   *storage.Store
	path    string // the state file, so a test can lock it from a second connection
	app     *app.Services
	tokens  map[string]string // scope label -> secret
	bus     *events.Bus
	policy  string
	feed    string
	webhook string
	query   int64
	finding string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureOpts(t, true, true)
}

func newFixtureNoPublish(t *testing.T) *fixture {
	t.Helper()
	return newFixtureOpts(t, false, false)
}

// newFixtureBus is newFixture over a bus of the given capacity, so a test can force the
// retention boundary without publishing thousands of events.
func newFixtureBus(t *testing.T, capacity int) *fixture {
	t.Helper()
	return newFixtureFull(t, true, true, capacity)
}

func newFixtureOpts(t *testing.T, publish, seed bool) *fixture {
	t.Helper()
	return newFixtureFull(t, publish, seed, 128)
}

// newFixtureFull is the shared constructor. The optional tweaks run over the Deps before
// app.New, so a test can observe a policy corner (a tight intake rate, a short window)
// without duplicating the construction.
func newFixtureFull(t *testing.T, publish, seed bool, capacity int, tweaks ...func(*app.Deps)) *fixture { //nolint:revive // publish/seed choose the fixture shape once, here, instead of a constructor per shape
	t.Helper()
	ctx := context.Background()
	dbPath := t.TempDir() + "/aegis.db"
	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := func() time.Time { return time.Now().UTC() }
	comp := ingest.NewCompiler(store, t.TempDir(), "0.1.0", config.ClientIdentity{}, now)
	manager := auth.NewManager(store, "", now)
	adapters := func(feed storage.Feed, body io.Reader) (intelligence.Adapter, error) {
		return intelligence.NewHosts(body, intelligence.Source{ID: feed.Name}), nil
	}
	bus := events.NewBus(capacity)
	deps := app.Deps{
		Feeds: store, Policies: store, Audit: store, Queries: store,
		Tokens: store, System: store, Publisher: comp, Auth: manager,
		Idempotency: store,
		Approvals:   store,
		Findings:    store,
		Webhooks:    store,
		Evidence:    store,
		ApprovalTTL: time.Hour,
		Syncer:      ingest.NewSyncer(store, ingest.NewFetcher("0.1.0"), adapters, now),
		Bus:         bus,
		Now:         now, CompilerVersion: "0.1.0",
	}
	for _, tweak := range tweaks {
		tweak(&deps)
	}
	svcs, err := app.New(deps)
	if err != nil {
		t.Fatalf("services: %v", err)
	}
	f := &fixture{server: api.New(svcs, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), mcp.ToolInfos),
		store: store, path: dbPath, app: svcs, tokens: map[string]string{}, bus: bus}

	admin, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	f.tokens["admin"] = admin.Secret
	adminPrincipal, err := svcs.Auth.Authenticate(ctx, admin.Secret)
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	adminCtx := app.WithPrincipal(ctx, adminPrincipal)
	for label, scopes := range map[string][]app.Scope{
		"read": {app.ScopeRead}, "respond": {app.ScopeRespond}, "none": nil,
		"evidence": {app.ScopeEvidence},
	} {
		if label == "none" {
			continue
		}
		issued, err := svcs.Auth.IssueToken(adminCtx, app.TokenRequest{AgentID: "matrix-" + label, Scopes: scopes})
		if err != nil {
			t.Fatalf("issue %s: %v", label, err)
		}
		f.tokens[label] = issued.Secret
	}

	// One published generation so readiness is honest and publish status has a target.
	if publish {
		if _, err := svcs.Intelligence.Publish(adminCtx); err != nil {
			t.Fatalf("publish fixture: %v", err)
		}
	}
	if !seed {
		return f
	}
	// One policy and one feed for the {id} routes.
	pol, err := svcs.Policies.CreatePolicy(adminCtx, policy.PolicySpec{
		Name: "fixture", Mode: policy.ModeEnforce, Priority: 10,
		Rules: []policy.Rule{{Pattern: "ads.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("fixture policy: %v", err)
	}
	f.policy = pol.ID
	f.activate(t, pol.ID)
	feed, err := svcs.Intelligence.CreateFeed(adminCtx, app.FeedSpec{
		Name: "fixture", URL: "http://127.0.0.1:1/hosts.txt", Dialect: "hosts",
		Category: "ads", RefreshEvery: 24 * time.Hour, License: "CC0",
		TermsURL: "https://example.com/terms", AckBy: "agent:fixture",
	})
	if err != nil {
		t.Fatalf("fixture feed: %v", err)
	}
	f.feed = feed.ID
	hook, err := svcs.Webhooks.CreateWebhook(adminCtx, app.WebhookSpec{
		URL: "https://example.com/aegisd-hook", EventTypes: []string{events.TypeFeedStale},
	})
	if err != nil {
		t.Fatalf("fixture webhook: %v", err)
	}
	f.webhook = hook.ID
	row, err := store.RecordQuery(ctx, storage.QueryRow{At: time.Now().UTC(), ClientID: "c1",
		Name: "ads.example.com", QType: 1, Rcode: 0})
	if err != nil {
		t.Fatalf("fixture query: %v", err)
	}
	f.query = row.ID
	// One finding for the {id} routes: a detector's statement, opened by the store the
	// way the detection pass will open one.
	fnd, err := store.CreateFinding(ctx, storage.FindingRow{
		ID: "fnd_fixture", Detector: "tunnel.label_shape", DetectorVersion: "1",
		ClientID: "c1", Domain: "ads.example.com", WindowSeconds: 300,
		FirstSeen: time.Now().UTC().Add(-time.Hour), LastSeen: time.Now().UTC(),
		Occurrences: 1, Severity: "high", Confidence: "medium",
		Status: storage.FindingOpen, Coverage: "complete",
		Evidence: []storage.FindingEvidence{{Metric: "label_entropy", Value: 4.8, Threshold: 4.5, Comparator: ">"}},
	})
	if err != nil {
		t.Fatalf("fixture finding: %v", err)
	}
	f.finding = fnd.ID
	return f
}

// do sends one request and returns the status and body.
func (f *fixture) do(t *testing.T, method, path, token string, body any) (int, []byte, http.Header) {
	t.Helper()
	return f.doHeaders(t, method, path, token, body, nil)
}

// doHeaders is do with extra request headers, for Idempotency-Key probes.
func (f *fixture) doHeaders(t *testing.T, method, path, token string, body any, headers map[string]string) (int, []byte, http.Header) {
	t.Helper()
	var rdr *bytes.Reader
	if body == nil {
		rdr = bytes.NewReader(nil)
	} else if raw, ok := body.(json.RawMessage); ok {
		rdr = bytes.NewReader(raw)
	} else if s, ok := body.(string); ok {
		rdr = bytes.NewReader([]byte(s))
	} else {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes(), rec.Header()
}

func (f *fixture) adminCtx() context.Context {
	p, _ := f.app.Auth.Authenticate(context.Background(), f.tokens["admin"])
	return app.WithPrincipal(context.Background(), p)
}

// approverCtx is a second admin principal, distinct from the requester, so an approval can be
// decided. Tests that need an ACTIVE enforce policy create it and activate it through the same
// service gate the product uses.
func (f *fixture) approverCtx(t *testing.T) context.Context {
	t.Helper()
	issued, err := f.app.Auth.IssueToken(f.adminCtx(), app.TokenRequest{AgentID: "approver", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("issue approver: %v", err)
	}
	p, err := f.app.Auth.Authenticate(context.Background(), issued.Secret)
	if err != nil {
		t.Fatalf("authenticate approver: %v", err)
	}
	ctx := app.WithPrincipal(context.Background(), p)
	ctx = app.WithTransport(ctx, "test")
	return app.WithCall(ctx, app.CallInfo{Route: "POST /api/v1/approvals/x/decide", Method: "POST"})
}

func (f *fixture) activate(t *testing.T, policyID string) {
	t.Helper()
	if p, err := f.app.Policies.GetPolicy(f.adminCtx(), policyID); err == nil && p.State == policy.PolicyActive {
		return // already active (a monitor policy, or a tree without the approval gate)
	}
	page, err := f.app.Approvals.ListApprovals(f.adminCtx(), app.ApprovalFilter{State: "pending"})
	if err != nil {
		t.Fatalf("list approvals: %v", err)
	}
	for _, a := range page.Approvals {
		if a.ObjectID == policyID {
			if _, err := f.app.Approvals.DecideApproval(f.approverCtx(t), a.ID, app.ApprovalDecision{Approve: true}); err != nil {
				t.Fatalf("activate %s: %v", policyID, err)
			}
			return
		}
	}
	t.Fatalf("no pending approval for policy %s", policyID)
}

func (f *fixture) createDisposableToken(t *testing.T) string {
	t.Helper()
	issued, err := f.app.Auth.IssueToken(f.adminCtx(), app.TokenRequest{AgentID: "disposable"})
	if err != nil {
		t.Fatalf("disposable token: %v", err)
	}
	return issued.TokenID
}

func (f *fixture) createDisposablePolicy(t *testing.T) string {
	t.Helper()
	p, err := f.app.Policies.CreatePolicy(f.adminCtx(), policy.PolicySpec{
		Name: "disposable-" + fmt.Sprint(time.Now().UnixNano()), Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{Pattern: "d.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("disposable policy: %v", err)
	}
	f.activate(t, p.ID)
	return p.ID
}

func (f *fixture) createDisposableFeed(t *testing.T) string {
	t.Helper()
	feed, err := f.app.Intelligence.CreateFeed(f.adminCtx(), app.FeedSpec{
		Name: "disposable-" + fmt.Sprint(time.Now().UnixNano()), URL: "http://127.0.0.1:1/x",
		Dialect: "hosts", RefreshEvery: time.Hour, License: "CC0",
		TermsURL: "https://example.com/terms", AckBy: "agent:test",
	})
	if err != nil {
		t.Fatalf("disposable feed: %v", err)
	}
	return feed.ID
}

func (f *fixture) createDisposableWebhook(t *testing.T) string {
	t.Helper()
	hook, err := f.app.Webhooks.CreateWebhook(f.adminCtx(), app.WebhookSpec{
		URL:        "https://example.com/disposable-" + fmt.Sprint(time.Now().UnixNano()),
		EventTypes: []string{events.TypePolicyReverted},
	})
	if err != nil {
		t.Fatalf("disposable webhook: %v", err)
	}
	return hook.ID
}

// createDisposableFinding stores one open finding with a key of its own.
func (f *fixture) createDisposableFinding(t *testing.T, client string) string {
	t.Helper()
	now := time.Now().UTC()
	id := fmt.Sprintf("fnd_%d", now.UnixNano())
	if _, err := f.store.CreateFinding(context.Background(), storage.FindingRow{
		ID: id, Detector: "beacon.fixed_interval", DetectorVersion: "1", ClientID: client, Domain: id + ".example.com",
		WindowSeconds: 300, FirstSeen: now, LastSeen: now, Occurrences: 1, Severity: "low", Confidence: "low",
		Status: storage.FindingOpen, Coverage: storage.CoverageComplete}); err != nil {
		t.Fatalf("disposable finding: %v", err)
	}
	return id
}

// policyBody is a valid authoring body.
func policyBody(name string) map[string]any {
	return map[string]any{
		"name": name, "mode": "enforce", "priority": 10,
		"rules": []map[string]any{{"pattern": "x.example.com", "match": "subdomains", "action": "nxdomain"}},
	}
}

func feedBody(name string) map[string]any {
	return map[string]any{
		"name": name, "url": "http://127.0.0.1:1/hosts.txt", "dialect": "hosts",
		"category": "ads", "refresh_every": "24h", "license": "CC0",
		"terms_url": "https://example.com/terms", "ack_by": "agent:test",
	}
}

// webhookBody is a valid authoring body for a subscription; the name prefixes the endpoint
// path so repeated creates do not collide.
func webhookBody(name string) map[string]any {
	return map[string]any{
		"url":         "https://example.com/" + name + fmt.Sprint(time.Now().UnixNano()),
		"event_types": []string{events.TypeFeedStale, events.TypePolicyPublished},
	}
}

// evidenceBatch is one valid one-record intake body, distinct per prefix so two batches never
// collide on the intake key (source, source_event_id). The timestamp is fixed rather than
// generated: the skew bound refuses a record from the future, and a deterministic clock keeps
// the body valid however long the test takes.
func evidenceBatch(prefix string) map[string]any {
	return map[string]any{
		"records": []map[string]any{{
			"source":          "edr",
			"source_event_id": prefix + "-" + fmt.Sprint(time.Now().UnixNano()),
			"time":            "2026-12-22T09:00:00Z",
			"type":            "alert",
			"severity":        "high",
			"entities":        []map[string]any{{"type": "domain", "value": prefix + ".evidence.example"}},
		}},
	}
}

// newFixtureEvidence is newFixture with a corner of the intake policy pinned, so a test can
// observe what a tight bound produces without flooding the shipped defaults: the 429 a spent
// bucket answers is the operator's own rate being enforced, not a server failure.
func newFixtureEvidence(t *testing.T, policy app.EvidencePolicy) *fixture {
	t.Helper()
	return newFixtureFull(t, true, true, 128, func(d *app.Deps) { d.EvidencePolicy = policy })
}

// TestCreateFeedDialectRegistration pins the registration contract for dialects. A caller
// that omits the field, or sends the empty string, is stored as hosts - the shape an omitted
// dialect means - and a spelling an earlier build could store still syncs through the alias,
// which the adapter tests cover. A dialect this build cannot parse is refused at registration
// instead of being stored as a feed that can never sync.
func TestCreateFeedDialectRegistration(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(map[string]any)
		status  int
		dialect string
	}{
		{"omitted", func(b map[string]any) { delete(b, "dialect") }, http.StatusCreated, "hosts"},
		{"empty string", func(b map[string]any) { b["dialect"] = "" }, http.StatusCreated, "hosts"},
		{"unknown", func(b map[string]any) { b["dialect"] = "csv" }, http.StatusUnprocessableEntity, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			body := feedBody("dialect-" + tc.name)
			tc.mutate(body)
			code, raw, _ := f.do(t, http.MethodPost, "/api/v1/feeds", f.tokens["admin"], body)
			if code != tc.status {
				t.Fatalf("POST /feeds = %d (%s), want %d", code, truncate(raw), tc.status)
			}
			var got struct {
				ID      string `json:"id"`
				Dialect string `json:"dialect"`
			}
			if tc.status == http.StatusCreated {
				if err := json.Unmarshal(raw, &got); err != nil {
					t.Fatalf("decode feed: %v", err)
				}
				if got.Dialect != tc.dialect {
					t.Fatalf("stored dialect = %q, want %q", got.Dialect, tc.dialect)
				}
			}
			feeds, err := f.store.ListFeeds(context.Background())
			if err != nil {
				t.Fatalf("ListFeeds: %v", err)
			}
			stored := false
			for _, feed := range feeds {
				if feed.Name == "dialect-"+tc.name {
					stored = true
					if tc.status != http.StatusCreated {
						t.Fatalf("a refused dialect was still stored: %+v", feed)
					}
				}
			}
			if stored != (tc.status == http.StatusCreated) {
				t.Fatalf("feed stored = %v, want %v", stored, tc.status == http.StatusCreated)
			}
		})
	}
}

// routeFixture resolves a table pattern to a concrete path and body for one call.
type routeFixture struct {
	path   string
	body   any
	status int // expected success status for an authorized caller
}

func (f *fixture) fixtureFor(t *testing.T, pattern, method string) routeFixture {
	t.Helper()
	switch pattern {
	case "/api/v1/auth/tokens":
		if method == "POST" {
			return routeFixture{path: pattern, body: map[string]any{"agent_id": "matrix-new"}, status: 201}
		}
		return routeFixture{path: pattern, status: 200}
	case "/api/v1/auth/tokens/{id}":
		return routeFixture{path: "/api/v1/auth/tokens/" + f.createDisposableToken(t), status: 204}
	case "/api/v1/feeds":
		if method == "POST" {
			return routeFixture{path: pattern, body: feedBody("matrix-" + fmt.Sprint(time.Now().UnixNano())), status: 201}
		}
		return routeFixture{path: pattern, status: 200}
	case "/api/v1/feeds/{id}":
		if method == "DELETE" {
			return routeFixture{path: "/api/v1/feeds/" + f.createDisposableFeed(t), body: map[string]any{"confirm": true}, status: 204}
		}
		return routeFixture{path: "/api/v1/feeds/" + f.feed, status: 200}
	case "/api/v1/feeds/{id}/sync":
		return routeFixture{path: "/api/v1/feeds/" + f.feed + "/sync", status: 502}
	case "/api/v1/policies":
		if method == "POST" {
			return routeFixture{path: pattern, body: policyBody("matrix-" + fmt.Sprint(time.Now().UnixNano())), status: 201}
		}
		return routeFixture{path: pattern, status: 200}
	case "/api/v1/policies/{id}":
		switch method {
		case "DELETE":
			return routeFixture{path: "/api/v1/policies/" + f.createDisposablePolicy(t), body: map[string]any{"confirm": true}, status: 204}
		case "PUT":
			return routeFixture{path: "/api/v1/policies/" + f.policy, body: policyBody("fixture-updated"), status: 200}
		}
		return routeFixture{path: "/api/v1/policies/" + f.policy, status: 200}
	case "/api/v1/policies/{id}/revert":
		return routeFixture{path: "/api/v1/policies/" + f.policy + "/revert", body: map[string]any{"version": 1}, status: 200}
	case "/api/v1/policies/{id}/test":
		// The probe needs a live rule table; this fixture has none, so the service returns
		// the stored status unchanged and claims nothing. The probe path itself is proved in
		// internal/app, where a real loader is wired.
		return routeFixture{path: "/api/v1/policies/" + f.policy + "/test", status: 200}
	case "/api/v1/stats":
		return routeFixture{path: pattern, status: 200}
	case "/api/v1/domains/{domain}/clients":
		// The fixture's own bootstrap query was ads.example.com from client c1, so the
		// matrix observes a 200 over a real (one-client) answer rather than an empty one.
		return routeFixture{path: "/api/v1/domains/ads.example.com/clients", status: 200}
	case "/api/v1/approvals":
		return routeFixture{path: pattern, status: 200}
	case "/api/v1/approvals/{id}/decide":
		p, err := f.app.Policies.CreatePolicy(f.adminCtx(), policy.PolicySpec{
			Name: "approval-" + fmt.Sprint(time.Now().UnixNano()), Mode: policy.ModeEnforce,
			Rules: []policy.Rule{{Pattern: "a.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
		})
		if err != nil {
			t.Fatalf("approval policy: %v", err)
		}
		page, err := f.app.Approvals.ListApprovals(f.adminCtx(), app.ApprovalFilter{State: "pending"})
		if err != nil {
			t.Fatalf("approvals: %v", err)
		}
		for _, a := range page.Approvals {
			if a.ObjectID == p.ID {
				return routeFixture{path: "/api/v1/approvals/" + a.ID + "/decide",
					body: map[string]any{"approve": true}, status: 400}
			}
		}
		t.Fatalf("no pending approval for %s", p.ID)
	case "/api/v1/policies/preview":
		return routeFixture{path: pattern, body: policyBody("preview"), status: 200}
	case "/api/v1/publish/revert":
		// Revert to the generation the policy store currently agrees with: with active policies
		// that would compile back anything the target lacks, this route refuses on purpose.
		status, err := f.app.Intelligence.PublishStatus(f.adminCtx())
		if err != nil {
			t.Fatalf("publish status: %v", err)
		}
		return routeFixture{path: pattern, body: map[string]any{"generation": status.Generation, "confirm": true}, status: 200}
	case "/api/v1/queries/{id}":
		return routeFixture{path: fmt.Sprintf("/api/v1/queries/%d", f.query), status: 200}
	case "/api/v1/findings":
		return routeFixture{path: pattern, status: 200}
	case "/api/v1/findings/{id}":
		return routeFixture{path: "/api/v1/findings/" + f.finding, status: 200}
	case "/api/v1/findings/{id}/status":
		// Acknowledging the fixture finding is repeatable: an acknowledged finding may be
		// acknowledged again, and the route's other observed statuses (403 for a read
		// credential, 404 for an unknown id) do not consume the transition.
		return routeFixture{path: "/api/v1/findings/" + f.finding + "/status",
			body: map[string]any{"status": "acknowledged"}, status: 200}
	case "/api/v1/findings/{id}/expected":
		return routeFixture{path: "/api/v1/findings/" + f.createDisposableFinding(t, "c-expected") + "/expected",
			body: map[string]any{"note": "a known appliance"}, status: 201}
	case "/api/v1/expected-findings":
		return routeFixture{path: pattern, status: 200}
	case "/api/v1/expected-findings/{id}":
		m, err := f.app.Findings.MarkFindingExpected(f.adminCtx(), f.createDisposableFinding(t, "c-removed"),
			app.FindingExpectation{Note: "a known appliance"})
		if err != nil {
			t.Fatalf("disposable mark: %v", err)
		}
		return routeFixture{path: "/api/v1/expected-findings/" + m.ID, status: 204}
	case "/api/v1/events":
		// follow=0 answers the retained backlog and closes: a test must not hold a stream
		// open, and the live path is covered by the MCP/REST delivery tests.
		return routeFixture{path: "/api/v1/events?follow=0", status: 200}
	case "/api/v1/audit/{id}":
		page, err := f.app.Audit.ListAudit(f.adminCtx(), audit.Filter{})
		if err != nil || len(page.Entries) == 0 {
			t.Fatalf("audit fixture: %v", err)
		}
		return routeFixture{path: "/api/v1/audit/" + page.Entries[0].ID, status: 200}
	case "/api/v1/webhooks":
		if method == "POST" {
			return routeFixture{path: pattern, body: webhookBody("matrix-"), status: 201}
		}
		return routeFixture{path: pattern, status: 200}
	case "/api/v1/webhooks/{id}":
		if method == "DELETE" {
			return routeFixture{path: "/api/v1/webhooks/" + f.createDisposableWebhook(t), status: 204}
		}
		return routeFixture{path: "/api/v1/webhooks/" + f.webhook, status: 200}
	case "/api/v1/webhooks/{id}/deliveries":
		return routeFixture{path: "/api/v1/webhooks/" + f.webhook + "/deliveries", status: 200}
	case "/api/v1/evidence":
		return routeFixture{path: pattern, body: evidenceBatch("matrix"), status: 200}
	}
	return routeFixture{path: pattern, status: 200}
}
