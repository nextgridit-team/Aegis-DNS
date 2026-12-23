package app_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// harness is a complete service stack over a temp store and snapshot directory: the same
// wiring aegisd performs, minus the listener.
type harness struct {
	store    *storage.Store
	services *app.Services
	compiler *ingest.Compiler
	dir      string
	bus      *events.Bus
	admin    app.Principal
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessAt(t, nil)
}

// newHarnessAt is newHarness with an injected clock, for expiry and generation-time tests.
func newHarnessAt(t *testing.T, clock func() time.Time) *harness {
	t.Helper()
	return newHarnessWith(t, clock, nil)
}

// newHarnessWith is newHarnessAt with a hook for the tests that need one dependency removed - a
// resolver process holds no retention store, and the status read has to say that rather than
// answer an empty one.
func newHarnessWith(t *testing.T, clock func() time.Time, tweak func(*app.Deps)) *harness {
	t.Helper()
	return newHarnessClients(t, clock, config.ClientIdentity{}, tweak)
}

// newHarnessWithClients is newHarness over a deployment that declares client bindings: one
// identity handed to both the compiler and the services, exactly as aegisd wires them from the
// resolver's configuration file.
func newHarnessWithClients(t *testing.T, bindings []config.ClientBinding) *harness {
	t.Helper()
	return newHarnessClients(t, nil, config.NewClientIdentity(bindings), nil)
}

// newHarnessClients is the one wiring: the injected clock, the client identity both the
// compiler and the services see, and the optional tweak the retention tests use to remove a
// dependency the process under test would not have.
func newHarnessClients(t *testing.T, clock func() time.Time, clients config.ClientIdentity, tweak func(*app.Deps)) *harness {
	t.Helper()
	return newHarnessDeps(t, clock, clients, tweak)
}

// newHarnessDeps is the builder behind both helpers. tweak may replace one wired seam — a syncer
// that fails, for instance — before the services are built, which is the only way to reach a
// condition the store cannot be made to produce from outside.
func newHarnessDeps(t *testing.T, clock func() time.Time, clients config.ClientIdentity, tweak func(*app.Deps)) *harness {
	t.Helper()
	ctx := context.Background()
	now := clock
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db", storage.WithClock(now))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	dir := t.TempDir()
	comp := ingest.NewCompiler(store, dir, "0.1.0", clients, now)
	manager := auth.NewManager(store, "", now)
	bus := events.NewBus(64)
	deps := app.Deps{
		Feeds: store, Policies: store, Audit: store, Queries: store,
		Tokens: store, System: store, Publisher: comp, Auth: manager,
		Syncer:      ingest.NewSyncer(store, ingest.NewFetcher("test"), ingest.NewHostsAdapter, now),
		Idempotency: store,
		Approvals:   store,
		Findings:    store,
		Webhooks:    store,
		Evidence:    store,
		Bus:         bus,
		Retention:   store,
		RetentionPolicy: app.RetentionPolicy{
			QueryWindow:   24 * time.Hour,
			AuditWindow:   0,
			FindingWindow: 30 * 24 * time.Hour,
			SweepInterval: time.Minute,
			BatchSize:     100,
		},
		ApprovalTTL: time.Hour,
		Clients:     clients,
		Now:         now, CompilerVersion: "0.1.0", MaxTempTTL: time.Hour,
	}
	if tweak != nil {
		tweak(&deps)
	}
	svcs, err := app.New(deps)
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	h := &harness{store: store, services: svcs, compiler: comp, dir: dir, bus: bus}
	// Bootstrap: no credential exists, so this is the one unauthenticated issue.
	issued, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap token: %v", err)
	}
	h.admin, err = svcs.Auth.Authenticate(ctx, issued.Secret)
	if err != nil {
		t.Fatalf("authenticate bootstrap: %v", err)
	}
	return h
}

func (h *harness) ctx(p app.Principal, route string) context.Context {
	ctx := app.WithPrincipal(context.Background(), p)
	ctx = app.WithTransport(ctx, "test")
	ctx = app.WithCall(ctx, app.CallInfo{Route: route, Method: routeMethod(route)})
	return ctx
}

func routeMethod(route string) string {
	if i := strings.IndexByte(route, ' '); i > 0 {
		return route[:i]
	}
	return ""
}

// activePolicy creates an enforce policy through the real M5 gate: the request lands
// pending_approval and a second admin approves it. Tests that need a live, compiled policy use
// this instead of bypassing the approval path.
func (h *harness) activePolicy(t *testing.T, spec policy.PolicySpec) policy.Policy {
	t.Helper()
	created, err := h.services.Policies.CreatePolicy(h.ctx(h.admin, "POST /api/v1/policies"), spec)
	if err != nil {
		t.Fatalf("create %q: %v", spec.Name, err)
	}
	if created.State == policy.PolicyActive {
		return created
	}
	page, err := h.services.Approvals.ListApprovals(h.ctx(h.admin, "GET /api/v1/approvals"), app.ApprovalFilter{State: "pending"})
	if err != nil {
		t.Fatalf("list approvals: %v", err)
	}
	approver := h.tokenFor(t, app.ScopeAdmin)
	for _, a := range page.Approvals {
		if a.ObjectID == created.ID {
			if _, err := h.services.Approvals.DecideApproval(h.ctx(approver, "POST /api/v1/approvals/x/decide"),
				a.ID, app.ApprovalDecision{Approve: true}); err != nil {
				t.Fatalf("approve %s: %v", created.ID, err)
			}
			got, err := h.services.Policies.GetPolicy(h.ctx(h.admin, "GET /api/v1/policies"), created.ID)
			if err != nil {
				t.Fatalf("reload %s: %v", created.ID, err)
			}
			return got
		}
	}
	t.Fatalf("no pending approval for %s", created.ID)
	return policy.Policy{}
}

func (h *harness) tokenFor(t *testing.T, scopes ...app.Scope) app.Principal {
	t.Helper()
	ctx := h.ctx(h.admin, "test issue")
	issued, err := h.services.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "agent", Scopes: scopes})
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	p, err := h.services.Auth.Authenticate(context.Background(), issued.Secret)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	return p
}

func TestFreshTokenIsReadOnly(t *testing.T) {
	h := newHarness(t)
	p := h.tokenFor(t) // no scopes requested
	if len(p.Scopes) != 1 || p.Scopes[0] != app.ScopeRead {
		t.Fatalf("fresh token scopes = %v, want [read]", p.Scopes)
	}
	_, err := h.services.Policies.CreatePolicy(h.ctx(p, "POST /api/v1/policies"), policy.PolicySpec{
		Name: "x", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{Pattern: "x.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	})
	if app.CodeOf(err) != app.CodeForbidden {
		t.Fatalf("create with read token: %v, want forbidden", err)
	}
}

func TestDenialIsAuditedWithScopeRouteAndToken(t *testing.T) {
	h := newHarness(t)
	p := h.tokenFor(t)
	spec := policy.PolicySpec{Name: "x", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{Pattern: "x.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}}}
	_, err := h.services.Policies.CreatePolicy(h.ctx(p, "POST /api/v1/policies"), spec)
	if app.CodeOf(err) != app.CodeForbidden {
		t.Fatalf("want forbidden, got %v", err)
	}
	page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{Outcome: audit.OutcomeDenied})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(page.Entries) != 1 {
		t.Fatalf("denied entries = %d, want 1", len(page.Entries))
	}
	e := page.Entries[0]
	if e.Scope != "admin" || e.Route != "POST /api/v1/policies" || e.TokenID != p.TokenID {
		t.Fatalf("denial entry missing facts: scope=%q route=%q token=%q", e.Scope, e.Route, e.TokenID)
	}
	if e.Action != "policy.create" || e.ObjectID != "x" {
		t.Fatalf("denial entry does not name the operation: action=%q object=%q", e.Action, e.ObjectID)
	}
}

func TestPreviewIsInert(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/policies/preview")
	// A recorded query gives the preview something to replay.
	if _, err := h.store.RecordQuery(context.Background(), storage.QueryRow{
		At: time.Now().UTC(), ClientID: "c1", Name: "ads.example.com", QType: 1, Rcode: 0,
	}); err != nil {
		t.Fatalf("record query: %v", err)
	}
	if _, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish")); err != nil {
		t.Fatalf("publish: %v", err)
	}
	before, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation before: %v", err)
	}
	policiesBefore, err := h.services.Policies.ListPolicies(h.ctx(h.admin, "GET /api/v1/policies"), app.PolicyFilter{})
	if err != nil {
		t.Fatalf("list before: %v", err)
	}
	preview, err := h.services.Policies.PreviewPolicy(ctx, policy.PolicySpec{
		Name: "candidate", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{Pattern: "ads.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if preview.MatchedQueries == 0 {
		t.Fatalf("preview matched nothing for a name in the query log: %+v", preview)
	}
	after, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after: %v", err)
	}
	if before.Generation != after.Generation {
		t.Fatalf("preview published a generation: %d -> %d", before.Generation, after.Generation)
	}
	policiesAfter, err := h.services.Policies.ListPolicies(h.ctx(h.admin, "GET /api/v1/policies"), app.PolicyFilter{})
	if err != nil {
		t.Fatalf("list after: %v", err)
	}
	if len(policiesAfter.Policies) != len(policiesBefore.Policies) {
		t.Fatalf("preview inserted a policy row: %d -> %d", len(policiesBefore.Policies), len(policiesAfter.Policies))
	}
}

func TestRevertAppendsVersion(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "policy")
	spec := func(name string, prio int32) policy.PolicySpec {
		return policy.PolicySpec{Name: name, Mode: policy.ModeEnforce, Priority: prio,
			Rules: []policy.Rule{{Pattern: name + ".example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}}}
	}
	created := h.activePolicy(t, spec("v1", 1))
	if created.Version != 1 {
		t.Fatalf("version = %d, want 1", created.Version)
	}
	for i := 2; i <= 3; i++ {
		if _, err := h.services.Policies.UpdatePolicy(ctx, created.ID, spec("v"+itoa(i), int32(i))); err != nil {
			t.Fatalf("update %d: %v", i, err)
		}
	}
	reverted, err := h.services.Policies.RevertPolicy(ctx, policy.PolicyVersionRef{PolicyID: created.ID, Version: 1})
	if err != nil {
		t.Fatalf("revert: %v", err)
	}
	if reverted.Version != 4 {
		t.Fatalf("reverted version = %d, want 4", reverted.Version)
	}
	if reverted.Spec.Name != "v1" || reverted.Spec.Priority != 1 {
		t.Fatalf("revert did not restore version-1 content: %+v", reverted.Spec)
	}
	// Create, two updates and the revert are four audited mutations of this policy.
	page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	entries := 0
	for _, e := range page.Entries {
		if e.ObjectID == created.ID &&
			(e.Action == "policy.create" || e.Action == "policy.update" || e.Action == "policy.revert") {
			entries++
		}
	}
	if entries != 4 {
		t.Fatalf("audit entries for %s = %d, want 4 (create, two updates and the revert)", created.ID, entries)
	}
}

func TestAuditChainVerifiesAndDetectsTamper(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "policy")
	for i := 0; i < 5; i++ {
		if _, err := h.services.Policies.CreatePolicy(ctx, policy.PolicySpec{
			Name: "p" + itoa(i), Mode: policy.ModeEnforce,
			Rules: []policy.Rule{{Pattern: "p" + itoa(i) + ".example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
		}); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	check, err := h.services.Audit.VerifyChain(h.ctx(h.admin, "GET /api/v1/audit/verify"), "", "")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !check.Intact || check.Entries < 6 {
		t.Fatalf("chain not intact: %+v", check)
	}
	// Deleting a row must break the chain at that offset: append-only is the property, not a
	// convention.
	if _, err := h.store.DB().Exec(`DELETE FROM audit_log WHERE seq = 3`); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	check, err = h.services.Audit.VerifyChain(h.ctx(h.admin, "GET /api/v1/audit/verify"), "", "")
	if err != nil {
		t.Fatalf("verify after tamper: %v", err)
	}
	if check.Intact {
		t.Fatal("chain reported intact after a row was deleted")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
