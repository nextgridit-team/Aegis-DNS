package app_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// scopedEngine answers the unscoped question with allow and the tagged question with the block,
// which is what a scoped rule looks like from the outside: the rule covers one tag, and everyone
// else gets through. Probed with no tag, a scoped policy must not be reported as "allow" — that
// answer belongs to a source the policy does not cover.
type scopedEngine struct {
	tags []string
}

func (e *scopedEngine) Current() *policy.CompiledSet { return nil }
func (e *scopedEngine) Ready() bool                  { return true }
func (e *scopedEngine) PollOnce(ctx context.Context) dns.PollResult {
	return dns.PollResult{}
}
func (e *scopedEngine) Status() dns.EngineStatus { return dns.EngineStatus{} }
func (e *scopedEngine) LoadErrors() uint64       { return 0 }

func (e *scopedEngine) Verify(ctx context.Context, patterns []string, expected policy.Action) ([]dns.Verification, error) {
	return e.VerifyFor(ctx, patterns, expected, "", netip.Addr{})
}

func (e *scopedEngine) VerifyFor(_ context.Context, patterns []string, expected policy.Action, clientTag string, _ netip.Addr) ([]dns.Verification, error) {
	e.tags = append(e.tags, clientTag)
	out := make([]dns.Verification, 0, len(patterns))
	for _, p := range patterns {
		v := dns.Verification{Pattern: p, Expected: expected, Observed: policy.ActionAllow, Rcode: 0,
			Generation: 3, ProbedAt: time.Now().UTC(), OK: false, Detail: "engine returned allow"}
		if clientTag == "tag-br" {
			v.Observed = expected
			v.Rcode = 3
			v.OK = true
			v.Detail = ""
		}
		out = append(out, v)
	}
	return out, nil
}

// TestScopedPolicyTestProbesWithItsBoundTag is the data-plane agreement guard: the test route
// must ask the same question the resolver asks for the sources the policy covers. Removing the
// tag threading makes the probe ask the unscoped question, and a policy that blocks on the wire
// reports the allow an uncovered source would get.
// TestADisjointRuleScopeIsRefusedBeforeTheWrite is the wedge guard. A policy narrowed to one
// client and a rule narrowed to a different one can never match, so the compiler refuses the
// pair. Refusing it at publish time instead of at create means the row is stored, every later
// publish answers 500 for the whole installation, and the installation cannot be repaired
// through the API that wedged it. The refusal has to happen before the write, and nothing may
// be left behind.
func TestADisjointRuleScopeIsRefusedBeforeTheWrite(t *testing.T) {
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
	clients := config.NewClientIdentity([]config.ClientBinding{
		{ID: "br", Tag: "tag-br", Prefixes: []string{"203.0.113.0/24"}},
		{ID: "lab", Tag: "tag-lab", Prefixes: []string{"198.51.100.0/24"}},
	})
	comp := ingest.NewCompiler(store, t.TempDir(), "0.1.0", clients, now)
	svcs, err := app.New(app.Deps{
		Publisher: comp,
		Feeds:     store, Policies: store, Audit: store, Queries: store, Tokens: store,
		System: store, Auth: auth.NewManager(store, "", now), Approvals: store,
		Webhooks:    store,
		Evidence:    store,
		ApprovalTTL: time.Hour, Now: now, CompilerVersion: "0.1.0", Engine: &scopedEngine{},
		Clients: clients,
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	tok, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin, err := svcs.Auth.Authenticate(ctx, tok.Secret)
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}

	_, err = svcs.Policies.CreatePolicy(probeCtx(ctx, admin), policy.PolicySpec{
		Name: "disjoint-scope", Mode: policy.ModeMonitor, ClientIDs: []string{"br"},
		Rules: []policy.Rule{{
			Pattern: "disjoint.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain,
			Clients: []string{"tag-lab"},
		}},
	})
	if err == nil {
		t.Fatal("a rule scoped to a tag the policy's own scope cannot carry was accepted")
	}
	var appErr *app.Error
	if !errors.As(err, &appErr) || appErr.Code != app.CodeInvalidArgument {
		t.Fatalf("err = %v, want a 422 naming the rule", err)
	}
	if !strings.Contains(appErr.Field, "rules[0].clients") {
		t.Fatalf("field = %q, want the rule's clients named", appErr.Field)
	}
	if _, err := store.GetPolicy(ctx, "disjoint-scope"); !errors.Is(err, storage.ErrNoSuchPolicy) {
		t.Fatalf("the refused policy was stored anyway: %v", err)
	}

	// The installation still publishes: the refusal left nothing the compiler cannot read.
	if _, err := svcs.Policies.CreatePolicy(probeCtx(ctx, admin), policy.PolicySpec{
		Name: "still-publishable", Mode: policy.ModeMonitor,
		Rules: []policy.Rule{{Pattern: "ok.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	}); err != nil {
		t.Fatalf("a valid policy after the refusal: %v", err)
	}
}

// TestAnUnknownRuleTagIsRefusedBeforeTheWrite is the other half of the wedge guard. A rule tag no
// binding produces is refused by the compiler at publish, so accepting it at create stores a row
// that answers 500 for every later publish of the whole installation. The tag is a typo, so the
// refusal has to name it, at create, before anything is written.
func TestAnUnknownRuleTagIsRefusedBeforeTheWrite(t *testing.T) {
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
	clients := config.NewClientIdentity([]config.ClientBinding{
		{ID: "br", Tag: "tag-br", Prefixes: []string{"203.0.113.0/24"}},
		{ID: "lab", Tag: "tag-lab", Prefixes: []string{"198.51.100.0/24"}},
	})
	comp := ingest.NewCompiler(store, t.TempDir(), "0.1.0", clients, now)
	svcs, err := app.New(app.Deps{
		Publisher: comp,
		Feeds:     store, Policies: store, Audit: store, Queries: store, Tokens: store,
		System: store, Auth: auth.NewManager(store, "", now), Approvals: store,
		Webhooks:    store,
		Evidence:    store,
		ApprovalTTL: time.Hour, Now: now, CompilerVersion: "0.1.0", Engine: &scopedEngine{},
		Clients: clients,
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	tok, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin, err := svcs.Auth.Authenticate(ctx, tok.Secret)
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}

	_, err = svcs.Policies.CreatePolicy(probeCtx(ctx, admin), policy.PolicySpec{
		Name: "unknown-tag", Mode: policy.ModeMonitor,
		Rules: []policy.Rule{{
			Pattern: "unknown.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain,
			Clients: []string{"tag-nowhere"},
		}},
	})
	if err == nil {
		t.Fatal("a rule naming a tag no binding produces was accepted")
	}
	var appErr *app.Error
	if !errors.As(err, &appErr) || appErr.Code != app.CodeInvalidArgument {
		t.Fatalf("err = %v, want a 422 naming the tag", err)
	}
	if !strings.Contains(appErr.Field, "rules[0].clients") || !strings.Contains(appErr.Detail, "tag-nowhere") {
		t.Fatalf("field = %q, detail = %q, want the rule's clients and the tag named", appErr.Field, appErr.Detail)
	}
	if _, err := store.GetPolicy(ctx, "unknown-tag"); !errors.Is(err, storage.ErrNoSuchPolicy) {
		t.Fatalf("the refused policy was stored anyway: %v", err)
	}
	// And the installation still publishes, which is the whole point of refusing it.
	if _, err := svcs.Policies.CreatePolicy(probeCtx(ctx, admin), policy.PolicySpec{
		Name: "still-publishable-too", Mode: policy.ModeMonitor,
		Rules: []policy.Rule{{Pattern: "ok2.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	}); err != nil {
		t.Fatalf("a valid policy after the refusal: %v", err)
	}
}

func TestScopedPolicyTestProbesWithItsBoundTag(t *testing.T) {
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
	clients := config.NewClientIdentity([]config.ClientBinding{
		{ID: "br", Tag: "tag-br", Prefixes: []string{"203.0.113.0/24"}},
	})
	engine := &scopedEngine{}
	comp := ingest.NewCompiler(store, t.TempDir(), "0.1.0", clients, now)
	svcs, err := app.New(app.Deps{
		Publisher: comp,
		Feeds:     store, Policies: store, Audit: store, Queries: store, Tokens: store,
		System: store, Auth: auth.NewManager(store, "", now), Approvals: store,
		Webhooks:    store,
		Evidence:    store,
		ApprovalTTL: time.Hour, Now: now, CompilerVersion: "0.1.0", Engine: engine,
		Clients: clients,
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	adminTok, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin, err := svcs.Auth.Authenticate(ctx, adminTok.Secret)
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}

	pol, err := svcs.Policies.CreateTemporary(probeCtx(ctx, admin), policy.TempPolicySpec{
		PolicySpec: policy.PolicySpec{
			Name: "scoped-probe", Mode: policy.ModeEnforce, ClientIDs: []string{"br"},
			Rules: []policy.Rule{{Pattern: "scoped.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
		},
		TTL: time.Hour, IncidentID: "INC-1",
	})
	if err != nil {
		t.Fatalf("create temporary: %v", err)
	}

	status, err := svcs.Policies.TestPolicy(probeCtx(ctx, admin), pol.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if len(engine.tags) == 0 {
		t.Fatal("the probe never asked the rule table")
	}
	for _, tag := range engine.tags {
		if tag != "tag-br" {
			t.Fatalf("probed with tag %q, want the policy's bound tag tag-br (tags: %v)", tag, engine.tags)
		}
	}
	if status.Detail == "engine returned allow" {
		t.Fatalf("scoped policy reported the unscoped allow: %+v", status)
	}
	if status.State != policy.EnforcementVerifiedBlocking {
		t.Fatalf("state = %s, want verified_blocking: %+v", status.State, status)
	}
	if status.Generation != 3 {
		t.Fatalf("generation = %d, want the probed generation 3", status.Generation)
	}
	if !strings.Contains(status.Detail, "tag-br") {
		t.Fatalf("detail = %q, want the probed tag named on success too", status.Detail)
	}

	// A probe as a tag the policy does not cover is a read: it may observe an allow, but it
	// must not overwrite the verified enforcement the policy already holds.
	before, err := store.GetPolicy(ctx, pol.ID)
	if err != nil {
		t.Fatalf("read policy before uncovered probe: %v", err)
	}
	uncovered, err := svcs.Policies.TestPolicy(probeCtx(ctx, admin), pol.ID, "tag-lab")
	if err != nil {
		t.Fatalf("TestPolicy uncovered tag: %v", err)
	}
	if uncovered.State != policy.EnforcementFailed {
		t.Fatalf("uncovered probe state = %s, want the observed failed", uncovered.State)
	}
	if !strings.Contains(uncovered.Detail, "tag-lab") {
		t.Fatalf("uncovered probe detail = %q, want the probed tag named", uncovered.Detail)
	}
	after, err := store.GetPolicy(ctx, pol.ID)
	if err != nil {
		t.Fatalf("read policy after uncovered probe: %v", err)
	}
	if after.Enforcement != before.Enforcement || after.EnfGeneration != before.EnfGeneration ||
		after.EnfDetail != before.EnfDetail {
		t.Fatalf("a probe as an uncovered tag changed stored enforcement: before %+v, after %+v",
			before, after)
	}
}

// newScopedProbeFixture builds the smallest deployment that can answer a tagged probe: one client
// binding, one engine that blocks for its tag and allows for nobody else, and one admin credential.
func newScopedProbeFixture(t *testing.T) (*app.Services, *scopedEngine, context.Context) {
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
	clients := config.NewClientIdentity([]config.ClientBinding{
		{ID: "br", Tag: "tag-br", Prefixes: []string{"203.0.113.0/24"}},
	})
	engine := &scopedEngine{}
	comp := ingest.NewCompiler(store, t.TempDir(), "0.1.0", clients, now)
	svcs, err := app.New(app.Deps{
		Publisher: comp,
		Feeds:     store, Policies: store, Audit: store, Queries: store, Tokens: store,
		System: store, Auth: auth.NewManager(store, "", now), Approvals: store,
		Webhooks:    store,
		Evidence:    store,
		ApprovalTTL: time.Hour, Now: now, CompilerVersion: "0.1.0", Engine: engine,
		Clients: clients,
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	adminTok, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin, err := svcs.Auth.Authenticate(ctx, adminTok.Secret)
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	return svcs, engine, probeCtx(ctx, admin)
}

// TestRuleScopedTemporaryPolicyProbesWithItsGroup is the same agreement guard for the other shape
// of scope: a temporary block whose rule carries clients instead of the policy carrying
// client_ids, which is what policies.create accepts. Reading the tags from the policy row alone
// leaves this one probed with no tag — the question a source the rule does not cover asks — so a
// block the resolver is enforcing reads as "engine returned allow".
func TestRuleScopedTemporaryPolicyProbesWithItsGroup(t *testing.T) {
	svcs, engine, ctx := newScopedProbeFixture(t)

	pol, err := svcs.Policies.CreateTemporary(ctx, policy.TempPolicySpec{
		PolicySpec: policy.PolicySpec{
			Name: "rule-scoped-probe", Mode: policy.ModeEnforce,
			Rules: []policy.Rule{{
				Pattern: "rule-scoped.example.com", Match: policy.MatchSubdomains,
				Action: policy.ActionNXDomain, Clients: []string{"tag-br"},
			}},
		},
		TTL: time.Hour, IncidentID: "INC-2",
	})
	if err != nil {
		t.Fatalf("create temporary: %v", err)
	}

	status, err := svcs.Policies.TestPolicy(ctx, pol.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if len(engine.tags) == 0 {
		t.Fatal("the probe never asked the rule table")
	}
	for _, tag := range engine.tags {
		if tag != "tag-br" {
			t.Fatalf("probed with tag %q, want the rule's own tag tag-br (tags: %v)", tag, engine.tags)
		}
	}
	if status.State != policy.EnforcementVerifiedBlocking {
		t.Fatalf("state = %s, want verified_blocking: %+v", status.State, status)
	}
	if !strings.Contains(status.Detail, "tag-br") {
		t.Fatalf("detail = %q, want the probed tag named on success too", status.Detail)
	}
}
