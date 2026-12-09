package app_test

import (
	"context"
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
	return e.VerifyFor(ctx, patterns, expected, "")
}

func (e *scopedEngine) VerifyFor(ctx context.Context, patterns []string, expected policy.Action, clientTag string) ([]dns.Verification, error) {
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
