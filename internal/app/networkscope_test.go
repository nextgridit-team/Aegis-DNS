package app_test

import (
	"context"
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

// netEngine is the verification double for network scope: it blocks for a source inside
// its prefix and allows everyone else, and it records every (tag, source) question it was
// asked so a test can assert the probe asked the question the resolver would answer.
type netEngine struct {
	asked []string
}

func (e *netEngine) Current() *policy.CompiledSet { return nil }
func (e *netEngine) Ready() bool                  { return true }
func (e *netEngine) PollOnce(_ context.Context) dns.PollResult {
	return dns.PollResult{}
}
func (e *netEngine) Status() dns.EngineStatus { return dns.EngineStatus{} }
func (e *netEngine) LoadErrors() uint64       { return 0 }

func (e *netEngine) Verify(ctx context.Context, patterns []string, expected policy.Action) ([]dns.Verification, error) {
	return e.VerifyFor(ctx, patterns, expected, "", netip.Addr{})
}

func (e *netEngine) VerifyFor(_ context.Context, patterns []string, expected policy.Action, clientTag string, source netip.Addr) ([]dns.Verification, error) {
	e.asked = append(e.asked, clientTag+"@"+source.String())
	out := make([]dns.Verification, 0, len(patterns))
	for _, p := range patterns {
		v := dns.Verification{Pattern: p, Expected: expected, Observed: policy.ActionAllow, Rcode: 0,
			Generation: 3, ProbedAt: time.Now().UTC(), OK: false, Detail: "engine returned allow"}
		if source.IsValid() && strings.HasPrefix(source.String(), "203.0.113.") {
			v.Observed = expected
			v.Rcode = 3
			v.OK = true
			v.Detail = ""
		}
		out = append(out, v)
	}
	return out, nil
}

// plainProber answers the unscoped question only — the shape of a rule table that
// predates scope, or a verification client that never learned to carry one.
type plainProber struct{}

func (plainProber) Verify(_ context.Context, patterns []string, expected policy.Action) ([]dns.Verification, error) {
	out := make([]dns.Verification, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, dns.Verification{Pattern: p, Expected: expected, Observed: expected, Rcode: 3,
			Generation: 3, ProbedAt: time.Now().UTC(), OK: true})
	}
	return out, nil
}

// TestNetworkScopedPolicyPublishes: a policy narrowed to a network must publish, and
// the published rule must carry the scope — the compiler intersects the policy's
// networks into every rule it holds, the same treatment client_ids get.
func TestNetworkScopedPolicyPublishes(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	h.activePolicy(t, policy.PolicySpec{
		Name: "scoped-net", Mode: policy.ModeEnforce, Priority: 50,
		Networks: []string{"192.0.2.0/24"},
		Rules:    []policy.Rule{{Pattern: "netscoped.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
	})
	pub, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish"))
	if err != nil {
		t.Fatalf("publish network-scoped policy: %v", err)
	}
	if pub.Rules != 1 {
		t.Fatalf("published rules = %d, want 1", pub.Rules)
	}
	rules := lastPublishedRules(t, h)
	if got := strings.Join(rules[0].Networks, ","); got != "192.0.2.0/24" {
		t.Fatalf("published rule networks = %q, want \"192.0.2.0/24\"", got)
	}
}

// TestPreviewReplaysTheSourcesTheRecordedTagImplies is the honest-replay guard for the
// live shape of the log: the data plane records the tag and not the address, so the
// preview replays the sample from the networks the tag's bindings declare. A rule
// scoped to those networks reports the history; a rule scoped elsewhere reports
// nothing, which is what the wire would do for that client.
func TestPreviewReplaysTheSourcesTheRecordedTagImplies(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	if _, err := h.store.RecordQuery(context.Background(), storage.QueryRow{
		At: time.Now().UTC(), ClientTag: "lab", Name: "net.example.com", QType: 1, Rcode: 0,
	}); err != nil {
		t.Fatalf("record query: %v", err)
	}
	scoped := policy.PolicySpec{
		Name: "candidate", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{
			Pattern: "net.example.com", Match: policy.MatchExact,
			Action: policy.ActionNXDomain, Networks: []string{"192.0.2.0/24"},
		}},
	}
	preview, err := h.services.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), scoped)
	if err != nil {
		t.Fatalf("preview the network-scoped candidate: %v", err)
	}
	if preview.MatchedQueries != 1 {
		t.Fatalf("preview matched %d queries, want 1 (the lab tag's binding sits in 192.0.2.0/24)", preview.MatchedQueries)
	}

	scoped.Rules[0].Networks = []string{"203.0.113.0/24"}
	preview, err = h.services.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), scoped)
	if err != nil {
		t.Fatalf("preview the out-of-scope candidate: %v", err)
	}
	if preview.MatchedQueries != 0 {
		t.Fatalf("preview matched %d queries, want 0 (no lab source sits in 203.0.113.0/24)", preview.MatchedQueries)
	}
}

// TestPreviewUsesTheBindingIDWhenTheRowCarriesOne is the same guard for the other shape
// of the log: a row that names the binding id is replayed from that binding's prefixes
// specifically, not from every binding sharing its tag.
func TestPreviewUsesTheBindingIDWhenTheRowCarriesOne(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	if _, err := h.store.RecordQuery(context.Background(), storage.QueryRow{
		At: time.Now().UTC(), ClientID: "c-lab", ClientTag: "lab", Name: "net.example.com", QType: 1, Rcode: 0,
	}); err != nil {
		t.Fatalf("record query: %v", err)
	}
	preview, err := h.services.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), policy.PolicySpec{
		Name: "candidate", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{
			Pattern: "net.example.com", Match: policy.MatchExact,
			Action: policy.ActionNXDomain, Networks: []string{"192.0.2.21/32"},
		}},
	})
	if err != nil {
		t.Fatalf("preview the network-scoped candidate: %v", err)
	}
	if preview.MatchedQueries != 1 {
		t.Fatalf("preview matched %d queries, want 1 (the row's binding declares 192.0.2.21/32)", preview.MatchedQueries)
	}
}

// TestNetworkScopedPolicyTestProbesFromItsScope is the data-plane agreement guard for
// network scope: the test route must ask the question a source inside the rule's prefix
// would ask, because a probe from no address is outside every network scope and would
// report the allow an uncovered source gets.
func TestNetworkScopedPolicyTestProbesFromItsScope(t *testing.T) {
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
	clients := config.NewClientIdentity(twoClients())
	engine := &netEngine{}
	comp := ingest.NewCompiler(store, t.TempDir(), "0.1.0", clients, now)
	svcs, err := app.New(app.Deps{
		Publisher: comp,
		Feeds:     store, Policies: store, Audit: store, Queries: store, Tokens: store,
		System: store, Auth: auth.NewManager(store, "", now), Approvals: store,
		ApprovalTTL: time.Hour, Now: now, CompilerVersion: "0.1.0", Engine: engine,
		Clients: clients, Webhooks: store, Evidence: store,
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
			Name: "net-probe", Mode: policy.ModeEnforce,
			Rules: []policy.Rule{{
				Pattern: "net.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain,
				Networks: []string{"203.0.113.0/24"},
			}},
		},
		TTL: time.Hour, IncidentID: "INC-NET",
	})
	if err != nil {
		t.Fatalf("create temporary: %v", err)
	}

	status, err := svcs.Policies.TestPolicy(probeCtx(ctx, admin), pol.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if len(engine.asked) == 0 {
		t.Fatal("the probe never asked the rule table")
	}
	for _, q := range engine.asked {
		if !strings.HasSuffix(q, "@203.0.113.0") {
			t.Fatalf("probed with %q, want the source 203.0.113.0 (base of the rule's prefix, questions: %v)", q, engine.asked)
		}
	}
	if status.State != policy.EnforcementVerifiedBlocking {
		t.Fatalf("state = %s, want verified_blocking: %+v", status.State, status)
	}
	if !strings.Contains(status.Detail, "203.0.113.0") {
		t.Fatalf("detail = %q, want the probed source named on success too", status.Detail)
	}
}

// TestNetworksSurviveUpdateAndRevert: the scope is stored content, so an update that
// changes it must persist the new scope and a revert must restore the old one — a
// revert that dropped the column would quietly widen a narrowed policy on every
// restore, which reads as a working revert from every other angle.
func TestNetworksSurviveUpdateAndRevert(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	ctx := h.ctx(h.admin, "POST /api/v1/policies")
	created, err := h.services.Policies.CreatePolicy(ctx, policy.PolicySpec{
		Name: "round-trip", Mode: policy.ModeEnforce, Priority: 40,
		Networks: []string{"203.0.113.0/24"},
		Rules:    []policy.Rule{{Pattern: "rt.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := strings.Join(created.Spec.Networks, ","); got != "203.0.113.0/24" {
		t.Fatalf("created networks = %q", got)
	}
	// An enforce policy is gated behind an approval before it can be edited; the
	// update is the case under test, so clear the gate rather than weaken the mode.
	approveAs(t, h, pendingApprovalID(t, h, created.ID))

	if _, err := h.services.Policies.UpdatePolicy(ctx, created.ID, policy.PolicySpec{
		Name: "round-trip", Mode: policy.ModeEnforce, Priority: 40,
		Networks: []string{"198.51.100.0/24"},
		Rules:    []policy.Rule{{Pattern: "rt.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
	}); err != nil {
		t.Fatalf("update: %v", err)
	}
	updated, err := h.services.Policies.GetPolicy(ctx, created.ID)
	if err != nil {
		t.Fatalf("get after update: %v", err)
	}
	if got := strings.Join(updated.Spec.Networks, ","); got != "198.51.100.0/24" {
		t.Fatalf("updated networks = %q, want \"198.51.100.0/24\"", got)
	}

	reverted, err := h.services.Policies.RevertPolicy(h.ctx(h.admin, "POST /api/v1/policies/"+created.ID+"/revert"),
		policy.PolicyVersionRef{PolicyID: created.ID, Version: 1})
	if err != nil {
		t.Fatalf("revert: %v", err)
	}
	if got := strings.Join(reverted.Spec.Networks, ","); got != "203.0.113.0/24" {
		t.Fatalf("reverted networks = %q, want the version-1 scope restored", got)
	}

	// And the restored scope is what a publish compiles: the row's column, not the
	// one the update wrote, is the scope the resolver serves after the revert.
	if _, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish")); err != nil {
		t.Fatalf("publish after revert: %v", err)
	}
	rules := lastPublishedRules(t, h)
	if got := strings.Join(rules[0].Networks, ","); got != "203.0.113.0/24" {
		t.Fatalf("published networks after revert = %q, want \"203.0.113.0/24\"", got)
	}
}

func TestPlainProberRefusesANetworkScopedProbe(t *testing.T) {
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
	clients := config.NewClientIdentity(twoClients())
	comp := ingest.NewCompiler(store, t.TempDir(), "0.1.0", clients, now)
	svcs, err := app.New(app.Deps{
		Publisher: comp,
		Feeds:     store, Policies: store, Audit: store, Queries: store, Tokens: store,
		System: store, Auth: auth.NewManager(store, "", now), Approvals: store,
		ApprovalTTL: time.Hour, Now: now, CompilerVersion: "0.1.0", Prober: plainProber{},
		Clients: clients, Webhooks: store, Evidence: store,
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
			Name: "net-refused", Mode: policy.ModeEnforce,
			Rules: []policy.Rule{{
				Pattern: "net.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain,
				Networks: []string{"203.0.113.0/24"},
			}},
		},
		TTL: time.Hour, IncidentID: "INC-NET2",
	})
	if err != nil {
		t.Fatalf("create temporary: %v", err)
	}

	status, err := svcs.Policies.TestPolicy(probeCtx(ctx, admin), pol.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if status.State != policy.EnforcementFailed {
		t.Fatalf("state = %s, want failed (a refused probe is not an observation): %+v", status.State, status)
	}
	if !strings.Contains(status.Detail, "network-scoped") {
		t.Fatalf("detail = %q, want it to name the refused question", status.Detail)
	}
}
