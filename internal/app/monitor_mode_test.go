package app_test

// Monitor mode promises observation without enforcement, and the compiler keeps that
// promise by never turning a monitor policy's rules into live rules. These tests hold the
// service layer to the same semantics: a monitor policy created through the API contributes
// no rules to the published set, policies.test never stamps verified_blocking on one (the
// block a probe would see on its patterns belongs to an enforce policy, not to it), and the
// preview diff treats mode the way the compiler does.

import (
	"context"
	"encoding/json"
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

// monitorHarness wires a real compiler behind the services, so every create publishes for
// real and the assertions are about what the published set carries.
func monitorHarness(t *testing.T, engine app.EngineView) (*app.Services, *storage.Store, app.Principal, *ingest.Compiler) {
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
	clients := config.NewClientIdentity(nil)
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
	tok, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin, err := svcs.Auth.Authenticate(ctx, tok.Secret)
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	return svcs, store, admin, comp
}

// seedPolicy stores an active policy row directly, for the cases where the stored state is
// the precondition rather than the thing under test. The row's id is derived from the name:
// the tests never address the row by id, only by the name the diff matches on.
func seedPolicy(t *testing.T, store *storage.Store, name, mode string, rules []policy.Rule) {
	t.Helper()
	body, err := json.Marshal(rules)
	if err != nil {
		t.Fatalf("marshal rules: %v", err)
	}
	now := time.Now().UTC()
	if _, err := store.CreatePolicy(context.Background(), storage.PolicyRow{
		ID: "pol-" + name, Name: name, Mode: mode, Priority: 10, State: "active", Version: 1,
		RulesJSON: string(body), CreatedAt: now, UpdatedAt: now,
		Enforcement: "accepted", CreatedBy: "agent-1",
	}); err != nil {
		t.Fatalf("seed policy %s: %v", name, err)
	}
}

// TestMonitorPoliciesNeverReachThePublishedSet creates a permanent and a temporary monitor
// policy through the API and holds the compiler to the promise: the published set carries
// the enforce policy's rule and none of theirs. Before the fix both monitor policies
// compiled into the set and blocked like enforce ones.
func TestMonitorPoliciesNeverReachThePublishedSet(t *testing.T) {
	ctx := context.Background()
	svcs, _, admin, comp := monitorHarness(t, &probeEngine{})

	if _, err := svcs.Policies.CreatePolicy(probeCtx(ctx, admin), policy.PolicySpec{
		Name: "watched", Mode: policy.ModeMonitor,
		Rules: []policy.Rule{{Pattern: "mon.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	}); err != nil {
		t.Fatalf("create monitor policy: %v", err)
	}
	if _, err := svcs.Policies.CreateTemporary(probeCtx(ctx, admin), policy.TempPolicySpec{
		PolicySpec: policy.PolicySpec{
			Name: "temp watched", Mode: policy.ModeMonitor,
			Rules: []policy.Rule{{Pattern: "tempmon.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
		},
		TTL: 30 * time.Minute, IncidentID: "INC-1",
	}); err != nil {
		t.Fatalf("create temporary monitor policy: %v", err)
	}

	published, err := comp.Compile(ctx)
	if err != nil {
		t.Fatalf("compile after monitor creates: %v", err)
	}
	if published.Rules != 0 {
		t.Fatalf("published %d rules, want 0: a monitor policy, permanent or temporary, must contribute no rules", published.Rules)
	}

	if _, err := svcs.Policies.CreateTemporary(probeCtx(ctx, admin), policy.TempPolicySpec{
		PolicySpec: policy.PolicySpec{
			Name: "enforced", Mode: policy.ModeEnforce,
			Rules: []policy.Rule{{Pattern: "enf.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
		},
		TTL: 30 * time.Minute, IncidentID: "INC-2",
	}); err != nil {
		t.Fatalf("create temporary enforce policy: %v", err)
	}
	published, err = comp.Compile(ctx)
	if err != nil {
		t.Fatalf("compile after enforce create: %v", err)
	}
	if published.Rules != 1 {
		t.Fatalf("published %d rules, want 1 (the enforce policy's): excluding monitor policies must not weaken enforcement", published.Rules)
	}
}

// TestTestPolicyNeverClaimsBlockingForAMonitorPolicy is the policies.test half. A monitor
// policy never reaches the rule table, so no probe can observe it blocking there: the block
// an enforce policy holds on the same name belongs to that policy, and stamping it onto the
// monitor row would date one policy with another's evidence. The probe engine here would
// report a block for the monitor's pattern - the test holds that the call never asks.
func TestTestPolicyNeverClaimsBlockingForAMonitorPolicy(t *testing.T) {
	ctx := context.Background()
	engine := &probeEngine{byPattern: map[string]dns.Verification{
		"shadow.example.com": {
			Pattern: "shadow.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionNXDomain,
			Rcode: 3, Generation: 5, OK: true, ProbedAt: time.Now().UTC(),
		},
	}}
	svcs, store, admin, _ := monitorHarness(t, engine)

	mon, err := svcs.Policies.CreatePolicy(probeCtx(ctx, admin), policy.PolicySpec{
		Name: "watched", Mode: policy.ModeMonitor,
		Rules: []policy.Rule{{Pattern: "shadow.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("create monitor policy: %v", err)
	}
	// An enforce policy holds the block the probe would see; it is the only writer of one.
	if _, err := svcs.Policies.CreateTemporary(probeCtx(ctx, admin), policy.TempPolicySpec{
		PolicySpec: policy.PolicySpec{
			Name: "z-enforced", Mode: policy.ModeEnforce,
			Rules: []policy.Rule{{Pattern: "shadow.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
		},
		TTL: 30 * time.Minute, IncidentID: "INC-3",
	}); err != nil {
		t.Fatalf("create temporary enforce policy: %v", err)
	}

	status, err := svcs.Policies.TestPolicy(probeCtx(ctx, admin), mon.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy on a monitor policy: %v", err)
	}
	if status.State == policy.EnforcementVerifiedBlocking {
		t.Fatalf("policies.test reported %s for a monitor policy: a probe's block on its patterns belongs to an enforce policy, not to it", status.State)
	}
	if !strings.Contains(status.Detail, "monitor") {
		t.Fatalf("detail = %q, want it to name monitor mode as the reason nothing was verified", status.Detail)
	}
	if len(engine.seen) != 0 {
		t.Fatalf("the probe ran anyway (saw %v): a monitor policy has nothing in the rule table to probe", engine.seen)
	}
	row, err := store.GetPolicy(ctx, mon.ID)
	if err != nil {
		t.Fatalf("get monitor row: %v", err)
	}
	if row.Enforcement == policy.EnforcementVerifiedBlocking.String() {
		t.Fatalf("stored enforcement = %s, want it untouched", row.Enforcement)
	}
}

// TestPreviewDiffTreatsModeLikeTheCompiler holds the preview to the compiler's semantics:
// the diff reports what a publish would write, so a monitor candidate contributes no rules
// (its diff against nothing is empty), an enforce candidate over a stored monitor policy is
// an add, and a monitor candidate over a stored enforce policy is a remove.
func TestPreviewDiffTreatsModeLikeTheCompiler(t *testing.T) {
	ctx := context.Background()
	svcs, store, admin, _ := monitorHarness(t, &probeEngine{})

	seedPolicy(t, store, "cand", "monitor", []policy.Rule{{
		Pattern: "shadow.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}})
	shadow := policy.PolicySpec{
		Name: "cand", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{Pattern: "shadow.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	}

	// An enforce candidate over a stored monitor policy: the stored rules never reached the
	// live set, so publishing this candidate adds its rule and removes nothing.
	preview, err := svcs.Policies.PreviewPolicy(probeCtx(ctx, admin), shadow)
	if err != nil {
		t.Fatalf("preview enforce over monitor: %v", err)
	}
	if len(preview.Diff.Added) != 1 || preview.Diff.Added[0].Pattern != "shadow.example.com" {
		t.Fatalf("enforce-over-monitor diff added = %+v, want the candidate's rule", preview.Diff.Added)
	}
	if len(preview.Diff.Removed) != 0 {
		t.Fatalf("enforce-over-monitor diff removed = %+v, want none: the stored monitor rules were never live", preview.Diff.Removed)
	}

	// A monitor candidate over the same stored monitor policy: neither side contributes
	// rules, so the diff is empty and the preview is the matching evidence alone.
	monitorCandidate := shadow
	monitorCandidate.Mode = policy.ModeMonitor
	preview, err = svcs.Policies.PreviewPolicy(probeCtx(ctx, admin), monitorCandidate)
	if err != nil {
		t.Fatalf("preview monitor over monitor: %v", err)
	}
	if len(preview.Diff.Added) != 0 || len(preview.Diff.Removed) != 0 || len(preview.Diff.Changed) != 0 {
		t.Fatalf("monitor-over-monitor diff = %+v, want empty", preview.Diff)
	}

	// A monitor candidate over a stored enforce policy: publishing it takes the enforce
	// rules out of the live set, and the diff has to say so.
	seedPolicy(t, store, "cand2", "enforce", []policy.Rule{{
		Pattern: "blocked.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}})
	preview, err = svcs.Policies.PreviewPolicy(probeCtx(ctx, admin), policy.PolicySpec{
		Name: "cand2", Mode: policy.ModeMonitor,
		Rules: []policy.Rule{{Pattern: "blocked.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("preview monitor over enforce: %v", err)
	}
	if len(preview.Diff.Removed) != 1 || preview.Diff.Removed[0].Pattern != "blocked.example.com" {
		t.Fatalf("monitor-over-enforce diff removed = %+v, want the enforce rule leaving the set", preview.Diff.Removed)
	}
	if len(preview.Diff.Added) != 0 {
		t.Fatalf("monitor-over-enforce diff added = %+v, want none: a monitor candidate adds no rules", preview.Diff.Added)
	}
}
