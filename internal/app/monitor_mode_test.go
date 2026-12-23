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
	"fmt"
	"os"
	"path/filepath"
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
		Webhooks:    store,
		Evidence:    store,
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

// plantBuggedSnapshot writes a stored generation carrying a monitor-owned rule, the shape
// every generation published while monitor policies still compiled has. The fixed compiler
// never writes such a file, so the test writes it directly, through the same compile and
// envelope the writer uses.
func plantBuggedSnapshot(t *testing.T, comp *ingest.Compiler, monitorPolicyID string, rules ...policy.Rule) {
	t.Helper()
	var planted []policy.Rule
	for _, r := range rules {
		r.PolicyID = monitorPolicyID
		if r.Priority == 0 {
			r.Priority = 10
		}
		id, err := policy.RuleID(r)
		if err != nil {
			t.Fatalf("derive rule id for %s: %v", r.Pattern, err)
		}
		r.ID = id
		planted = append(planted, r)
	}
	set, err := policy.Compile(policy.CompileSpec{
		Generation: 1, Compiler: "0.1.0", CompiledAt: time.Now().UTC(), Rules: planted,
	})
	if err != nil {
		t.Fatalf("compile planted generation: %v", err)
	}
	body, err := json.Marshal(policy.SnapshotFile{
		FormatVersion: 2, Compiler: "0.1.0", WrittenAt: time.Now().UTC(), Set: *set,
	})
	if err != nil {
		t.Fatalf("marshal planted snapshot: %v", err)
	}
	plant := filepath.Join(comp.SnapshotDir(), fmt.Sprintf("snapshot-%020d.json", uint64(1)))
	if err := os.WriteFile(plant, body, 0o644); err != nil {
		t.Fatalf("plant snapshot: %v", err)
	}
}

// TestPreviewRevertAppliesTheRevertFilterToMonitorRules holds the preview to the revert's
// semantics on the generation that matters: one stored before monitor policies were
// excluded from the rule table. The dry run must show the diff the revert would actually
// publish, so a monitor-owned rule in the stored generation never appears as something the
// revert restores. Before the fix the preview promised exactly the re-application the
// revert then performed.
func TestPreviewRevertAppliesTheRevertFilterToMonitorRules(t *testing.T) {
	ctx := context.Background()
	svcs, store, admin, comp := monitorHarness(t, &probeEngine{})

	seedPolicy(t, store, "watched", "monitor", []policy.Rule{{
		Pattern: "mon.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}})
	plantBuggedSnapshot(t, comp, "pol-watched", policy.Rule{
		Pattern: "mon.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	})

	// A publish moves past the planted generation so the diff has a live side to compare
	// against; the fixed compile publishes nothing for the monitor policy.
	if _, err := comp.Compile(ctx); err != nil {
		t.Fatalf("compile: %v", err)
	}
	diff, err := svcs.Policies.PreviewRevert(probeCtx(ctx, admin), 1)
	if err != nil {
		t.Fatalf("preview revert to generation 1: %v", err)
	}
	for _, added := range diff.Added {
		if added.Pattern == "mon.example.com" {
			t.Fatalf("preview promises to restore %s: the dry run must show what the revert would publish, and a revert never republishes monitor rules", added.Pattern)
		}
	}
	if len(diff.Added) != 0 {
		t.Fatalf("preview added = %+v, want none: the planted generation's only rule is monitor-owned and the live side is empty", diff.Added)
	}
}

// TestTestPolicyMapsLegacyStampsOnMonitorRows pins the read on rows the bug window already
// stamped: a monitor policy marked verified_blocking back when its rules compiled and
// blocked. The read cannot rewrite history, but it must not report the stamp as a live
// claim either — the state says what the mode makes possible and the detail names the
// stamp it came from.
func TestTestPolicyMapsLegacyStampsOnMonitorRows(t *testing.T) {
	ctx := context.Background()
	svcs, store, admin, _ := monitorHarness(t, &probeEngine{})

	stamped := time.Now().UTC()
	if _, err := store.CreatePolicy(ctx, storage.PolicyRow{
		ID: "pol-stamped", Name: "stamped", Mode: "monitor", Priority: 10, State: "active", Version: 1,
		RulesJSON: ` [{"pattern":"mon.example.com","match":"subdomains","action":"nxdomain"}]`,
		CreatedAt: stamped, UpdatedAt: stamped, CreatedBy: "agent-1",
		Enforcement: policy.EnforcementVerifiedBlocking.String(), EnfGeneration: 5,
		VerifiedAt: &stamped, EnfDetail: "probe observed nxdomain at generation 5",
	}); err != nil {
		t.Fatalf("seed stamped monitor row: %v", err)
	}

	status, err := svcs.Policies.TestPolicy(probeCtx(ctx, admin), "pol-stamped", "")
	if err != nil {
		t.Fatalf("TestPolicy on a stamped monitor row: %v", err)
	}
	if status.State != policy.EnforcementAccepted {
		t.Fatalf("state = %s, want accepted: the states a monitor policy can carry are unknown and accepted, and %s claims a probe verified blocking the mode never enforces", status.State, status.State)
	}
	if !strings.Contains(status.Detail, policy.EnforcementVerifiedBlocking.String()) {
		t.Fatalf("detail = %q, want it to name the stored stamp it mapped away", status.Detail)
	}
	if !strings.Contains(status.Detail, "monitor") {
		t.Fatalf("detail = %q, want it to name monitor mode as the reason nothing was verified", status.Detail)
	}
	if !status.VerifiedAt.IsZero() {
		t.Fatalf("verified_at = %v on a mapped stamp, want zero: accepted has no probe behind it", status.VerifiedAt)
	}
	// The read maps, it does not migrate: the stored row keeps the stamp as evidence of
	// what the bug window did.
	row, err := store.GetPolicy(ctx, "pol-stamped")
	if err != nil {
		t.Fatalf("get stamped row: %v", err)
	}
	if row.Enforcement != policy.EnforcementVerifiedBlocking.String() {
		t.Fatalf("stored enforcement = %s, want it untouched: the mapping is a read-side truth, not a migration", row.Enforcement)
	}
}

// TestPublishLeavesMonitorRowsAtTheirAuthoredState holds the status half of the state
// machine. Publishing stamps every active enforce policy with the generation-level
// outcome, and a monitor policy must stay out of that: its rules never reach the engine,
// so stamped loaded_by_engine would claim the engine holds rules it does not. A row
// already stamped by the bug window keeps its stamp in storage — the read maps it, it does
// not migrate — and the status view renders both rows at the states the mode makes
// possible.
func TestPublishLeavesMonitorRowsAtTheirAuthoredState(t *testing.T) {
	ctx := context.Background()
	svcs, store, admin, _ := monitorHarness(t, &probeEngine{})

	seedPolicy(t, store, "fresh watch", "monitor", []policy.Rule{{
		Pattern: "mon.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}})
	seedPolicy(t, store, "stamped watch", "monitor", []policy.Rule{{
		Pattern: "stampedmon.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}})
	seedPolicy(t, store, "enforced", "enforce", []policy.Rule{{
		Pattern: "enf.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}})
	// The bug window's stamp on one monitor row: published generations used to write
	// loaded_by_engine onto every active policy, monitor rows included.
	if err := store.SetEnforcement(ctx, "pol-stamped watch", policy.EnforcementLoadedByEngine.String(), 4, time.Now().UTC(), ""); err != nil {
		t.Fatalf("stamp legacy monitor row: %v", err)
	}

	if _, err := svcs.Intelligence.Publish(probeCtx(ctx, admin)); err != nil {
		t.Fatalf("publish: %v", err)
	}
	fresh, err := store.GetPolicy(ctx, "pol-fresh watch")
	if err != nil {
		t.Fatalf("get fresh monitor row: %v", err)
	}
	if fresh.Enforcement != policy.EnforcementAccepted.String() {
		t.Fatalf("fresh monitor row stamped %s by the publish, want accepted: a generation-level outcome says nothing about a policy whose rules never reach the engine", fresh.Enforcement)
	}
	stamped, err := store.GetPolicy(ctx, "pol-stamped watch")
	if err != nil {
		t.Fatalf("get stamped monitor row: %v", err)
	}
	if stamped.Enforcement != policy.EnforcementLoadedByEngine.String() {
		t.Fatalf("stored stamp = %s, want it untouched: the publish must not rewrite history either", stamped.Enforcement)
	}

	status, err := svcs.Intelligence.PublishStatus(probeCtx(ctx, admin))
	if err != nil {
		t.Fatalf("publish status: %v", err)
	}
	byName := map[string]string{}
	for _, p := range status.Enforcement {
		byName[p.Name] = p.State
	}
	if byName["fresh watch"] != policy.EnforcementAccepted.String() {
		t.Fatalf("status shows fresh watch as %s, want accepted", byName["fresh watch"])
	}
	if byName["stamped watch"] != policy.EnforcementAccepted.String() {
		t.Fatalf("status shows stamped watch as %s, want accepted: a monitor row must not read as the engine holding rules it does not", byName["stamped watch"])
	}
	if byName["enforced"] != policy.EnforcementLoadedByEngine.String() {
		t.Fatalf("status shows enforced as %s, want loaded_by_engine: skipping monitor rows must not skip enforce ones", byName["enforced"])
	}
}
