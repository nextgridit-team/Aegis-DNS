package app_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func specFor(name, pattern string) policy.PolicySpec {
	return policy.PolicySpec{
		Name: name, Mode: policy.ModeEnforce, Priority: 10,
		Rules: []policy.Rule{{Pattern: pattern, Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	}
}

// TestPreviewDiffIgnoresIDsAndIsInert is M3 criterion 4 plus D65: the diff compares
// content, so a regenerated ID is not a change, and the preview writes nothing.
func TestPreviewDiffIgnoresIDsAndIsInert(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")
	created, err := h.services.Policies.CreatePolicy(ctx, specFor("diff", "ads.example.com"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	auditBefore, err := h.store.AuditCount(context.Background())
	if err != nil {
		t.Fatalf("audit count: %v", err)
	}
	genBefore, _ := h.compiler.LatestGeneration(context.Background())

	same, err := h.services.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), specFor("diff", "ads.example.com"))
	if err != nil {
		t.Fatalf("preview same: %v", err)
	}
	if len(same.Diff.Added)+len(same.Diff.Removed)+len(same.Diff.Changed) != 0 {
		t.Fatalf("identical content reported a diff: %+v", same.Diff)
	}

	changedSpec := specFor("diff", "ads.example.com")
	changedSpec.Rules[0].Match = policy.MatchExact
	changed, err := h.services.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), changedSpec)
	if err != nil {
		t.Fatalf("preview changed: %v", err)
	}
	if len(changed.Diff.Changed) != 1 || len(changed.Diff.Added) != 0 || len(changed.Diff.Removed) != 0 {
		t.Fatalf("match change = %+v, want one Changed", changed.Diff)
	}
	if changed.Diff.Changed[0].Pattern != "ads.example.com" {
		t.Fatalf("changed pattern = %q", changed.Diff.Changed[0].Pattern)
	}

	deleteDiff, err := h.services.Policies.PreviewDelete(h.ctx(h.admin, "POST /api/v1/policies/preview"), created.ID)
	if err != nil {
		t.Fatalf("preview delete: %v", err)
	}
	if len(deleteDiff.Removed) != 1 || deleteDiff.Removed[0].Pattern != "ads.example.com" {
		t.Fatalf("delete dry run = %+v, want one Removed", deleteDiff)
	}

	auditAfter, _ := h.store.AuditCount(context.Background())
	if auditAfter != auditBefore {
		t.Fatalf("preview wrote %d audit entries", auditAfter-auditBefore)
	}
	genAfter, _ := h.compiler.LatestGeneration(context.Background())
	if genAfter.Generation != genBefore.Generation {
		t.Fatalf("preview published a generation: %d -> %d", genBefore.Generation, genAfter.Generation)
	}
}

// TestTemporaryPolicyExpiresAndClamps is M3 criterion 5: TTL is mandatory, clamped to the
// configured maximum with the clamp reported, and the enforcement path stops including the
// rule after the deadline.
func TestTemporaryPolicyExpiresAndClamps(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	h := newHarnessAt(t, clock)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")

	if _, err := h.services.Policies.CreateTemporary(ctx, policy.TempPolicySpec{
		PolicySpec: specFor("temp", "temp.example.com"), TTL: 0, IncidentID: "inc-1",
	}); app.CodeOf(err) != app.CodeInvalidArgument {
		t.Fatalf("ttl=0 error = %v, want invalid_argument", err)
	}
	if _, err := h.services.Policies.CreateTemporary(ctx, policy.TempPolicySpec{
		PolicySpec: specFor("temp", "temp.example.com"), TTL: time.Minute,
	}); app.CodeOf(err) != app.CodeInvalidArgument {
		t.Fatalf("missing incident error = %v, want invalid_argument", err)
	}

	clamped, err := h.services.Policies.CreateTemporary(ctx, policy.TempPolicySpec{
		PolicySpec: specFor("clamped", "clamped.example.com"), TTL: 2 * time.Hour, IncidentID: "inc-2",
	})
	if err != nil {
		t.Fatalf("clamped create: %v", err)
	}
	if want := now.Add(time.Hour); !clamped.ExpiresAt.Equal(want) {
		t.Fatalf("clamped expires_at = %s, want %s", clamped.ExpiresAt, want)
	}
	if !strings.Contains(clamped.Enforcement.Detail, "clamped") {
		t.Fatalf("clamp not reported: %+v", clamped.Enforcement)
	}

	temp, err := h.services.Policies.CreateTemporary(ctx, policy.TempPolicySpec{
		PolicySpec: specFor("temp", "temp.example.com"), TTL: 30 * time.Minute, IncidentID: "inc-1", Reason: "incident",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if want := now.Add(30 * time.Minute); !temp.ExpiresAt.Equal(want) {
		t.Fatalf("expires_at = %s, want %s", temp.ExpiresAt, want)
	}

	before, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation before: %v", err)
	}
	if before.Rules == 0 {
		t.Fatal("temporary policy did not compile before expiry")
	}

	now = now.Add(31 * time.Minute)
	after, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish"))
	if err != nil {
		t.Fatalf("publish after expiry: %v", err)
	}
	if after.Rules != 1 {
		t.Fatalf("after expiry rules = %d, want the one still-live (clamped) policy", after.Rules)
	}
	rules, _, err := h.compiler.BuildRules(context.Background())
	if err != nil {
		t.Fatalf("build rules after expiry: %v", err)
	}
	for _, r := range rules {
		if r.Pattern == "temp.example.com" {
			t.Fatal("expired policy still compiled into the rule set")
		}
	}
}

// TestPublishEnforcementStateAndPreviousGeneration is M3 criterion 7: accepted becomes
// loaded_by_engine on a successful publish, a compile failure is failed, and the previous
// generation keeps serving.
func TestPublishEnforcementStateAndPreviousGeneration(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")
	created, err := h.services.Policies.CreatePolicy(ctx, specFor("state", "state.example.com"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Enforcement.State != policy.EnforcementAccepted {
		t.Fatalf("create state = %s, want accepted", created.Enforcement.State)
	}
	pub, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish"))
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	status, err := h.services.Intelligence.PublishStatus(h.ctx(h.admin, "GET /api/v1/publish"))
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.EnforcementStates[policy.EnforcementLoadedByEngine.String()] != 1 {
		t.Fatalf("enforcement states = %v, want one loaded_by_engine", status.EnforcementStates)
	}

	loader, err := dns.NewLoader(h.dir, 8, 1<<20, "0.1.0")
	if err != nil {
		t.Fatalf("loader: %v", err)
	}
	first := loader.PollOnce(context.Background())
	if first.Generation != pub.Generation || loader.Current().Rules == nil {
		t.Fatalf("loader did not pick up generation %d: %+v", pub.Generation, first)
	}
	rulesBefore := len(loader.Current().Rules)

	// Seed a policy the compiler cannot decode; a publish must fail and the loader must keep
	// the generation it already has (D24: refused newer generations are staleness, not an
	// outage).
	if _, err := h.store.CreatePolicy(context.Background(), storage.PolicyRow{
		ID: "pol_bad", Name: "bad", Mode: "enforce", Priority: 1,
		RulesJSON: `[{"pattern":"bad.example.com","match":"bogus","action":"nxdomain"}]`,
		State:     "active", Version: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		Enforcement: "accepted",
	}); err != nil {
		t.Fatalf("seed bad policy: %v", err)
	}
	if _, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish")); err == nil {
		t.Fatal("publish with a bad policy succeeded")
	}
	failed, err := h.services.Intelligence.PublishStatus(h.ctx(h.admin, "GET /api/v1/publish"))
	if err != nil {
		t.Fatalf("status after failure: %v", err)
	}
	if failed.EnforcementStates[policy.EnforcementFailed.String()] == 0 {
		t.Fatalf("no failed state after a refused compile: %v", failed.EnforcementStates)
	}
	second := loader.PollOnce(context.Background())
	if second.Generation != first.Generation || len(loader.Current().Rules) != rulesBefore {
		t.Fatalf("refused generation replaced the live one: %+v", second)
	}
}

// TestIdempotencyReplaysPerCredential is M3.5 criterion 5: a repeated key returns the first
// result, the key is scoped to the credential that sent it, and the same key with a different
// body is refused instead of replayed.
func TestIdempotencyReplaysPerCredential(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")

	body := []byte(`{"id":"pol_original"}`)
	hash := fmt.Sprintf("%x", sha256.Sum256(body))
	if b, err := h.services.Idempotency.Begin(ctx, "key-1", hash); err != nil || b.Found || b.Conflict != "" {
		t.Fatalf("first begin = %+v err=%v", b, err)
	}
	if err := h.services.Idempotency.Complete(ctx, "key-1", 201, body); err != nil {
		t.Fatalf("complete: %v", err)
	}
	b, err := h.services.Idempotency.Begin(ctx, "key-1", hash)
	if err != nil || !b.Found {
		t.Fatalf("replay = %+v err=%v", b, err)
	}
	if b.Status != 201 || string(b.Body) != string(body) {
		t.Fatalf("replayed %d %s, want 201 %s", b.Status, b.Body, body)
	}

	// Same key, different intent: refuse, never answer with the original result.
	other := []byte(`{"id":"pol_corrected"}`)
	otherHash := fmt.Sprintf("%x", sha256.Sum256(other))
	b, err = h.services.Idempotency.Begin(ctx, "key-1", otherHash)
	if err != nil {
		t.Fatalf("different-body begin: %v", err)
	}
	if b.Found || b.Conflict == "" {
		t.Fatalf("different body under the same key = %+v, want a conflict and no replay", b)
	}

	// A different credential's identical key is a different scope, so it is a new key.
	second := h.tokenFor(t)
	if b, err := h.services.Idempotency.Begin(h.ctx(second, "POST /api/v1/policies"), "key-1", hash); err != nil || b.Found {
		t.Fatalf("other credential begin = %+v err=%v", b, err)
	}
	if _, err := h.services.Idempotency.Begin(ctx, "", hash); err == nil {
		t.Fatal("empty key was accepted")
	}
}

// TestIdempotencyOpenClaimRefuses is the double-apply guard at the service: a claim written
// before the effect, with no stored result, means the outcome is unknown. The retry must be
// refused, not treated as a fresh key.
func TestIdempotencyOpenClaimRefuses(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(`{}`)))

	if b, err := h.services.Idempotency.Begin(ctx, "crash-1", hash); err != nil || b.Found || b.Conflict != "" {
		t.Fatalf("claim = %+v err=%v", b, err)
	}
	// The effect would have run here; the process then dies before Complete.
	b, err := h.services.Idempotency.Begin(ctx, "crash-1", hash)
	if err != nil {
		t.Fatalf("retry begin: %v", err)
	}
	if b.Found || b.Conflict == "" {
		t.Fatalf("retry after an open claim = %+v, want a conflict", b)
	}
}

// TestRevertRulesetRestoresContent is M3 criterion 6's ruleset half and M3.5 criterion 7:
// reverting publishes forward to a new generation with the earlier content, and the revert
// is audited.
func TestRevertRulesetRestoresContent(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "policy")
	created, err := h.services.Policies.CreatePolicy(ctx, specFor("revert-me", "revert.example.com"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	first, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("first generation: %v", err)
	}
	if first.Rules != 1 {
		t.Fatalf("first generation rules = %d, want 1", first.Rules)
	}
	if err := h.services.Policies.DeletePolicy(ctx, created.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish")); err != nil {
		t.Fatalf("publish after delete: %v", err)
	}
	now, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after delete: %v", err)
	}
	if now.Rules != 0 {
		t.Fatalf("after delete rules = %d, want 0", now.Rules)
	}
	report, err := h.services.Policies.RevertRuleset(ctx, first.Generation)
	if err != nil {
		t.Fatalf("revert ruleset: %v", err)
	}
	if report.ToGeneration <= now.Generation {
		t.Fatalf("revert did not publish forward: %d -> %d", now.Generation, report.ToGeneration)
	}
	back, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after revert: %v", err)
	}
	if back.Rules != first.Rules || back.ContentHash != first.ContentHash {
		t.Fatalf("revert content = %d rules / %s, want %d / %s",
			back.Rules, back.ContentHash, first.Rules, first.ContentHash)
	}
	page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{Action: "generation.revert"})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if len(page.Entries) == 0 || page.Entries[0].Outcome != audit.OutcomeAllowed {
		t.Fatalf("revert was not audited as allowed: %+v", page.Entries)
	}
}

// TestPreviewRevertIsReadOnly is M3.5 criterion 5's revert dry run: a read-scope caller sees
// the diff a ruleset revert would apply, and the live generation does not move.
func TestPreviewRevertIsReadOnly(t *testing.T) {
	h := newHarness(t)
	admin := h.ctx(h.admin, "POST /api/v1/policies")
	if _, err := h.services.Policies.CreatePolicy(admin, specFor("revert-preview", "rp.example.com")); err != nil {
		t.Fatalf("create: %v", err)
	}
	first, err := h.compiler.LatestGeneration(context.Background())
	if err != nil || first.Generation == 0 {
		t.Fatalf("first generation: %+v err=%v", first, err)
	}
	if err := h.services.Policies.DeletePolicy(admin, ""); app.CodeOf(err) != app.CodeNotFound {
		t.Fatalf("delete with empty id = %v, want not_found", err)
	}
	created, err := h.services.Policies.ListPolicies(admin, app.PolicyFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var id string
	for _, p := range created.Policies {
		if p.Spec.Name == "revert-preview" {
			id = p.ID
		}
	}
	if id == "" {
		t.Fatal("created policy not found")
	}
	if err := h.services.Policies.DeletePolicy(admin, id); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish")); err != nil {
		t.Fatalf("publish after delete: %v", err)
	}
	before, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation before preview: %v", err)
	}
	read := h.ctx(h.tokenFor(t), "POST /api/v1/policies/preview")
	diff, err := h.services.Policies.PreviewRevert(read, first.Generation)
	if err != nil {
		t.Fatalf("preview revert: %v", err)
	}
	if len(diff.Added) != 1 || diff.Added[0].Pattern != "rp.example.com" {
		t.Fatalf("revert diff = %+v, want the deleted rule added back", diff)
	}
	after, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after preview: %v", err)
	}
	if after.Generation != before.Generation || after.ContentHash != before.ContentHash {
		t.Fatalf("preview revert published: %d/%s -> %d/%s",
			before.Generation, before.ContentHash, after.Generation, after.ContentHash)
	}
}

// TestPolicyNameUniqueAmongActive is D74: a name identifies at most one ACTIVE policy. Create
// and update both refuse with 409 naming the holder, the refusal mutates nothing, the attempt
// is audited, and a soft-deleted policy does not reserve its name.
func TestPolicyNameUniqueAmongActive(t *testing.T) {
	h := newHarness(t)
	createCtx := h.ctx(h.admin, "POST /api/v1/policies")

	first, err := h.services.Policies.CreatePolicy(createCtx, specFor("unique-name", "a.example.com"))
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	genBefore, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation before: %v", err)
	}

	// Create with an active name.
	_, err = h.services.Policies.CreatePolicy(createCtx, specFor("unique-name", "b.example.com"))
	if app.CodeOf(err) != app.CodeConflict {
		t.Fatalf("duplicate create = %v, want conflict", err)
	}
	if !strings.Contains(err.Error(), first.ID) {
		t.Fatalf("duplicate create refusal does not name %s: %v", first.ID, err)
	}
	if n := activeNamed(t, h, "unique-name"); n != 1 {
		t.Fatalf("active policies named unique-name after refusal = %d, want 1", n)
	}
	genAfter, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after: %v", err)
	}
	if genAfter.Generation != genBefore.Generation || genAfter.ContentHash != genBefore.ContentHash {
		t.Fatalf("refused create moved the generation: %+v -> %+v", genBefore, genAfter)
	}
	if !hasAudit(t, h, "policy.create", "unique-name", audit.OutcomeFailed, first.ID) {
		t.Fatal("refused create left no failed audit entry naming the holder")
	}

	// Update that renames onto an active name.
	second, err := h.services.Policies.CreatePolicy(createCtx, specFor("unique-other", "c.example.com"))
	if err != nil {
		t.Fatalf("second create: %v", err)
	}
	// Baseline after the legitimate second create, so the assertion isolates the refusal.
	genBefore, err = h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation before rename: %v", err)
	}
	updateCtx := h.ctx(h.admin, "PUT /api/v1/policies/"+second.ID)
	_, err = h.services.Policies.UpdatePolicy(updateCtx, second.ID, specFor("unique-name", "c.example.com"))
	if app.CodeOf(err) != app.CodeConflict {
		t.Fatalf("renaming update = %v, want conflict", err)
	}
	if !strings.Contains(err.Error(), first.ID) {
		t.Fatalf("renaming update refusal does not name %s: %v", first.ID, err)
	}
	var still string
	page, err := h.services.Policies.ListPolicies(createCtx, app.PolicyFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, p := range page.Policies {
		if p.ID == second.ID {
			still = p.Spec.Name
		}
	}
	if still != "unique-other" {
		t.Fatalf("refused rename left the policy named %q, want unique-other", still)
	}
	if n := activeNamed(t, h, "unique-name"); n != 1 {
		t.Fatalf("active policies named unique-name after refused rename = %d, want 1", n)
	}
	genAfter, err = h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after rename refusal: %v", err)
	}
	if genAfter.Generation != genBefore.Generation || genAfter.ContentHash != genBefore.ContentHash {
		t.Fatalf("refused rename moved the generation: %+v -> %+v", genBefore, genAfter)
	}
	if !hasAudit(t, h, "policy.update", second.ID, audit.OutcomeFailed, first.ID) {
		t.Fatal("refused rename left no failed audit entry naming the holder")
	}

	// A policy does not conflict with itself.
	if _, err := h.services.Policies.UpdatePolicy(updateCtx, second.ID, specFor("unique-other", "c.example.com")); err != nil {
		t.Fatalf("self-named update: %v", err)
	}

	// A soft-deleted policy does not reserve its name.
	if err := h.services.Policies.DeletePolicy(createCtx, first.ID); err != nil {
		t.Fatalf("delete first: %v", err)
	}
	if _, err := h.services.Policies.CreatePolicy(createCtx, specFor("unique-name", "d.example.com")); err != nil {
		t.Fatalf("create after soft delete: %v", err)
	}
	if n := activeNamed(t, h, "unique-name"); n != 1 {
		t.Fatalf("active policies named unique-name after re-create = %d, want 1", n)
	}
}

func activeNamed(t *testing.T, h *harness, name string) int {
	t.Helper()
	rows, err := h.store.ActivePolicies(context.Background())
	if err != nil {
		t.Fatalf("active policies: %v", err)
	}
	n := 0
	for _, r := range rows {
		if r.Name == name {
			n++
		}
	}
	return n
}

func hasAudit(t *testing.T, h *harness, action, objectID, outcome, reasonContains string) bool {
	t.Helper()
	page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{Action: action})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	for _, e := range page.Entries {
		if e.ObjectID == objectID && e.Outcome == outcome && strings.Contains(e.Reason, reasonContains) {
			return true
		}
	}
	return false
}
