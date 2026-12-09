package app_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

func respondCtx(t *testing.T, h *harness) context.Context {
	t.Helper()
	return h.ctx(h.tokenFor(t, app.ScopeRespond), "POST /api/v1/policies")
}

// TestRespondCreatesActiveEnforceTemporary is the fast path the contract now states: a respond
// credential creates an enforce temporary policy that is active immediately, with no approval,
// and it reaches the compiled set.
func TestRespondCreatesActiveEnforceTemporary(t *testing.T) {
	h := newHarness(t)
	genBefore, _ := h.compiler.LatestGeneration(context.Background())
	eventBefore := h.bus.Latest()

	created, err := h.services.Policies.CreateTemporary(respondCtx(t, h), policy.TempPolicySpec{
		PolicySpec: specFor("fast-enforce", "fast.example.com"),
		TTL:        time.Minute,
		IncidentID: "INC-1",
		Reason:     "stop the spike now",
	})
	if err != nil {
		t.Fatalf("respond temporary create: %v", err)
	}
	// The incident is the responder's provenance and must be readable back, not accepted and
	// dropped: an agent that cannot find the policy it created for an incident is not
	// operating.
	if created.IncidentID != "INC-1" || created.Reason != "stop the spike now" {
		t.Fatalf("created provenance = incident %q reason %q, want INC-1 / stop the spike now",
			created.IncidentID, created.Reason)
	}
	reread, err := h.services.Policies.GetPolicy(h.ctx(h.admin, "GET /api/v1/policies/"+created.ID), created.ID)
	if err != nil {
		t.Fatalf("read back temporary: %v", err)
	}
	if reread.IncidentID != "INC-1" || reread.Reason != "stop the spike now" {
		t.Fatalf("stored provenance = incident %q reason %q, want INC-1 / stop the spike now",
			reread.IncidentID, reread.Reason)
	}
	if !hasAudit(t, h, "policy.create_temporary", "fast-enforce", "allowed", "INC-1") {
		t.Fatal("the temporary create audit entry does not name the incident")
	}
	if created.State != policy.PolicyActive {
		t.Fatalf("temporary state = %s, want active", created.State)
	}
	if created.Spec.Mode != policy.ModeEnforce {
		t.Fatalf("temporary mode = %s, want enforce", created.Spec.Mode)
	}
	page, err := h.services.Approvals.ListApprovals(h.ctx(h.admin, "GET /api/v1/approvals"), app.ApprovalFilter{})
	if err != nil {
		t.Fatalf("approvals: %v", err)
	}
	for _, a := range page.Approvals {
		if a.ObjectID == created.ID {
			t.Fatalf("a temporary fast-path policy opened approval %s", a.ID)
		}
	}
	genAfter, _ := h.compiler.LatestGeneration(context.Background())
	if genAfter.Generation <= genBefore.Generation {
		t.Fatalf("temporary did not publish: %d -> %d", genBefore.Generation, genAfter.Generation)
	}
	if genAfter.Rules != 1 {
		t.Fatalf("compiled rules = %d, want 1", genAfter.Rules)
	}
	var announced bool
	for _, ev := range since(t, h, eventBefore) {
		if ev.Type != events.TypePolicyPublished {
			continue
		}
		var p struct {
			Generation uint64 `json:"generation"`
			Cause      string `json:"cause"`
			IncidentID string `json:"incident_id"`
		}
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			t.Fatalf("decode published payload: %v", err)
		}
		if p.Cause != "apply" || p.IncidentID != "INC-1" {
			t.Fatalf("policy.published provenance = cause %q incident %q, want apply / INC-1",
				p.Cause, p.IncidentID)
		}
		announced = true
	}
	if !announced {
		t.Fatal("the temporary create did not announce policy.published")
	}
}

// TestRespondCannotCreatePermanentEnforce keeps the other half of the boundary: the fast path is
// temporary only, so a responder's permanent request is refused 403.
func TestRespondCannotCreatePermanentEnforce(t *testing.T) {
	h := newHarness(t)
	_, err := h.services.Policies.CreatePolicy(respondCtx(t, h), specFor("perm-enforce", "perm.example.com"))
	if app.CodeOf(err) != app.CodeForbidden {
		t.Fatalf("respond permanent create = %v, want forbidden", err)
	}
}

// TestTemporaryExpiryDropsRules is the expiry claim: once expires_at has passed the policy stops
// contributing on the next compile and its name is free, while the stored state is not rewritten
// (expiry is a read filter; SetPolicyState remains the only transition writer).
func TestTemporaryExpiryDropsRules(t *testing.T) {
	clock := time.Now().UTC()
	h := newHarnessAt(t, func() time.Time { return clock })

	created, err := h.services.Policies.CreateTemporary(respondCtx(t, h), policy.TempPolicySpec{
		PolicySpec: specFor("expiring", "expiring.example.com"),
		TTL:        time.Hour,
		IncidentID: "INC-2",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	first, _ := h.compiler.LatestGeneration(context.Background())
	if first.Rules != 1 {
		t.Fatalf("rules before expiry = %d, want 1", first.Rules)
	}

	clock = clock.Add(2 * time.Hour)
	active, err := h.store.ActivePolicies(context.Background())
	if err != nil {
		t.Fatalf("active policies: %v", err)
	}
	if len(active) != 0 {
		t.Fatalf("active policies after expiry = %d, want 0", len(active))
	}
	pub, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish"))
	if err != nil {
		t.Fatalf("publish after expiry: %v", err)
	}
	if pub.Rules != 0 {
		t.Fatalf("published rules after expiry = %d, want 0", pub.Rules)
	}
	got, err := h.services.Policies.GetPolicy(h.ctx(h.admin, "GET /api/v1/policies"), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	// The row is not rewritten by a sweep, but the state an operator reads is derived from the
	// same deadline the resolver filters on, so it reports what enforcement does.
	if got.State != policy.PolicyExpired {
		t.Fatalf("reported state after expiry = %s, want expired", got.State)
	}
}

// TestTemporaryNameHeldThenFreed is the name rule meeting the TTL: while the temporary is active
// a second activation cannot take its name; after expiry the name is free and that activation
// succeeds.
func TestTemporaryNameHeldThenFreed(t *testing.T) {
	clock := time.Now().UTC()
	h := newHarnessAt(t, func() time.Time { return clock })
	name := "shared-name"

	// A pending permanent request first: it is not active, so the temporary may take the name.
	pending, err := h.services.Policies.CreatePolicy(h.ctx(h.admin, "POST /api/v1/policies"), specFor(name, "shared.example.com"))
	if err != nil {
		t.Fatalf("pending create: %v", err)
	}
	temp, err := h.services.Policies.CreateTemporary(respondCtx(t, h), policy.TempPolicySpec{
		PolicySpec: specFor(name, "shared.example.com"),
		TTL:        time.Hour,
		IncidentID: "INC-3",
	})
	if err != nil {
		t.Fatalf("temporary create: %v", err)
	}
	apr := pendingApprovalID(t, h, pending.ID)

	second := h.tokenFor(t, app.ScopeAdmin)
	_, err = h.services.Approvals.DecideApproval(h.ctx(second, "POST /api/v1/approvals/x/decide"),
		apr, app.ApprovalDecision{Approve: true})
	if app.CodeOf(err) != app.CodeConflict {
		t.Fatalf("activation while the temporary holds the name = %v, want conflict", err)
	}
	if n := activeNamed(t, h, name); n != 1 {
		t.Fatalf("active rows named %q = %d, want 1 (the temporary)", name, n)
	}

	clock = clock.Add(2 * time.Hour)
	if _, err := h.services.Approvals.DecideApproval(h.ctx(second, "POST /api/v1/approvals/x/decide"),
		apr, app.ApprovalDecision{Approve: true}); err != nil {
		t.Fatalf("activation after expiry: %v", err)
	}
	if n := activeNamed(t, h, name); n != 1 {
		t.Fatalf("active rows named %q after activation = %d, want 1", name, n)
	}
	got, err := h.services.Policies.GetPolicy(h.ctx(h.admin, "GET /api/v1/policies"), pending.ID)
	if err != nil || got.State != policy.PolicyActive {
		t.Fatalf("pending policy after expiry activation = %v/%s, want active", err, got.State)
	}
	if temp.State != policy.PolicyActive {
		t.Fatalf("temporary state changed unexpectedly: %s", temp.State)
	}
}
