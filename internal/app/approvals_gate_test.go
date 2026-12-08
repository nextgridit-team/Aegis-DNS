package app_test

import (
	"context"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func pendingApprovalID(t *testing.T, h *harness, policyID string) string {
	t.Helper()
	page, err := h.services.Approvals.ListApprovals(h.ctx(h.admin, "GET /api/v1/approvals"),
		app.ApprovalFilter{State: storage.ApprovalPending})
	if err != nil {
		t.Fatalf("list approvals: %v", err)
	}
	for _, a := range page.Approvals {
		if a.ObjectID == policyID {
			return a.ID
		}
	}
	t.Fatalf("no pending approval for %s", policyID)
	return ""
}

func approveAs(t *testing.T, h *harness, id string) {
	t.Helper()
	second := h.tokenFor(t, app.ScopeAdmin)
	if _, err := h.services.Approvals.DecideApproval(h.ctx(second, "POST /api/v1/approvals/x/decide"),
		id, app.ApprovalDecision{Approve: true}); err != nil {
		t.Fatalf("approve %s: %v", id, err)
	}
}

// TestRevertCannotActivatePendingPolicy pins that a revert never activates: revert writes active,
// so on a policy waiting for approval it would be a second way to activate without the second
// principal. It must refuse and name the approval; after that approval decides, the revert is
// allowed.
func TestRevertCannotActivatePendingPolicy(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")

	created, err := h.services.Policies.CreatePolicy(ctx, specFor("gate-revert", "gr.example.com"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.State != policy.PolicyPendingApproval {
		t.Fatalf("created state = %s, want pending_approval", created.State)
	}
	apr := pendingApprovalID(t, h, created.ID)
	genBefore, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation: %v", err)
	}

	_, err = h.services.Policies.RevertPolicy(h.ctx(h.admin, "POST /api/v1/policies/"+created.ID+"/revert"),
		policy.PolicyVersionRef{PolicyID: created.ID, Version: 1})
	if app.CodeOf(err) != app.CodeConflict {
		t.Fatalf("revert of a pending policy = %v, want conflict", err)
	}
	if !strings.Contains(err.Error(), "new policy") {
		t.Fatalf("refusal does not say how to proceed: %v", err)
	}
	if err := h.services.Policies.DeletePolicy(ctx, ""); app.CodeOf(err) != app.CodeNotFound {
		t.Fatalf("delete with empty id = %v, want not_found", err)
	}
	got, err := h.services.Policies.GetPolicy(ctx, created.ID)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if got.State != policy.PolicyPendingApproval {
		t.Fatalf("policy state after refused revert = %s, want pending_approval", got.State)
	}
	genAfter, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after: %v", err)
	}
	if genAfter.Generation != genBefore.Generation || genAfter.ContentHash != genBefore.ContentHash {
		t.Fatalf("refused revert moved the generation: %+v -> %+v", genBefore, genAfter)
	}
	if !hasAudit(t, h, "policy.revert", created.ID, audit.OutcomeFailed, "revert refused") {
		t.Fatal("refused revert left no audit entry saying the revert was refused")
	}
	page, err := h.services.Approvals.ListApprovals(ctx, app.ApprovalFilter{State: storage.ApprovalPending})
	if err != nil {
		t.Fatalf("approvals: %v", err)
	}
	found := false
	for _, a := range page.Approvals {
		if a.ID == apr {
			found = true
		}
	}
	if !found {
		t.Fatalf("approval %s left pending_approval: it was consumed by the refused revert", apr)
	}

	// Positive path: once the approval decides, a revert is an ordinary write.
	approveAs(t, h, apr)
	if _, err := h.services.Policies.RevertPolicy(h.ctx(h.admin, "POST /api/v1/policies/"+created.ID+"/revert"),
		policy.PolicyVersionRef{PolicyID: created.ID, Version: 1}); err != nil {
		t.Fatalf("revert after approval: %v", err)
	}
}

// TestMonitorToEnforceIsRefused pins that mode cannot escalate in place: an active monitor policy
// is not gated, so flipping its mode would produce an active enforce policy with no approval. The
// service refuses with 400 and names the escalation path; monitor stays monitor.
func TestMonitorToEnforceIsRefused(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")
	monitor := policy.PolicySpec{
		Name: "gate-monitor", Mode: policy.ModeMonitor, Priority: 10,
		Rules: []policy.Rule{{Pattern: "gm.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	}
	created, err := h.services.Policies.CreatePolicy(ctx, monitor)
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	if created.State != policy.PolicyActive || created.Spec.Mode != policy.ModeMonitor {
		t.Fatalf("monitor create = state %s mode %s, want active/monitor", created.State, created.Spec.Mode)
	}
	genBefore, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation: %v", err)
	}

	enforce := monitor
	enforce.Mode = policy.ModeEnforce
	_, err = h.services.Policies.UpdatePolicy(h.ctx(h.admin, "PUT /api/v1/policies/"+created.ID), created.ID, enforce)
	if app.CodeOf(err) != app.CodeBadRequest {
		t.Fatalf("monitor->enforce = %v, want bad_request", err)
	}
	if !strings.Contains(err.Error(), "approve") {
		t.Fatalf("refusal does not name the approval path: %v", err)
	}
	got, err := h.services.Policies.GetPolicy(ctx, created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.State != policy.PolicyActive || got.Spec.Mode != policy.ModeMonitor {
		t.Fatalf("policy after refused escalation = %s/%s, want active/monitor", got.State, got.Spec.Mode)
	}
	genAfter, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after: %v", err)
	}
	if genAfter.Generation != genBefore.Generation || genAfter.ContentHash != genBefore.ContentHash {
		t.Fatalf("refused escalation moved the generation: %+v -> %+v", genBefore, genAfter)
	}
	if !hasAudit(t, h, "policy.update", created.ID, audit.OutcomeFailed, "escalation refused") {
		t.Fatal("refused escalation left no audit entry")
	}

	// Staying monitor is not an escalation.
	monitor.Priority = 11
	if _, err := h.services.Policies.UpdatePolicy(h.ctx(h.admin, "PUT /api/v1/policies/"+created.ID), created.ID, monitor); err != nil {
		t.Fatalf("monitor edit: %v", err)
	}
}

// TestNewRequiresApprovalStore pins that the store cannot be omitted: a nil store used to keep
// the ungated create path. The
// constructor now refuses it, so the wiring mistake is a startup error.
func TestNewRequiresApprovalStore(t *testing.T) {
	if _, err := app.New(app.Deps{}); err == nil {
		t.Fatal("app.New accepted a nil Approvals store")
	}
}

// TestRevertCannotReviveRejectedPolicy is REPRODUCTION A: create enforce -> pending; a second
// admin rejects -> revoked; the requester reverts. Under the revert rule a revert restores content only, so
// it is refused and the rejection stays final.
func TestRevertCannotReviveRejectedPolicy(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")
	created, err := h.services.Policies.CreatePolicy(ctx, specFor("d77-rejected", "d77r.example.com"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	apr := pendingApprovalID(t, h, created.ID)
	second := h.tokenFor(t, app.ScopeAdmin)
	if _, err := h.services.Approvals.DecideApproval(h.ctx(second, "POST /api/v1/approvals/x/decide"),
		apr, app.ApprovalDecision{Approve: false, Reason: "not our incident"}); err != nil {
		t.Fatalf("reject: %v", err)
	}
	genBefore, _ := h.compiler.LatestGeneration(context.Background())

	_, err = h.services.Policies.RevertPolicy(h.ctx(h.admin, "POST /api/v1/policies/"+created.ID+"/revert"),
		policy.PolicyVersionRef{PolicyID: created.ID, Version: 1})
	if app.CodeOf(err) != app.CodeConflict {
		t.Fatalf("revert of a rejected policy = %v, want conflict", err)
	}
	got, err := h.services.Policies.GetPolicy(ctx, created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.State != policy.PolicyRevoked {
		t.Fatalf("policy state after refused revert = %s, want revoked", got.State)
	}
	genAfter, _ := h.compiler.LatestGeneration(context.Background())
	if genAfter.Generation != genBefore.Generation {
		t.Fatalf("refused revert moved the generation: %d -> %d", genBefore.Generation, genAfter.Generation)
	}
	if !hasAudit(t, h, "policy.revert", created.ID, audit.OutcomeFailed, "revert refused") {
		t.Fatal("refused revert left no audit entry")
	}
}

// TestRevertCannotEscalateMonitorToEnforce is REPRODUCTION B: active enforce v1, monitor v2,
// revert v1 would restore enforce without an approval. It is refused; the policy stays monitor.
func TestRevertCannotEscalateMonitorToEnforce(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")
	created, err := h.services.Policies.CreatePolicy(ctx, specFor("d77-monitor", "d77m.example.com"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	approveAs(t, h, pendingApprovalID(t, h, created.ID))
	monitor := specFor("d77-monitor", "d77m.example.com")
	monitor.Mode = policy.ModeMonitor
	if _, err := h.services.Policies.UpdatePolicy(h.ctx(h.admin, "PUT /api/v1/policies/"+created.ID), created.ID, monitor); err != nil {
		t.Fatalf("monitor update: %v", err)
	}
	genBefore, _ := h.compiler.LatestGeneration(context.Background())

	_, err = h.services.Policies.RevertPolicy(h.ctx(h.admin, "POST /api/v1/policies/"+created.ID+"/revert"),
		policy.PolicyVersionRef{PolicyID: created.ID, Version: 1})
	if app.CodeOf(err) != app.CodeConflict {
		t.Fatalf("monitor->enforce revert = %v, want conflict", err)
	}
	got, err := h.services.Policies.GetPolicy(ctx, created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.State != policy.PolicyActive || got.Spec.Mode != policy.ModeMonitor {
		t.Fatalf("policy after refused revert = %s/%s, want active/monitor", got.State, got.Spec.Mode)
	}
	genAfter, _ := h.compiler.LatestGeneration(context.Background())
	if genAfter.Generation != genBefore.Generation {
		t.Fatalf("refused revert moved the generation: %d -> %d", genBefore.Generation, genAfter.Generation)
	}
	if !hasAudit(t, h, "policy.revert", created.ID, audit.OutcomeFailed, "escalation refused") {
		t.Fatal("refused revert left no escalation audit entry")
	}
}
