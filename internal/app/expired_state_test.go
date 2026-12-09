package app_test

import (
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// TestExpiredTemporaryPolicyReportsExpired is the agreement guard between what the list says and
// what the resolver does. Expiry is a read filter, not a lifecycle write: once the deadline
// passes the policy stops applying, and the state an operator reads must say the same. Removing
// the derivation reports "active" for a rule the data plane no longer loads.
func TestExpiredTemporaryPolicyReportsExpired(t *testing.T) {
	clock := &sweepClock{at: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	h := newHarnessAt(t, clock.Now)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")

	created, err := h.services.Policies.CreateTemporary(ctx, policy.TempPolicySpec{
		PolicySpec: policy.PolicySpec{
			Name: "short-lived", Mode: policy.ModeEnforce,
			Rules: []policy.Rule{{Pattern: "short.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
		},
		TTL: 10 * time.Minute, IncidentID: "INC-7",
	})
	if err != nil {
		t.Fatalf("create temporary: %v", err)
	}
	if created.State != policy.PolicyActive {
		t.Fatalf("fresh temporary policy state = %s, want active", created.State)
	}

	clock.advance(11 * time.Minute)

	got, err := h.services.Policies.GetPolicy(ctx, created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.State != policy.PolicyExpired {
		t.Fatalf("state after the deadline = %s, want expired", got.State)
	}

	page, err := h.services.Policies.ListPolicies(ctx, app.PolicyFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, p := range page.Policies {
		if p.ID == created.ID && p.State != policy.PolicyExpired {
			t.Fatalf("list reports %s for an expired policy, want expired", p.State)
		}
	}
}
