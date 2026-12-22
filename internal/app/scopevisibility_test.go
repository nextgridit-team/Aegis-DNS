package app_test

// The shared-tag defect this file pins: a policy scoped to one client also governs every other
// client carrying the same tag, because client_ids resolve to tags and the compiled rule
// enforces on the tag. Enforcement is the designed behavior; what was missing is that
// nothing said so. These tests hold the three places an operator now sees it: the create and
// update responses name the tag each named client maps to, the impact preview lists the
// clients the tag actually covers, and the published rule carries the tag both clients share.

import (
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// sharedTagClients is the incident shape: two desks share the guest tag, a laptop does not.
func sharedTagClients() []config.ClientBinding {
	return []config.ClientBinding{
		{ID: "desk-17", Tag: "guest", Prefixes: []string{"192.0.2.21/32"}},
		{ID: "desk-18", Tag: "guest", Prefixes: []string{"192.0.2.22/32"}},
		{ID: "laptop-3", Tag: "staff", Prefixes: []string{"192.0.2.23/32"}},
	}
}

// TestAPolicyNamingOneClientAnswersForItsTagMates is the issue's acceptance in one place:
// the preview shows both desks, the response names the tag, and the published rule enforces
// on the tag both desks share — so the operator approving the containment sees the scope
// they are actually getting, and enforcement matches what they saw.
func TestAPolicyNamingOneClientAnswersForItsTagMates(t *testing.T) {
	h := newHarnessWithClients(t, sharedTagClients())
	spec := policy.PolicySpec{
		Name: "contain-desk-17", Mode: policy.ModeMonitor, Priority: 50,
		ClientIDs: []string{"desk-17"},
		Rules: []policy.Rule{{
			Pattern: "track.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain,
		}},
	}

	// The preview, before any write, lists the clients the candidate actually covers: both
	// desks, straight from the vocabulary — whether or not desk-18 queried anything.
	preview, err := h.services.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), spec)
	if err != nil {
		t.Fatalf("preview a client-scoped candidate: %v", err)
	}
	if len(preview.ClientCoverage) != 1 {
		t.Fatalf("client coverage = %+v, want one row: only the guest tag is in scope", preview.ClientCoverage)
	}
	cov := preview.ClientCoverage[0]
	if cov.Tag != "guest" || cov.ClientCount != 2 || strings.Join(cov.Clients, ",") != "desk-17,desk-18" {
		t.Fatalf("coverage = %+v, want guest covering desk-17 and desk-18: the tag's whole membership", cov)
	}

	// The create response names the tag each named client maps to.
	created, err := h.services.Policies.CreatePolicy(h.ctx(h.admin, "POST /api/v1/policies"), spec)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if len(created.ClientTags) != 1 || created.ClientTags[0].ClientID != "desk-17" || created.ClientTags[0].Tag != "guest" {
		t.Fatalf("client_tags = %+v, want desk-17 -> guest: the response names the tag it scoped by", created.ClientTags)
	}

	// The update response names it too: an update that re-spells the scope is the same
	// approval, and must carry the same answer.
	spec.Name = "contain-desk-17"
	updated, err := h.services.Policies.UpdatePolicy(h.ctx(h.admin, "PUT /api/v1/policies/"+created.ID), created.ID, spec)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if len(updated.ClientTags) != 1 || updated.ClientTags[0].ClientID != "desk-17" || updated.ClientTags[0].Tag != "guest" {
		t.Fatalf("updated client_tags = %+v, want desk-17 -> guest", updated.ClientTags)
	}
}

// TestEnforcementCoversTheTagMatesThePreviewShowed pins the enforcement half: the rule a
// client-scoped temporary policy publishes carries the shared tag, so the two desks the
// preview listed are the two desks the resolver blocks. The response of the responder's
// own create names the tag as well — the fast path is exactly where a containment is
// approved against the client having the incident.
func TestEnforcementCoversTheTagMatesThePreviewShowed(t *testing.T) {
	h := newHarnessWithClients(t, sharedTagClients())
	created, err := h.services.Policies.CreateTemporary(respondCtx(t, h), policy.TempPolicySpec{
		PolicySpec: policy.PolicySpec{
			Name: "one-desk", Mode: policy.ModeEnforce, Priority: 50,
			ClientIDs: []string{"desk-17"},
			Rules: []policy.Rule{{
				Pattern: "tracked.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain,
			}},
		},
		TTL:        time.Hour,
		IncidentID: "INC-SHARED-TAG",
	})
	if err != nil {
		t.Fatalf("temporary create: %v", err)
	}
	if len(created.ClientTags) != 1 || created.ClientTags[0].Tag != "guest" {
		t.Fatalf("client_tags = %+v, want desk-17 -> guest on the responder's create too", created.ClientTags)
	}
	rules := lastPublishedRules(t, h)
	if len(rules) != 1 {
		t.Fatalf("published %d rules, want 1", len(rules))
	}
	if got := strings.Join(rules[0].Clients, ","); got != "guest" {
		t.Fatalf("published rule clients = %q, want \"guest\": enforcement covers the tag, both desks carry it", got)
	}
}

// TestUnscopedCandidateHasNoCoverageRow is the other side of the marker's meaning: an
// absent client_coverage list says the candidate is unscoped and covers every client, not
// that it covers nobody. The preview must not invent a row for a scope that names nothing.
func TestUnscopedCandidateHasNoCoverageRow(t *testing.T) {
	h := newHarnessWithClients(t, sharedTagClients())
	preview, err := h.services.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), policy.PolicySpec{
		Name: "everyone", Mode: policy.ModeMonitor,
		Rules: []policy.Rule{{
			Pattern: "any.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain,
		}},
	})
	if err != nil {
		t.Fatalf("preview an unscoped candidate: %v", err)
	}
	if preview.ClientCoverage != nil {
		t.Fatalf("client coverage = %+v, want nil: an unscoped candidate names no client and covers them all", preview.ClientCoverage)
	}
}

// TestCoverageListIsCappedWithTheTrueCountBesideIt is the bounded-state half: a tag shared
// by very many clients lists ten of them and states the true count, so the coverage row
// stays bounded while still saying how wide the tag is.
func TestCoverageListIsCappedWithTheTrueCountBesideIt(t *testing.T) {
	bindings := make([]config.ClientBinding, 0, 12)
	for i := 0; i < 12; i++ {
		bindings = append(bindings, config.ClientBinding{
			ID: "kiosk-" + string(rune('a'+i)), Tag: "kiosk", Prefixes: []string{"192.0.2.0/24"},
		})
	}
	h := newHarnessWithClients(t, bindings)
	preview, err := h.services.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), policy.PolicySpec{
		Name: "kiosks", Mode: policy.ModeMonitor, ClientIDs: []string{"kiosk-a"},
		Rules: []policy.Rule{{
			Pattern: "kiosk.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain,
		}},
	})
	if err != nil {
		t.Fatalf("preview a wide-tag candidate: %v", err)
	}
	if len(preview.ClientCoverage) != 1 {
		t.Fatalf("coverage rows = %d, want 1", len(preview.ClientCoverage))
	}
	cov := preview.ClientCoverage[0]
	if cov.ClientCount != 12 {
		t.Fatalf("client_count = %d, want 12: the count states the whole membership", cov.ClientCount)
	}
	if len(cov.Clients) != policy.CoverageClientsPerTag {
		t.Fatalf("listed clients = %d, want the cap %d with the true count beside it", len(cov.Clients), policy.CoverageClientsPerTag)
	}
}

// TestPendingEnforceCreateNamesTheTagToo is the approval path: a permanent enforce policy is
// stored pending a second admin, and the response that asks for that approval is exactly
// where the tag each named client maps to must be visible — the approver judges the scope
// the policy will enforce, not the one the request spelled.
func TestPendingEnforceCreateNamesTheTagToo(t *testing.T) {
	h := newHarnessWithClients(t, sharedTagClients())
	created, err := h.services.Policies.CreatePolicy(h.ctx(h.admin, "POST /api/v1/policies"), policy.PolicySpec{
		Name: "enforce-desk-17", Mode: policy.ModeEnforce, Priority: 50,
		ClientIDs: []string{"desk-17"},
		Rules: []policy.Rule{{
			Pattern: "enforced.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain,
		}},
	})
	if err != nil {
		t.Fatalf("create a pending enforce policy: %v", err)
	}
	if created.State != policy.PolicyPendingApproval {
		t.Fatalf("state = %s, want pending approval: an enforce create is the approval path", created.State)
	}
	if len(created.ClientTags) != 1 || created.ClientTags[0].ClientID != "desk-17" || created.ClientTags[0].Tag != "guest" {
		t.Fatalf("client_tags = %+v, want desk-17 -> guest on the pending response the approver reads", created.ClientTags)
	}
}
