package app_test

// policies.list answers "what is enforcing what, on whom". The tests hold it to the two
// properties a filtered policy page must have: every filter the route accepts - client_id,
// source and enforcement included, which the old service accepted and never applied - narrows
// the answer, and a match is reachable however late it sorts in the (name, id) order, because
// the old service decided matches inside one fixed fetch window.

import (
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// policyNames reads the page in the order it was returned.
func policyNames(t *testing.T, page app.PolicyPage) []string {
	t.Helper()
	out := make([]string, 0, len(page.Policies))
	for _, p := range page.Policies {
		out = append(out, p.Spec.Name)
	}
	return out
}

func samePolicyNames(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("policies = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("policies = %v, want %v", got, want)
		}
	}
}

// TestPoliciesListAppliesTheFiltersTheRouteAccepts pins each filter to its own answer: a
// client filter returns the policies scoped to that client and the unscoped ones, the source
// filter reads provenance the way the wire enum spells it (an expiry is the responder's
// temporary policy, no policy comes from a feed because feeds compile into the data plane
// ruleset, so that kind truthfully matches nothing), and enforcement narrows by the state the
// policy reports.
func TestPoliciesListAppliesTheFiltersTheRouteAccepts(t *testing.T) {
	h := newHarnessWithClients(t, []config.ClientBinding{
		{ID: "desk-1", Tag: "lab", Prefixes: []string{"192.0.2.0/25"}},
		{ID: "desk-2", Tag: "guest", Prefixes: []string{"192.0.2.128/25"}},
	})
	ctx := h.ctx(h.admin, "GET /api/v1/policies")
	responder := respondCtx(t, h)
	spec := func(name string, clients []string) policy.PolicySpec {
		s := specFor(name, name+".example.com")
		s.ClientIDs = clients
		return s
	}
	if _, err := h.services.Policies.CreatePolicy(ctx, spec("manual-everyone", nil)); err != nil {
		t.Fatalf("create manual-everyone: %v", err)
	}
	if _, err := h.services.Policies.CreatePolicy(ctx, spec("manual-desk-1", []string{"desk-1"})); err != nil {
		t.Fatalf("create manual-desk-1: %v", err)
	}
	if _, err := h.services.Policies.CreatePolicy(ctx, spec("manual-desk-2", []string{"desk-2"})); err != nil {
		t.Fatalf("create manual-desk-2: %v", err)
	}
	if _, err := h.services.Policies.CreateTemporary(responder, policy.TempPolicySpec{
		PolicySpec: spec("temporary-desk-1", []string{"desk-1"}),
		TTL:        time.Hour, IncidentID: "INC-1", Reason: "stop the spike",
	}); err != nil {
		t.Fatalf("create temporary-desk-1: %v", err)
	}

	list := func(f app.PolicyFilter) app.PolicyPage {
		t.Helper()
		page, err := h.services.Policies.ListPolicies(ctx, f)
		if err != nil {
			t.Fatalf("list %+v: %v", f, err)
		}
		return page
	}

	samePolicyNames(t, policyNames(t, list(app.PolicyFilter{ClientID: "desk-1"})),
		"manual-desk-1", "manual-everyone", "temporary-desk-1")
	samePolicyNames(t, policyNames(t, list(app.PolicyFilter{ClientID: "desk-2"})), "manual-desk-2", "manual-everyone")
	samePolicyNames(t, policyNames(t, list(app.PolicyFilter{Source: policy.SourceManual})),
		"manual-desk-1", "manual-desk-2", "manual-everyone")
	samePolicyNames(t, policyNames(t, list(app.PolicyFilter{Source: policy.SourceTemporary})), "temporary-desk-1")
	if page := list(app.PolicyFilter{Source: policy.SourceFeed}); len(page.Policies) != 0 {
		t.Fatalf("source=feed = %v, want none: feeds compile into the data plane ruleset, not the policies table",
			policyNames(t, page))
	}
	if page := list(app.PolicyFilter{ClientID: "desk-1", Source: policy.SourceManual}); len(page.Policies) != 2 {
		t.Fatalf("client_id=desk-1&source=manual = %v, want the manual desk-1 policy and the unscoped one",
			policyNames(t, page))
	}
	// The temporary policy is active the moment the responder creates it; the authored ones
	// wait for approval, so the state and enforcement filters separate the two paths.
	samePolicyNames(t, policyNames(t, list(app.PolicyFilter{State: policy.PolicyActive})), "temporary-desk-1")
	accepted := list(app.PolicyFilter{Enforcement: policy.EnforcementAccepted})
	for _, p := range accepted.Policies {
		if p.Enforcement.State != policy.EnforcementAccepted {
			t.Fatalf("enforcement=accepted returned %s in state %s", p.Spec.Name, p.Enforcement.State)
		}
	}
	if page := list(app.PolicyFilter{Enforcement: policy.EnforcementFailed}); len(page.Policies) != 0 {
		t.Fatalf("enforcement=failed = %v, want none: nothing in this tree failed to publish",
			policyNames(t, page))
	}
}

// TestPoliciesListReachesAMatchBeyondTheFirstFetchWindow pins the fix itself: the policies
// scoped to the asked-for client sort after a page and a half of policies scoped elsewhere, so
// the old service's one fetch window never saw them, and the client filter still returns them.
func TestPoliciesListReachesAMatchBeyondTheFirstFetchWindow(t *testing.T) {
	h := newHarnessWithClients(t, []config.ClientBinding{
		{ID: "desk-1", Tag: "lab", Prefixes: []string{"192.0.2.0/25"}},
		{ID: "desk-2", Tag: "guest", Prefixes: []string{"192.0.2.128/25"}},
	})
	ctx := h.ctx(h.admin, "GET /api/v1/policies")
	for i := 0; i < 15; i++ {
		name := "filler-" + string(rune('a'+i)) + "0"
		spec := specFor(name, name+".example.com")
		spec.ClientIDs = []string{"desk-2"}
		if _, err := h.services.Policies.CreatePolicy(ctx, spec); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}
	// Scoped to the asked-for client while the fillers scope to the other one, and sorting
	// after every filler in the (name, id) order the store pages by.
	for i := 0; i < 3; i++ {
		spec := specFor("zz-match-"+string(rune('1'+i)), "match.example.com")
		spec.ClientIDs = []string{"desk-1"}
		if _, err := h.services.Policies.CreatePolicy(ctx, spec); err != nil {
			t.Fatalf("create zz-match-%d: %v", i, err)
		}
	}
	page, err := h.services.Policies.ListPolicies(ctx, app.PolicyFilter{ClientID: "desk-1", Limit: 10})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	samePolicyNames(t, policyNames(t, page), "zz-match-1", "zz-match-2", "zz-match-3")
	if page.Next != "" {
		t.Fatalf("every matching policy fit one page, got cursor %q", page.Next)
	}
}
