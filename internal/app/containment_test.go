package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// containFinding writes one finding for a chosen client, the way the detection pass will:
// straight through the store, before any triage surface has seen it.
func containFixture(t *testing.T, h *harness, id, client, domain string) storage.FindingRow {
	t.Helper()
	now := time.Now().UTC()
	row, err := h.store.CreateFinding(h.ctx(h.admin, "GET /api/v1/findings"), storage.FindingRow{
		ID: id, Detector: "tunnel.label_shape", DetectorVersion: "1",
		ClientID: client, Domain: domain, WindowSeconds: 300,
		FirstSeen: now.Add(-time.Hour), LastSeen: now,
		Occurrences: 3, Severity: "high", Confidence: "medium",
		Status: storage.FindingOpen, Coverage: "complete",
		Evidence: []storage.FindingEvidence{{
			Metric: "label_entropy", Value: 4.8, Threshold: 4.5, Comparator: ">",
		}},
	})
	if err != nil {
		t.Fatalf("create finding: %v", err)
	}
	return row
}

// generation reads the compiler's current generation: a containment that publishes
// moves it, and one that only returns an existing policy must not.
func generation(t *testing.T, h *harness) uint64 {
	t.Helper()
	g, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("latest generation: %v", err)
	}
	return g.Generation
}

// contain is one containment decision by a responder.
func contain(t *testing.T, h *harness, finding, scope string) (app.ContainmentResult, error) {
	t.Helper()
	return h.services.Policies.ContainFinding(respondCtx(t, h), finding, app.ContainmentCreate{
		TTL: time.Hour, Reason: "the label shape is a tunnel", Scope: scope,
	})
}

// TestContainFindingDerivesTheClientsTemporaryPolicy pins the happy path end to end: the
// containment is a real temporary policy — scoped to the finding's client by tag, enforced,
// active immediately, published, audited — and it carries the both-way link both ways: the
// policy names the finding, and the finding's containment view names the policy.
func TestContainFindingDerivesTheClientsTemporaryPolicy(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	f := containFixture(t, h, "fnd_contain", "c-lab", "tunnel.example.com")
	genBefore := generation(t, h)

	result, err := contain(t, h, f.ID, "")
	if err != nil {
		t.Fatalf("contain: %v", err)
	}
	if !result.Created {
		t.Fatal("first containment create reports created false")
	}
	p := result.Policy
	if p.FindingID != f.ID {
		t.Fatalf("policy finding_id = %q, want the finding it was made from", p.FindingID)
	}
	if p.IncidentID != f.ID {
		t.Fatalf("policy incident_id = %q, want the finding: the containment answers it", p.IncidentID)
	}
	if p.Reason != "the label shape is a tunnel" {
		t.Fatalf("reason = %q, want the responder's words back", p.Reason)
	}
	if p.State != policy.PolicyActive {
		t.Fatalf("state = %s, want active on creation", p.State)
	}
	if p.Spec.Mode != policy.ModeEnforce {
		t.Fatalf("mode = %s, want enforce: containment is action, not observation", p.Spec.Mode)
	}
	if p.Spec.Name != "contain-"+f.ID {
		t.Fatalf("name = %q, want contain-<finding>", p.Spec.Name)
	}
	if len(p.Spec.Rules) != 1 || p.Spec.Rules[0].Pattern != "tunnel.example.com" ||
		p.Spec.Rules[0].Match != policy.MatchSubdomains || p.Spec.Rules[0].Action != policy.ActionNXDomain {
		t.Fatalf("rules = %+v, want one subdomains NXDomain rule on the finding's domain", p.Spec.Rules)
	}
	if len(p.Spec.ClientIDs) != 1 || p.Spec.ClientIDs[0] != "c-lab" {
		t.Fatalf("client_ids = %v, want the finding's client", p.Spec.ClientIDs)
	}
	if len(p.ClientTags) != 1 || p.ClientTags[0].ClientID != "c-lab" || p.ClientTags[0].Tag != "lab" {
		t.Fatalf("client_tags = %+v, want c-lab mapped to its tag", p.ClientTags)
	}
	if p.ExpiresAt.IsZero() {
		t.Fatal("a containment has no expiry: it is a temporary policy, not a permanent one")
	}

	// The containment reaches the compiled set scoped to the client's tag, so the
	// resolver answers with it for that client and no other.
	rules := lastPublishedRules(t, h)
	if len(rules) != 1 {
		t.Fatalf("published rules = %d, want the one containment rule", len(rules))
	}
	if len(rules[0].Clients) != 1 || rules[0].Clients[0] != "lab" {
		t.Fatalf("compiled rule clients = %v, want the finding's client as its tag", rules[0].Clients)
	}
	genAfter := generation(t, h)
	if genAfter <= genBefore {
		t.Fatalf("containment did not publish: %d -> %d", genBefore, genAfter)
	}

	if !hasAudit(t, h, "finding.contain", f.ID, "allowed", "") {
		t.Fatal("the containment has no allowed audit entry naming the finding")
	}

	// The finding's half of the link: the containment view finds the policy again.
	held, err := h.services.Policies.FindingContainments(
		h.ctx(h.tokenFor(t, app.ScopeRead), "GET /api/v1/findings/"+f.ID+"/containment"), f.ID)
	if err != nil {
		t.Fatalf("finding containments: %v", err)
	}
	if len(held) != 1 || held[0].ID != p.ID {
		t.Fatalf("containment view = %+v, want the policy just made", held)
	}
}

// TestContainFindingIsIdempotentOnTheFinding is the one-finding-one-containment law: while a
// containment is active, a repeat — a responder retried on a lost response, or a second agent
// arriving at the same finding — returns the existing policy with created false, stores no
// second policy, and leaves the compiled set unchanged.
func TestContainFindingIsIdempotentOnTheFinding(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	f := containFixture(t, h, "fnd_repeat", "c-lab", "repeat.example.com")

	first, err := contain(t, h, f.ID, "")
	if err != nil {
		t.Fatalf("first contain: %v", err)
	}
	genAfterFirst := generation(t, h)

	second, err := contain(t, h, f.ID, "")
	if err != nil {
		t.Fatalf("repeat contain: %v", err)
	}
	if second.Created {
		t.Fatal("the repeat reports created true: two policies now hold one finding")
	}
	if second.Policy.ID != first.Policy.ID {
		t.Fatalf("repeat returned policy %s, want the existing %s", second.Policy.ID, first.Policy.ID)
	}
	page, err := h.services.Policies.ListPolicies(
		h.ctx(h.admin, "GET /api/v1/policies"), app.PolicyFilter{})
	if err != nil {
		t.Fatalf("list policies: %v", err)
	}
	if len(page.Policies) != 1 {
		t.Fatalf("stored policies = %d, want the one containment", len(page.Policies))
	}
	genAfterSecond := generation(t, h)
	if genAfterSecond != genAfterFirst {
		t.Fatalf("the repeat published a new generation: %d -> %d", genAfterFirst, genAfterSecond)
	}
	held, err := h.services.Policies.FindingContainments(
		h.ctx(h.tokenFor(t, app.ScopeRead), "GET /api/v1/findings/"+f.ID+"/containment"), f.ID)
	if err != nil {
		t.Fatalf("finding containments: %v", err)
	}
	if len(held) != 1 {
		t.Fatalf("containment history = %d, want one", len(held))
	}
	if !hasAudit(t, h, "finding.contain", f.ID, "allowed", "finding already contained by policy") {
		t.Fatal("the repeat has no audit entry saying the finding was already contained")
	}
}

// TestContainFindingAfterExpiryCreatesANewContainment is the other half of the idempotency
// law: it holds while a containment is active. Once the first has expired, a new containment
// is a new policy, and the finding's history shows both — the expired one first, because
// the history is what an operator reads to know what already happened.
func TestContainFindingAfterExpiryCreatesANewContainment(t *testing.T) {
	clock := time.Now().UTC()
	h := newHarnessClients(t, func() time.Time { return clock }, config.NewClientIdentity(twoClients()), nil)
	f := containFixture(t, h, "fnd_expire", "c-lab", "expire.example.com")

	first, err := contain(t, h, f.ID, "")
	if err != nil {
		t.Fatalf("first contain: %v", err)
	}
	clock = clock.Add(2 * time.Hour) // past the containment's one-hour ttl

	second, err := contain(t, h, f.ID, "")
	if err != nil {
		t.Fatalf("contain after expiry: %v", err)
	}
	if !second.Created {
		t.Fatal("a containment after expiry reports created false: the finding is held by nothing")
	}
	if second.Policy.ID == first.Policy.ID {
		t.Fatal("the expired containment was returned as if still active")
	}
	held, err := h.services.Policies.FindingContainments(
		h.ctx(h.tokenFor(t, app.ScopeRead), "GET /api/v1/findings/"+f.ID+"/containment"), f.ID)
	if err != nil {
		t.Fatalf("finding containments: %v", err)
	}
	if len(held) != 2 {
		t.Fatalf("containment history = %d, want the expired one and the new one", len(held))
	}
	if held[0].ID != second.Policy.ID || held[1].ID != first.Policy.ID {
		t.Fatalf("history order = [%s, %s], want newest first", held[0].ID, held[1].ID)
	}
}

// TestContainmentRefusesWhatItCannotScope is the scope law's refusal half: a containment is
// client-scoped by design, so a finding that names no client is refused rather than widened
// to everyone, a finding whose client the deployment cannot resolve is refused by the same
// gate every scoped policy passes, and a deployment with no vocabulary at all is refused
// naming the flag that supplies one. None of the three stores anything.
func TestContainmentRefusesWhatItCannotScope(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	noClient := containFixture(t, h, "fnd_no_client", "", "orphan.example.com")
	if _, err := contain(t, h, noClient.ID, ""); app.CodeOf(err) != app.CodeInvalidArgument {
		t.Fatalf("finding that names no client = %v, want a 422 refusal", err)
	}
	unknown := containFixture(t, h, "fnd_unknown", "c-visitor", "visitor.example.com")
	if _, err := contain(t, h, unknown.ID, ""); app.CodeOf(err) != app.CodeInvalidArgument {
		t.Fatalf("finding with an unknown client = %v, want a 422 refusal", err)
	}

	bare := newHarness(t) // no vocabulary at all
	declared := containFixture(t, bare, "fnd_bare", "c-lab", "bare.example.com")
	_, err := contain(t, bare, declared.ID, "")
	var appErr *app.Error
	if !errors.As(err, &appErr) || appErr.Code != app.CodeInvalidArgument ||
		!strings.Contains(appErr.Detail, "-resolver-config") {
		t.Fatalf("no-vocabulary contain = %v, want the refusal naming the flag", err)
	}

	// The proposal refuses identically: judging a containment that cannot be scoped is
	// the same refusal, one step earlier.
	if _, err := h.services.Policies.ProposeContainment(
		h.ctx(h.tokenFor(t, app.ScopeRead), "POST /api/v1/findings/x/containment/preview"),
		noClient.ID, ""); app.CodeOf(err) != app.CodeInvalidArgument {
		t.Fatalf("proposal for a clientless finding = %v, want a 422 refusal", err)
	}

	for _, hh := range []*harness{h, bare} {
		page, err := hh.services.Policies.ListPolicies(
			hh.ctx(hh.admin, "GET /api/v1/policies"), app.PolicyFilter{})
		if err != nil {
			t.Fatalf("list policies: %v", err)
		}
		if len(page.Policies) != 0 {
			t.Fatalf("a refused containment stored %d policies", len(page.Policies))
		}
	}
}

// TestContainmentWideningIsExplicitAndPreviewed is the widening law: the client scope is the
// default and the all scope must be asked for by name, each previewed as itself — the widened
// proposal shows the unscoped blast radius, not the client's — and a widened create is an
// unscoped policy that names no client and covers them all.
func TestContainmentWideningIsExplicitAndPreviewed(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	f := containFixture(t, h, "fnd_widen", "c-lab", "widen.example.com")
	read := h.ctx(h.tokenFor(t, app.ScopeRead), "POST /api/v1/findings/x/containment/preview")

	client, err := h.services.Policies.ProposeContainment(read, f.ID, "")
	if err != nil {
		t.Fatalf("propose client scope: %v", err)
	}
	if client.Scope != app.ContainmentScopeClient {
		t.Fatalf("default proposal scope = %q, want client", client.Scope)
	}
	if len(client.Policy.ClientIDs) != 1 || client.Policy.ClientIDs[0] != "c-lab" {
		t.Fatalf("default proposal client_ids = %v, want the finding's client", client.Policy.ClientIDs)
	}

	all, err := h.services.Policies.ProposeContainment(read, f.ID, app.ContainmentScopeAll)
	if err != nil {
		t.Fatalf("propose widened scope: %v", err)
	}
	if all.Scope != app.ContainmentScopeAll {
		t.Fatalf("widened proposal scope = %q, want all", all.Scope)
	}
	if len(all.Policy.ClientIDs) != 0 {
		t.Fatalf("widened proposal client_ids = %v, want none: it governs every client", all.Policy.ClientIDs)
	}

	// An unknown scope word is a refusal, not a guess at what was meant.
	if _, err := h.services.Policies.ProposeContainment(read, f.ID, "everyone"); app.CodeOf(err) != app.CodeInvalidArgument {
		t.Fatalf("unknown scope = %v, want a 422 refusal", err)
	}

	created, err := contain(t, h, f.ID, app.ContainmentScopeAll)
	if err != nil {
		t.Fatalf("widened contain: %v", err)
	}
	if len(created.Policy.Spec.ClientIDs) != 0 {
		t.Fatalf("widened containment client_ids = %v, want none", created.Policy.Spec.ClientIDs)
	}
	if len(created.Policy.ClientTags) != 0 {
		t.Fatalf("widened containment client_tags = %+v, want none", created.Policy.ClientTags)
	}
	rules := lastPublishedRules(t, h)
	if len(rules) != 1 || len(rules[0].Clients) != 0 {
		t.Fatalf("widened compiled rule = %+v, want one rule with no client tag", rules)
	}
}

// TestClosedFindingRefusesContainmentButReadsHistory is the two-state law: containment
// responds to open behaviour, so a closed finding — immutable history — is refused with a
// conflict, while the same closed finding's containment history is exactly what a reader of
// its record wants, so the view reads it.
func TestClosedFindingRefusesContainmentButReadsHistory(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	f := containFixture(t, h, "fnd_closed", "c-lab", "closed.example.com")

	held, err := contain(t, h, f.ID, "")
	if err != nil {
		t.Fatalf("contain before close: %v", err)
	}
	if _, err := h.services.Findings.SetFindingStatus(respondCtx(t, h), f.ID, app.FindingStatusChange{
		Status: "closed", Note: "treated as a benign tunnel"}); err != nil {
		t.Fatalf("close finding: %v", err)
	}

	if _, err := contain(t, h, f.ID, ""); app.CodeOf(err) != app.CodeConflict {
		t.Fatalf("contain a closed finding = %v, want a 409 refusal", err)
	}
	if _, err := h.services.Policies.ProposeContainment(
		h.ctx(h.tokenFor(t, app.ScopeRead), "POST /api/v1/findings/x/containment/preview"),
		f.ID, ""); app.CodeOf(err) != app.CodeConflict {
		t.Fatalf("propose for a closed finding = %v, want a 409 refusal", err)
	}

	// The view reads the closed finding: what contained it before is part of its record.
	still, err := h.services.Policies.FindingContainments(
		h.ctx(h.tokenFor(t, app.ScopeRead), "GET /api/v1/findings/"+f.ID+"/containment"), f.ID)
	if err != nil {
		t.Fatalf("closed finding's containments: %v", err)
	}
	if len(still) != 1 || still[0].ID != held.Policy.ID {
		t.Fatalf("closed finding's containment history = %+v, want the containment it had", still)
	}
}

// TestContainmentProvenanceSurvivesUpdateAndIsAuthoringFree pins the provenance law: the
// finding link is what a containment was born from, so an edit changes what it enforces but
// never what it answers to — the link survives an update — and a policy the authoring path
// creates carries no link at all, because only the containment service sets one.
func TestContainmentProvenanceSurvivesUpdateAndIsAuthoringFree(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	f := containFixture(t, h, "fnd_provenance", "c-lab", "provenance.example.com")

	held, err := contain(t, h, f.ID, "")
	if err != nil {
		t.Fatalf("contain: %v", err)
	}
	updated, err := h.services.Policies.UpdatePolicy(
		h.ctx(h.admin, "PUT /api/v1/policies/"+held.Policy.ID), held.Policy.ID, policy.PolicySpec{
			Name: "contain-" + f.ID, Mode: policy.ModeEnforce, Priority: 10, ClientIDs: []string{"c-lab"},
			Rules: []policy.Rule{{Pattern: "provenance.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
		})
	if err != nil {
		t.Fatalf("update the containment policy: %v", err)
	}
	if updated.FindingID != f.ID {
		t.Fatalf("after update finding_id = %q, want the link it was born with", updated.FindingID)
	}

	// The authoring path's own temporary policy names no finding: the link is the
	// containment service's to set, and an operator's spec cannot carry it.
	authored, err := h.services.Policies.CreateTemporary(respondCtx(t, h), policy.TempPolicySpec{
		PolicySpec: specFor("authored", "authored.example.com"),
		TTL:        time.Hour, IncidentID: "INC-9", Reason: "hand-made",
	})
	if err != nil {
		t.Fatalf("author temporary: %v", err)
	}
	if authored.FindingID != "" {
		t.Fatalf("authoring temporary finding_id = %q, want none", authored.FindingID)
	}
	held2, err := h.services.Policies.FindingContainments(
		h.ctx(h.tokenFor(t, app.ScopeRead), "GET /api/v1/findings/"+f.ID+"/containment"), f.ID)
	if err != nil {
		t.Fatalf("finding containments: %v", err)
	}
	for _, p := range held2 {
		if p.ID == authored.ID {
			t.Fatal("an authored policy appeared in a finding's containment history")
		}
	}
}
