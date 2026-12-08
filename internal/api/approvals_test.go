package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
)

// issueAdmin returns a fresh admin secret with a distinct agent id, so it is a different
// principal from the fixture's bootstrap requester.
func issueAdmin(t *testing.T, f *fixture, agent string) string {
	t.Helper()
	issued, err := f.app.Auth.IssueToken(f.adminCtx(), app.TokenRequest{
		AgentID: agent, Scopes: []app.Scope{app.ScopeAdmin},
	})
	if err != nil {
		t.Fatalf("issue admin %s: %v", agent, err)
	}
	return issued.Secret
}

func pendingApprovalFor(t *testing.T, f *fixture, objectID string) string {
	t.Helper()
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/approvals?state=pending", f.tokens["admin"], nil)
	if code != http.StatusOK {
		t.Fatalf("list approvals = %d (%s)", code, truncate(body))
	}
	var page struct {
		Approvals []struct {
			ID       string `json:"id"`
			ObjectID string `json:"object_id"`
		} `json:"approvals"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode approvals: %v", err)
	}
	for _, a := range page.Approvals {
		if a.ObjectID == objectID {
			return a.ID
		}
	}
	t.Fatalf("no pending approval for %s", objectID)
	return ""
}

// TestApprovalEscalation is M5 criterion 5: respond cannot request a permanent enforce policy,
// an admin's request waits as pending_approval, a second admin activates it, and the requester
// cannot decide its own request.
func TestApprovalEscalation(t *testing.T) {
	f := newFixture(t)
	name := "m5-permanent"
	genBefore := generation(t, f)

	// respond: 403, and the refusal is audited.
	code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["respond"], policyBody(name))
	if code != http.StatusForbidden {
		t.Fatalf("respond permanent create = %d (%s), want 403", code, truncate(body))
	}
	if !hasHTTPAudit(t, f, "policy.create", name, audit.OutcomeDenied, "") {
		t.Fatal("the respond refusal left no denied audit entry")
	}

	// admin: pending_approval, not active, not compiled.
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(name))
	if code != http.StatusCreated {
		t.Fatalf("admin permanent create = %d (%s)", code, truncate(body))
	}
	var created struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.State != "pending_approval" {
		t.Fatalf("created state = %q, want pending_approval", created.State)
	}
	if got := generation(t, f); got != genBefore {
		t.Fatalf("a pending policy was compiled: generation %d -> %d", genBefore, got)
	}
	if !hasHTTPAudit(t, f, "policy.create", created.ID, audit.OutcomePending, "") {
		t.Fatal("the request left no pending_approval audit entry")
	}

	approvalID := pendingApprovalFor(t, f, created.ID)

	// The requester cannot decide its own request: 400 + denied audit.
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/approvals/"+approvalID+"/decide", f.tokens["admin"],
		map[string]any{"approve": true})
	if code != http.StatusBadRequest {
		t.Fatalf("self-approval = %d (%s), want 400", code, truncate(body))
	}
	var problem struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &problem)
	if problem.Code != app.CodeBadRequest {
		t.Fatalf("self-approval code = %q, want %q", problem.Code, app.CodeBadRequest)
	}
	if !hasHTTPAudit(t, f, "approval.decide", approvalID, audit.OutcomeDenied, "") {
		t.Fatal("self-approval left no denied audit entry")
	}

	// respond cannot reach the decision at all.
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/approvals/"+approvalID+"/decide", f.tokens["respond"],
		map[string]any{"approve": true})
	if code != http.StatusForbidden {
		t.Fatalf("respond decide = %d (%s), want 403", code, truncate(body))
	}

	// A second admin approves: active and compiled.
	second := issueAdmin(t, f, "m5-second-admin")
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/approvals/"+approvalID+"/decide", second,
		map[string]any{"approve": true})
	if code != http.StatusOK {
		t.Fatalf("second admin approve = %d (%s)", code, truncate(body))
	}
	var decided struct {
		State     string `json:"state"`
		DecidedBy string `json:"decided_by"`
	}
	if err := json.Unmarshal(body, &decided); err != nil {
		t.Fatalf("decode decided: %v", err)
	}
	if decided.State != "approved" || decided.DecidedBy != "m5-second-admin" {
		t.Fatalf("decided = %+v, want approved by m5-second-admin", decided)
	}
	code, body, _ = f.do(t, http.MethodGet, "/api/v1/policies/"+created.ID, f.tokens["admin"], nil)
	if code != http.StatusOK {
		t.Fatalf("get policy = %d", code)
	}
	var active struct {
		State string `json:"state"`
	}
	_ = json.Unmarshal(body, &active)
	if active.State != "active" {
		t.Fatalf("policy state after approval = %q, want active", active.State)
	}
	if got := generation(t, f); got != genBefore+1 {
		t.Fatalf("approval did not publish: generation %d -> %d", genBefore, got)
	}
	if !hasHTTPAudit(t, f, "approval.decide", approvalID, audit.OutcomeAllowed, "") {
		t.Fatal("the approval left no allowed audit entry")
	}

	// Every drill-facing entry carries the attribution criterion 7 names.
	page, err := f.app.Audit.ListAudit(f.adminCtx(), audit.Filter{Action: "approval.decide"})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	for _, e := range page.Entries {
		if e.ObjectID != approvalID {
			continue
		}
		if e.ActorID == "" || e.TokenID == "" || e.Transport == "" {
			t.Fatalf("approval audit entry missing attribution: %+v", e)
		}
	}
}

// TestApprovalCannotBypassNameUniqueness is the active-name rule through the gate: two pending requests may share
// a name (neither is active), but the second activation is refused 409 naming the first.
func TestApprovalCannotBypassNameUniqueness(t *testing.T) {
	f := newFixture(t)
	name := "m5-name-race"
	second := issueAdmin(t, f, "m5-name-admin")

	mk := func() (string, string) {
		code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(name))
		if code != http.StatusCreated {
			t.Fatalf("create pending = %d (%s)", code, truncate(body))
		}
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &p); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return p.ID, pendingApprovalFor(t, f, p.ID)
	}
	id1, apr1 := mk()
	id2, apr2 := mk()

	code, body, _ := f.do(t, http.MethodPost, "/api/v1/approvals/"+apr1+"/decide", second, map[string]any{"approve": true})
	if code != http.StatusOK {
		t.Fatalf("first approve = %d (%s)", code, truncate(body))
	}
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/approvals/"+apr2+"/decide", second, map[string]any{"approve": true})
	if code != http.StatusConflict {
		t.Fatalf("second approve = %d (%s), want 409", code, truncate(body))
	}
	if !strings.Contains(string(body), id1) {
		t.Fatalf("conflict does not name the active holder %s: %s", id1, truncate(body))
	}
	if n := countActiveNamed(t, f, name); n != 1 {
		t.Fatalf("active rows named %q = %d, want 1", name, n)
	}
	// The refused policy stays pending, not active.
	code, body, _ = f.do(t, http.MethodGet, "/api/v1/policies/"+id2, f.tokens["admin"], nil)
	if code != http.StatusOK {
		t.Fatalf("get second = %d", code)
	}
	var p2 struct {
		State string `json:"state"`
	}
	_ = json.Unmarshal(body, &p2)
	if p2.State != "pending_approval" {
		t.Fatalf("refused policy state = %q, want pending_approval", p2.State)
	}
}

// TestApprovalRejection is the negative decision: the policy is revoked, never compiled, and the
// reason is required and audited.
func TestApprovalRejection(t *testing.T) {
	f := newFixture(t)
	second := issueAdmin(t, f, "m5-rejector")
	genBefore := generation(t, f)

	code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody("m5-rejected"))
	if code != http.StatusCreated {
		t.Fatalf("create = %d (%s)", code, truncate(body))
	}
	var p struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("decode: %v", err)
	}
	apr := pendingApprovalFor(t, f, p.ID)

	code, body, _ = f.do(t, http.MethodPost, "/api/v1/approvals/"+apr+"/decide", second,
		map[string]any{"approve": false})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("reject without reason = %d (%s), want 422", code, truncate(body))
	}
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/approvals/"+apr+"/decide", second,
		map[string]any{"approve": false, "reason": "not our incident"})
	if code != http.StatusOK {
		t.Fatalf("reject = %d (%s)", code, truncate(body))
	}
	code, body, _ = f.do(t, http.MethodGet, "/api/v1/policies/"+p.ID, f.tokens["admin"], nil)
	var state struct {
		State string `json:"state"`
	}
	_ = json.Unmarshal(body, &state)
	if code != http.StatusOK || state.State != "revoked" {
		t.Fatalf("rejected policy = %d %q, want 200 revoked", code, state.State)
	}
	if got := generation(t, f); got != genBefore {
		t.Fatalf("rejection published: generation %d -> %d", genBefore, got)
	}
}
