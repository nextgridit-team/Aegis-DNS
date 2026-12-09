package api_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// TestRevertRefusalIsAProblemWithBlockers proves the REST face of the revert guard: the refusal
// is a 409 problem+json carrying code revert_blocked_by_policy and a blocked_by list an agent
// can act on, and the generation it would have rewound stays where it was.
func TestRevertRefusalIsAProblemWithBlockers(t *testing.T) {
	f := newFixture(t)
	adminCtx := f.adminCtx()

	status, err := f.app.Intelligence.PublishStatus(adminCtx)
	if err != nil {
		t.Fatalf("publish status: %v", err)
	}
	target := status.Generation
	if target == 0 {
		t.Fatalf("fixture published no generation")
	}

	blocker, err := f.app.Policies.CreatePolicy(adminCtx, policy.PolicySpec{
		Name: "revert-blocker", Mode: policy.ModeEnforce, Priority: 20,
		Rules: []policy.Rule{{
			Pattern: "blocked.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain,
			Category: "ads",
		}},
	})
	if err != nil {
		t.Fatalf("create blocking policy: %v", err)
	}
	f.activate(t, blocker.ID)
	before, err := f.app.Intelligence.PublishStatus(adminCtx)
	if err != nil {
		t.Fatalf("publish status after policy: %v", err)
	}

	code, body, header := f.do(t, "POST", "/api/v1/publish/revert", f.tokens["admin"],
		map[string]any{"generation": target, "confirm": true})
	if code != 409 {
		t.Fatalf("status = %d, want 409: %s", code, body)
	}
	if ct := header.Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("content-type = %q", ct)
	}
	var problem struct {
		Code      string              `json:"code"`
		Detail    string              `json:"detail"`
		Hint      string              `json:"hint"`
		BlockedBy []app.PolicyBlocker `json:"blocked_by"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("problem body: %v\n%s", err, body)
	}
	if problem.Code != app.CodeRevertBlockedByPolicy {
		t.Fatalf("code = %q, want %q: %s", problem.Code, app.CodeRevertBlockedByPolicy, body)
	}
	if len(problem.BlockedBy) != 1 || problem.BlockedBy[0].ID != blocker.ID ||
		problem.BlockedBy[0].Kind != "policy" || problem.BlockedBy[0].Name != "revert-blocker" ||
		len(problem.BlockedBy[0].Rules) != 1 || problem.BlockedBy[0].Rules[0].Pattern != "blocked.example.com" {
		t.Fatalf("blocked_by = %+v: %s", problem.BlockedBy, body)
	}
	if problem.Hint == "" || problem.Detail == "" {
		t.Fatalf("refusal lacks detail or hint: %s", body)
	}
	// The printed rule carries the classification, because the field is part of the rule's
	// identity: a refusal over a category-only difference would otherwise print a rule identical
	// to the one the operator already holds. Asserted on the wire, not only the decoded struct,
	// so a field the type has and the JSON omits is caught here.
	if got := problem.BlockedBy[0].Rules[0].Category; got != "ads" {
		t.Errorf("blocked_by rule category = %q, want ads: %s", got, body)
	}
	if !strings.Contains(string(body), `"category":"ads"`) {
		t.Errorf("refusal body does not carry the rule's category: %s", body)
	}
	// Every identity field is printed unconditionally, including its zero value, so two
	// different rules can never serialise the same and a reader never has to read an absent
	// field as zero. On the wire, because that is where an operator and an agent read it.
	for _, field := range []string{
		`"pattern":"blocked.example.com"`, `"match":"subdomains"`, `"action":"nxdomain"`,
		`"category":"ads"`, `"clients":[]`, `"priority":20`,
		`"not_before":null`, `"not_after":null`,
	} {
		if !strings.Contains(string(body), field) {
			t.Errorf("refusal body omits %s: %s", field, body)
		}
	}

	after, err := f.app.Intelligence.PublishStatus(adminCtx)
	if err != nil {
		t.Fatalf("publish status after refusal: %v", err)
	}
	if after.Generation != before.Generation {
		t.Fatalf("refused revert moved generation %d -> %d", before.Generation, after.Generation)
	}
}
