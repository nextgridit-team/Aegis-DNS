package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// TestRulesRevertRefusalCarriesBlockers proves the MCP face answers a blocked rollback the way
// REST does: the tool result is an error whose body carries revert_blocked_by_policy and a
// blocked_by list naming the policy and the rule it would restore, not a generic message.
func TestRulesRevertRefusalCarriesBlockers(t *testing.T) {
	f := newFixture(t)
	adminCtx := f.ctx(t, "admin")

	target, err := f.svcs.Intelligence.Publish(adminCtx)
	if err != nil {
		t.Fatalf("baseline publish: %v", err)
	}
	blocker, err := f.svcs.Policies.CreatePolicy(adminCtx, policy.PolicySpec{
		Name: "mcp-revert-blocker", Mode: policy.ModeEnforce, Priority: 20,
		Rules: []policy.Rule{{Pattern: "blocked.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("create blocking policy: %v", err)
	}
	f.activatePolicy(t, blocker.ID)
	before, err := f.svcs.Intelligence.PublishStatus(adminCtx)
	if err != nil {
		t.Fatalf("publish status: %v", err)
	}

	tl := toolByName(t, "rules.revert")
	args, _ := json.Marshal(map[string]any{"generation": target.Generation})
	_, err = tl.Call(f.toolCtx(t, "admin", tl), f.svcs, args)
	if app.CodeOf(err) != app.CodeRevertBlockedByPolicy {
		t.Fatalf("revert code = %q (%v), want %s", app.CodeOf(err), err, app.CodeRevertBlockedByPolicy)
	}

	res := resultForError(tl.Name, err)
	if !res.IsError {
		t.Fatalf("refusal is not an error result: %+v", res)
	}
	text, ok := res.Content[0].(*sdk.TextContent)
	if !ok {
		t.Fatalf("content is %T, want text", res.Content[0])
	}
	raw := text.Text
	var body struct {
		Error struct {
			Code      string              `json:"code"`
			Detail    string              `json:"detail"`
			Hint      string              `json:"hint"`
			BlockedBy []app.PolicyBlocker `json:"blocked_by"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatalf("error body: %v\n%s", err, raw)
	}
	if body.Error.Code != app.CodeRevertBlockedByPolicy {
		t.Fatalf("body code = %q: %s", body.Error.Code, raw)
	}
	if len(body.Error.BlockedBy) != 1 || body.Error.BlockedBy[0].ID != blocker.ID ||
		body.Error.BlockedBy[0].Kind != "policy" || body.Error.BlockedBy[0].Name != "mcp-revert-blocker" ||
		len(body.Error.BlockedBy[0].Rules) != 1 || body.Error.BlockedBy[0].Rules[0].Pattern != "blocked.example.com" {
		t.Fatalf("blocked_by = %+v: %s", body.Error.BlockedBy, raw)
	}
	// Every identity field is printed unconditionally, the MCP body included: an agent driving
	// this face must see the same rule an operator reading REST sees, zero values and all.
	for _, field := range []string{
		`"pattern":"blocked.example.com"`, `"match":"subdomains"`, `"action":"nxdomain"`,
		`"category":""`, `"clients":[]`, `"priority":20`,
		`"not_before":null`, `"not_after":null`,
	} {
		if !strings.Contains(raw, field) {
			t.Errorf("MCP refusal body omits %s: %s", field, raw)
		}
	}
	// The remedy REST states is stated here too. Without it an agent has the code and the
	// blockers but must guess which call clears them, which is the gap this assertion closes.
	if body.Error.Hint == "" {
		t.Fatalf("MCP refusal carries no hint: %s", raw)
	}
	if want := "revoke each named policy with DELETE /api/v1/policies/{id}, then retry the revert"; !strings.Contains(body.Error.Hint, want) {
		t.Fatalf("MCP hint = %q, want the policy remedy (%q)", body.Error.Hint, want)
	}
	// Parity, not just presence: the hint an agent reads over MCP is the one REST returns for
	// the same refusal, because both faces report one service error.
	var ae *app.Error
	if !errors.As(err, &ae) {
		t.Fatalf("refusal is not an app.Error: %T", err)
	}
	if body.Error.Hint != ae.Hint {
		t.Fatalf("MCP hint = %q, service hint = %q", body.Error.Hint, ae.Hint)
	}

	after, err := f.svcs.Intelligence.PublishStatus(adminCtx)
	if err != nil {
		t.Fatalf("publish status after refusal: %v", err)
	}
	if after.Generation != before.Generation {
		t.Fatalf("refused revert moved generation %d -> %d", before.Generation, after.Generation)
	}

	// The remedy: revoke the named policy, call again, and the revert succeeds.
	if err := f.svcs.Policies.DeletePolicy(adminCtx, blocker.ID); err != nil {
		t.Fatalf("revoke blocking policy: %v", err)
	}
	out, err := tl.Call(f.toolCtx(t, "admin", tl), f.svcs, args)
	if err != nil {
		t.Fatalf("revert after revoke: %v", err)
	}
	if !strings.Contains(strings.ToLower(jsonOf(t, out)), "generation") {
		t.Fatalf("revert result = %v", out)
	}
}

// activatePolicy decides the pending approval for a policy created in enforce mode, the same
// gate the product uses, so the test acts through real state rather than a privileged shortcut.
func (f *fixture) activatePolicy(t *testing.T, id string) {
	t.Helper()
	page, err := f.svcs.Approvals.ListApprovals(f.ctx(t, "admin"), app.ApprovalFilter{State: "pending"})
	if err != nil {
		t.Fatalf("list approvals: %v", err)
	}
	issued, err := f.svcs.Auth.IssueToken(f.ctx(t, "admin"), app.TokenRequest{AgentID: "approver", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("issue approver: %v", err)
	}
	p, err := f.svcs.Auth.Authenticate(transportFacts(context.Background(), "mcp-stdio", "tools/call approvals.decide", "127.0.0.1"), issued.Secret)
	if err != nil {
		t.Fatalf("authenticate approver: %v", err)
	}
	ctx := app.WithPrincipal(context.Background(), p)
	ctx = app.WithCall(ctx, app.CallInfo{Route: "POST /api/v1/approvals/x/decide", Method: "POST"})
	for _, a := range page.Approvals {
		if a.ObjectID == id {
			if _, err := f.svcs.Approvals.DecideApproval(ctx, a.ID, app.ApprovalDecision{Approve: true}); err != nil {
				t.Fatalf("activate %s: %v", id, err)
			}
			return
		}
	}
	t.Fatalf("no pending approval for policy %s", id)
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}
