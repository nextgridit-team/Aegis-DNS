package app_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
)

// TestThousandMutationsAudit is M3 criterion 8's volume leg: 1,000 mutating calls produce
// 1,000 entries, each with actor, token, transport and outcome, and the chain still verifies.
func TestThousandMutationsAudit(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/auth/tokens")
	before, err := h.store.AuditCount(context.Background())
	if err != nil {
		t.Fatalf("audit count before: %v", err)
	}
	const n = 1000
	for i := 0; i < n; i++ {
		if _, err := h.services.Auth.IssueToken(ctx, app.TokenRequest{AgentID: fmt.Sprintf("bulk-%d", i)}); err != nil {
			t.Fatalf("issue %d: %v", i, err)
		}
	}
	after, err := h.store.AuditCount(context.Background())
	if err != nil {
		t.Fatalf("audit count after: %v", err)
	}
	if after-before != n {
		t.Fatalf("audit entries added = %d, want %d", after-before, n)
	}
	page, err := h.services.Audit.ListAudit(ctx, audit.Filter{})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	for _, e := range page.Entries {
		if e.Action != "token.issue" {
			continue
		}
		if e.ActorID == "" || e.TokenID == "" || e.Transport == "" || e.Outcome == "" {
			t.Fatalf("entry missing attribution fields: %+v", e)
		}
	}
	check, err := h.services.Audit.VerifyChain(ctx, "", "")
	if err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	if !check.Intact || check.Entries < n {
		t.Fatalf("chain after %d mutations: %+v", n, check)
	}
}
