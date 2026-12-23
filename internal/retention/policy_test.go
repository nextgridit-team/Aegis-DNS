package retention

import (
	"strings"
	"testing"
	"time"
)

// TestDefaultPolicyKeepsTheAuditLog pins the decision the defaults encode: recorded queries are
// pruned after a month, and the audit log is pruned by nobody until an operator says so. A
// closed finding is kept for the same month the queries it summarises are.
func TestDefaultPolicyKeepsTheAuditLog(t *testing.T) {
	p := DefaultPolicy()
	if p.QueryWindow != 30*24*time.Hour {
		t.Fatalf("query window = %s, want 720h", p.QueryWindow)
	}
	if p.AuditWindow != 0 {
		t.Fatalf("audit window = %s, want 0 (never prune)", p.AuditWindow)
	}
	if p.FindingWindow != 720*time.Hour {
		t.Fatalf("finding window = %s, want 720h", p.FindingWindow)
	}
	if p.EvidenceWindow != 720*time.Hour {
		t.Fatalf("evidence window = %s, want 720h: external evidence is bounded by default", p.EvidenceWindow)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("the defaults do not validate: %v", err)
	}
}

// TestPolicyValidationNamesTheSetting is the start-up contract: a policy that cannot be applied
// is refused with the setting named, because a window that is silently ignored leaves a table
// growing and a window applied by mistake deletes rows nobody agreed to lose.
func TestPolicyValidationNamesTheSetting(t *testing.T) {
	day := 24 * time.Hour
	month := 30 * 24 * time.Hour
	for _, tc := range []struct {
		name   string
		policy Policy
		want   string
	}{
		{
			name:   "query window zero",
			policy: Policy{QueryWindow: 0, FindingWindow: month, EvidenceWindow: month, SweepInterval: time.Minute, BatchSize: 10},
			want:   "-retention-query-window",
		},
		{
			name:   "query window negative",
			policy: Policy{QueryWindow: -time.Hour, FindingWindow: month, EvidenceWindow: month, SweepInterval: time.Minute, BatchSize: 10},
			want:   "-retention-query-window",
		},
		{
			name:   "audit window negative",
			policy: Policy{QueryWindow: day, AuditWindow: -time.Hour, FindingWindow: month, EvidenceWindow: month, SweepInterval: time.Minute, BatchSize: 10},
			want:   "-retention-audit-window",
		},
		{
			name:   "audit window shorter than the query window",
			policy: Policy{QueryWindow: day, AuditWindow: time.Hour, FindingWindow: month, EvidenceWindow: month, SweepInterval: time.Minute, BatchSize: 10},
			want:   "-retention-audit-window",
		},
		{
			name:   "evidence window zero",
			policy: Policy{QueryWindow: day, FindingWindow: month, EvidenceWindow: 0, SweepInterval: time.Minute, BatchSize: 10},
			want:   "-evidence-retention-window",
		},
		{
			name:   "evidence window negative",
			policy: Policy{QueryWindow: day, FindingWindow: month, EvidenceWindow: -time.Hour, SweepInterval: time.Minute, BatchSize: 10},
			want:   "-evidence-retention-window",
		},
		{
			name:   "finding window zero",
			policy: Policy{QueryWindow: day, FindingWindow: 0, EvidenceWindow: month, SweepInterval: time.Minute, BatchSize: 10},
			want:   "-detection-finding-window",
		},
		{
			name:   "finding window negative",
			policy: Policy{QueryWindow: day, FindingWindow: -time.Hour, EvidenceWindow: month, SweepInterval: time.Minute, BatchSize: 10},
			want:   "-detection-finding-window",
		},
		{
			name:   "sweep interval zero",
			policy: Policy{QueryWindow: day, FindingWindow: month, EvidenceWindow: month, SweepInterval: 0, BatchSize: 10},
			want:   "-retention-interval",
		},
		{
			name:   "batch size zero",
			policy: Policy{QueryWindow: day, FindingWindow: month, EvidenceWindow: month, SweepInterval: time.Minute, BatchSize: 0},
			want:   "-retention-batch",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Validate()
			if err == nil {
				t.Fatal("policy validated")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s", err, tc.want)
			}
		})
	}
}

// TestAuditWindowMayBeLongerThanTheQueryWindow is the shape the policy exists for: the record of
// who changed what outlives the traffic it describes.
func TestAuditWindowMayBeLongerThanTheQueryWindow(t *testing.T) {
	p := Policy{QueryWindow: 24 * time.Hour, AuditWindow: 365 * 24 * time.Hour, FindingWindow: 30 * 24 * time.Hour,
		EvidenceWindow: 30 * 24 * time.Hour, SweepInterval: time.Minute, BatchSize: 100}
	if err := p.Validate(); err != nil {
		t.Fatalf("a longer audit window was refused: %v", err)
	}
}

// TestAuditWindowEqualToTheQueryWindowIsAllowed: the rule is "not shorter", and the boundary is
// inside it.
func TestAuditWindowEqualToTheQueryWindowIsAllowed(t *testing.T) {
	p := Policy{QueryWindow: 24 * time.Hour, AuditWindow: 24 * time.Hour, FindingWindow: 30 * 24 * time.Hour,
		EvidenceWindow: 30 * 24 * time.Hour, SweepInterval: time.Minute, BatchSize: 100}
	if err := p.Validate(); err != nil {
		t.Fatalf("equal windows were refused: %v", err)
	}
}
