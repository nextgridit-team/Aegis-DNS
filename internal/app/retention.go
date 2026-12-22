package app

import (
	"context"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// RetentionPolicy is the configured retention in the terms an operator reads it: the two
// windows, how often a pass runs and how many rows one pass removes from one table.
//
// A zero AuditWindow is not a missing value: it is "the audit log is never pruned". The
// JSON says so by rendering the field as zero and the docs say the same, rather than the
// field disappearing and a reader assuming the default is what the deployment runs.
type RetentionPolicy struct {
	QueryWindow   time.Duration `json:"query_window"`
	AuditWindow   time.Duration `json:"audit_window"`
	FindingWindow time.Duration `json:"finding_window"`
	SweepInterval time.Duration `json:"sweep_interval"`
	BatchSize     int           `json:"batch_size"`
	// AuditPruned says in a word what AuditWindow means, so a reader does not have to know
	// that zero is the sentinel.
	AuditPruned bool `json:"audit_pruned"`
}

// RetentionStatus is what the status read reports about retention: the policy in effect, the
// oldest row each table still keeps, how many prune anchors the audit chain carries, and the
// last recorded pass per table.
//
// It is a field on the status payload rather than a route of its own because it answers the
// same question the rest of that payload answers - what state is this deployment in - and a
// second read to learn it is a second thing an operator has to know to look at.
type RetentionStatus struct {
	Policy           RetentionPolicy          `json:"policy"`
	QueryOldestAt    *time.Time               `json:"query_oldest_at,omitempty"`
	AuditOldestAt    *time.Time               `json:"audit_oldest_at,omitempty"`
	FindingsOldestAt *time.Time               `json:"findings_oldest_at,omitempty"`
	AuditAnchors     int                      `json:"audit_anchors"`
	LastPrune        []storage.RetentionPrune `json:"last_prune"`
}

// retentionStatus reads the retention state, or nil when this process holds no retention
// store. A nil answer is the honest one for a process that cannot see the tables: an empty
// status would say "no rows" when it means "not my question".
//
// A read failure is reported the same way, as a nil status, because the status call is the
// read an operator uses to find out what is wrong - failing the whole payload because one
// field could not be read hides the fields that could.
func (b base) retentionStatus(ctx context.Context) *RetentionStatus {
	if b.deps.Retention == nil {
		return nil
	}
	st, err := b.deps.Retention.RetentionState(ctx)
	if err != nil {
		return nil
	}
	out := &RetentionStatus{
		Policy:           b.deps.RetentionPolicy,
		QueryOldestAt:    st.QueryOldest,
		AuditOldestAt:    st.AuditOldest,
		FindingsOldestAt: st.FindingsOldest,
		AuditAnchors:     st.Anchors,
		LastPrune:        st.Last,
	}
	out.Policy.AuditPruned = out.Policy.AuditWindow > 0
	if out.LastPrune == nil {
		out.LastPrune = []storage.RetentionPrune{}
	}
	return out
}
