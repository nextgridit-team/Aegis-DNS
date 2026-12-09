package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// Approval is a pending or decided human decision on a mutating request.
type Approval struct {
	ID          string    `json:"id"`
	Action      string    `json:"action"`
	ObjectType  string    `json:"object_type"`
	ObjectID    string    `json:"object_id"`
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	State       string    `json:"state"`
	DecidedBy   string    `json:"decided_by,omitempty"`
	DecidedAt   time.Time `json:"decided_at,omitempty"`
	Reason      string    `json:"reason,omitempty"`
}

// ApprovalDecision is the body of DecideApproval.
type ApprovalDecision struct {
	Approve bool   `json:"approve"`
	Reason  string `json:"reason"`
}

// ApprovalFilter narrows an approval listing.
type ApprovalFilter struct {
	State  string `json:"state,omitempty"`
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// ApprovalPage is one page of approvals.
type ApprovalPage struct {
	Approvals []Approval `json:"approvals"`
	Next      string     `json:"next,omitempty"`
}

func toApproval(a storage.ApprovalRow) Approval {
	out := Approval{
		ID: a.ID, Action: a.Action, ObjectType: a.ObjectType, ObjectID: a.ObjectID,
		RequestedBy: a.RequestedBy, RequestedAt: a.RequestedAt, ExpiresAt: a.ExpiresAt,
		State: a.State, DecidedBy: a.DecidedBy, Reason: a.Reason,
	}
	if a.DecidedAt != nil {
		out.DecidedAt = *a.DecidedAt
	}
	return out
}

// ListApprovals [read] pages approvals. Expiry is applied here, at the read, so an undecided
// request cannot linger: its approval becomes expired and the policy it guards is revoked.
func (s *policyService) ListApprovals(ctx context.Context, f ApprovalFilter) (ApprovalPage, error) {
	if _, err := s.authorize(ctx, op{action: "approval.list", objectType: "approval", need: ScopeRead}); err != nil {
		return ApprovalPage{}, err
	}
	if s.deps.Approvals == nil {
		return ApprovalPage{Approvals: []Approval{}}, nil
	}
	expired, err := s.deps.Approvals.ExpireApprovals(ctx, s.now())
	if err != nil {
		return ApprovalPage{}, Internal(err.Error())
	}
	for _, id := range expired {
		if a, gerr := s.deps.Approvals.GetApproval(ctx, id); gerr == nil {
			_ = s.deps.Policies.SetPolicyState(ctx, a.ObjectID, policy.PolicyRevoked.String())
		}
	}
	limit := s.limit(f.Limit)
	rows, err := s.deps.Approvals.ListApprovals(ctx, f.State, f.Cursor, limit+1)
	if err != nil {
		return ApprovalPage{}, Internal(err.Error())
	}
	page := ApprovalPage{Approvals: make([]Approval, 0, len(rows))}
	for i, r := range rows {
		if i == limit {
			page.Next = rows[i-1].ID
			break
		}
		page.Approvals = append(page.Approvals, toApproval(r))
	}
	return page, nil
}

// DecideApproval [mutate] [scope: admin] approves or rejects a pending change. The decider must
// be a different principal from the requester; approval activates the policy through the same
// active-name predicate every other activation uses.
func (s *policyService) DecideApproval(ctx context.Context, id string, d ApprovalDecision) (Approval, error) {
	o := op{action: "approval.decide", objectType: "approval", objectID: id, need: ScopeAdmin}
	p, err := s.authorize(ctx, o)
	if err != nil {
		return Approval{}, err
	}
	if s.deps.Approvals == nil {
		return Approval{}, Internal("approvals are not configured")
	}
	a, err := s.deps.Approvals.GetApproval(ctx, id)
	if errors.Is(err, storage.ErrNoSuchApproval) {
		return Approval{}, NotFound("approval", id)
	}
	if err != nil {
		return Approval{}, Internal(err.Error())
	}
	if a.State != storage.ApprovalPending {
		return Approval{}, Conflict("approval " + id + " is already " + a.State)
	}
	if a.RequestedByToken == p.TokenID || a.RequestedBy == p.AgentID {
		_ = s.auditResult(ctx, p, o, audit.OutcomeDenied, "self-approval refused; requester is the decider")
		return Approval{}, BadRequest("an approval must be decided by a principal other than the requester")
	}

	if !d.Approve {
		if strings.TrimSpace(d.Reason) == "" {
			return Approval{}, Invalid("reason", "a rejection must give a reason")
		}
		won, err := s.deps.Approvals.DecideApproval(ctx, id, storage.ApprovalRejected, p.AgentID, s.now(), d.Reason)
		if err != nil {
			return Approval{}, Internal(err.Error())
		}
		if !won {
			return Approval{}, Conflict("approval " + id + " was decided concurrently")
		}
		if err := s.deps.Policies.SetPolicyState(ctx, a.ObjectID, policy.PolicyRevoked.String()); err != nil {
			return Approval{}, Internal(err.Error())
		}
		if err := s.auditResult(ctx, p, o, audit.OutcomeAllowed, "rejected: "+d.Reason); err != nil {
			return Approval{}, err
		}
		return s.reloadApproval(ctx, id)
	}

	// Approve: activate the policy the approval guards. Re-run the name predicate first, so
	// approval cannot bypass the active-name rule.
	row, err := s.deps.Policies.GetPolicy(ctx, a.ObjectID)
	if errors.Is(err, storage.ErrNoSuchPolicy) {
		return Approval{}, NotFound("policy", a.ObjectID)
	}
	if err != nil {
		return Approval{}, Internal(err.Error())
	}
	if row.State != policy.PolicyPendingApproval.String() {
		return Approval{}, Conflict("policy " + a.ObjectID + " is " + row.State + ", not pending_approval")
	}
	if existing, err := s.activePolicyNamed(ctx, row.Name, row.ID); err != nil {
		return Approval{}, Internal(err.Error())
	} else if existing != nil {
		_ = s.auditResult(ctx, p, o, audit.OutcomeFailed, "name in use by active policy "+existing.ID)
		return Approval{}, nameConflict(row.Name, existing.ID)
	}
	won, err := s.deps.Approvals.DecideApproval(ctx, id, storage.ApprovalApproved, p.AgentID, s.now(), d.Reason)
	if err != nil {
		return Approval{}, Internal(err.Error())
	}
	if !won {
		return Approval{}, Conflict("approval " + id + " was decided concurrently")
	}
	if err := s.deps.Policies.SetPolicyState(ctx, row.ID, policy.PolicyActive.String()); err != nil {
		return Approval{}, Internal(err.Error())
	}
	if s.deps.Publisher != nil {
		if res, perr := s.deps.Publisher.Compile(ctx); perr != nil {
			_ = s.deps.Policies.SetEnforcement(ctx, row.ID, policy.EnforcementAccepted.String(), 0, s.now(),
				"stored; publish deferred: "+perr.Error())
		} else {
			s.publishCompiled(res, "apply")
		}
	}
	if err := s.auditResult(ctx, p, o, audit.OutcomeAllowed, "approved policy "+row.ID); err != nil {
		return Approval{}, err
	}
	return s.reloadApproval(ctx, id)
}

func (s *policyService) reloadApproval(ctx context.Context, id string) (Approval, error) {
	a, err := s.deps.Approvals.GetApproval(ctx, id)
	if err != nil {
		return Approval{}, Internal(err.Error())
	}
	return toApproval(a), nil
}

// requestApproval records the pending decision for a freshly stored policy and returns the
// policy in pending_approval without compiling it. Nothing reaches the engine until an admin
// decides.
func (s *policyService) requestApproval(ctx context.Context, p Principal, pol storage.PolicyRow, now time.Time) (policy.Policy, error) {
	o := op{action: "policy.create", objectType: "policy", objectID: pol.ID, need: ScopeAdmin}
	if s.deps.Approvals == nil {
		// Fail closed: a pending policy with no approval row could never be activated.
		_ = s.deps.Policies.SetPolicyState(ctx, pol.ID, policy.PolicyRevoked.String())
		_ = s.auditResult(ctx, p, o, audit.OutcomeFailed, "approvals are not configured")
		return policy.Policy{}, Internal("approvals are not configured")
	}
	apr := storage.ApprovalRow{
		ID:               s.id("apr"),
		Action:           "policy.create",
		ObjectType:       "policy",
		ObjectID:         pol.ID,
		RequestedBy:      p.AgentID,
		RequestedByToken: p.TokenID,
		RequestedAt:      now,
		ExpiresAt:        now.Add(s.deps.ApprovalTTL),
		State:            storage.ApprovalPending,
	}
	if err := s.deps.Approvals.CreateApproval(ctx, apr); err != nil {
		// The policy row exists but has no gate; close it rather than leave an activatable
		// pending policy nobody can decide.
		_ = s.deps.Policies.SetPolicyState(ctx, pol.ID, policy.PolicyRevoked.String())
		_ = s.auditResult(ctx, p, o, audit.OutcomeFailed, err.Error())
		return policy.Policy{}, Internal(err.Error())
	}
	if err := s.auditResult(ctx, p, o, audit.OutcomePending, "approval "+apr.ID+" requested"); err != nil {
		return policy.Policy{}, err
	}
	return toPolicy(pol, s.now())
}
