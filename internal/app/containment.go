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

// Containment is the responder's one-move answer to a finding: a temporary policy that
// blocks the finding's domain for the finding's client and expires on its own.
//
// It is not a new enforcement path. A containment is a temporary policy — created by
// the same write the POST /api/v1/policies fast path uses, compiled by the same
// publisher, swept by the same expiry — carrying one field that path never takes from
// an operator: the finding it responds to. What the containment adds is the derivation
// (the finding names the client and the domain, so the responder does not re-type
// them) and the both-way link (the policy names the finding, the finding's
// containment view names the policy), so an operator reading either side can find the
// other.
//
// The scope law is the temporary-policy path's law, restated for a caller who did not
// choose the client: the finding's client is the default scope, and a deployment
// where that client cannot be scoped — no vocabulary, an id no binding declares, a
// finding that names no client at all — is refused rather than silently widened to
// every client. Widening is the operator's explicit choice, made in the request, and
// it is previewed on its own before it can be made.

// Containment scopes. The zero value of a request's Scope means the client scope.
const (
	// ContainmentScopeClient governs the finding's client — which the compiled rule
	// enforces as that client's tag, covering the tag's other members with the
	// preview saying so.
	ContainmentScopeClient = "client"
	// ContainmentScopeAll governs every client. It is the explicit widening choice;
	// a request must name it, and the proposal for it shows the unscoped impact.
	ContainmentScopeAll = "all"
)

// ContainmentCreate is one containment decision: how long, why, and for whom.
type ContainmentCreate struct {
	// TTL is the containment's lifetime. Mandatory and positive, like the temporary
	// policy path's TTL, and clamped to the same configured maximum.
	TTL time.Duration
	// Reason is the responder's account of the decision. Mandatory: a containment is
	// an act of response, and the audit entry that records it must say why.
	Reason string
	// Scope names the widening choice; "" means ContainmentScopeClient.
	Scope string
}

// ContainmentProposal is what a containment would do, derived from the finding. The
// spec is exactly what a create would submit — create re-derives it from the same
// finding, so the two cannot drift — and the preview is the impact that spec would
// have, computed by the same pass the policy preview uses.
type ContainmentProposal struct {
	// Scope is the scope this proposal reflects: "client" or "all".
	Scope string `json:"scope"`
	// Policy is the temporary policy a create would submit, minus its ttl and
	// reason, which are the responder's to give at create time.
	Policy policy.PolicySpec `json:"policy"`
	// Preview is the impact of Policy against recorded query history, including the
	// client coverage the compiled scope actually governs.
	Preview policy.ImpactPreview `json:"preview"`
	// Existing names the containment already in place, when one is active for the
	// finding. A create under the same conditions returns this policy rather than a
	// second one, so the proposal says so before the create is attempted.
	Existing *policy.Policy `json:"existing,omitempty"`
}

// ContainmentResult is the answer to a create: the policy that holds the finding's
// containment, and whether this call created it or found it already in place. The
// repeat case is not an error — the containment is idempotent on the finding, so a
// responder retried on a lost response gets the same policy back with Created false.
type ContainmentResult struct {
	Policy  policy.Policy `json:"policy"`
	Created bool          `json:"created"`
}

// ProposeContainment [read] [scope: read] derives the containment a create would make
// for a finding and previews its impact, without writing anything. The scope choice
// is the caller's: the default derives the client-scoped containment, and "all"
// derives the widened one — each previewed as itself, so widening is judged on its
// own blast radius and not on the client's.
func (s *policyService) ProposeContainment(ctx context.Context, findingID, scopeWanted string) (ContainmentProposal, error) {
	o := op{action: "finding.propose_containment", objectType: "finding", objectID: findingID, need: ScopeRead}
	if _, err := s.authorize(ctx, o); err != nil {
		return ContainmentProposal{}, err
	}
	f, err := s.containmentFinding(ctx, findingID)
	if err != nil {
		return ContainmentProposal{}, err
	}
	scope, err := containmentScope(scopeWanted)
	if err != nil {
		return ContainmentProposal{}, err
	}
	if err := s.containmentScoped(f, scope); err != nil {
		return ContainmentProposal{}, err
	}
	spec := containmentSpec(f, scope)
	preview, err := s.previewSpec(ctx, spec.PolicySpec)
	if err != nil {
		return ContainmentProposal{}, err
	}
	proposal := ContainmentProposal{Scope: scope, Policy: spec.PolicySpec, Preview: preview}
	// An active containment already linked to the finding is part of the answer: the
	// proposal says what a create would return before the create is attempted, which
	// is the fact an operator consulting the proposal is about to act on.
	if existing, err := s.activeContainment(ctx, findingID); err != nil {
		return ContainmentProposal{}, err
	} else if existing != nil {
		if held, err := toPolicy(*existing, s.now()); err == nil {
			s.attachClientTags(&held, rowClientIDs(existing))
			proposal.Existing = &held
		}
	}
	return proposal, nil
}

// ContainFinding [mutate] [scope: respond] creates the finding's containment: a
// temporary policy scoped to the finding's client by default, or to every client when
// the request explicitly widens. Repeating a containment that is still active returns
// the policy already holding it — one finding, one active containment — so a retried
// request cannot stack a second policy.
func (s *policyService) ContainFinding(ctx context.Context, findingID string, d ContainmentCreate) (ContainmentResult, error) {
	o := op{action: "finding.contain", objectType: "finding", objectID: findingID, need: ScopeRespond}
	p, err := s.authorize(ctx, o)
	if err != nil {
		return ContainmentResult{}, err
	}
	if strings.TrimSpace(d.Reason) == "" {
		return ContainmentResult{}, s.auditRefusal(ctx, p, o, "reason is required", Invalid("reason", "containing a finding must say why"))
	}
	if d.TTL <= 0 {
		return ContainmentResult{}, s.auditRefusal(ctx, p, o, "ttl must be positive", Invalid("ttl", "a containment is temporary; ttl must be positive"))
	}
	f, err := s.containmentFinding(ctx, findingID)
	if err != nil {
		return ContainmentResult{}, err
	}
	scope, err := containmentScope(d.Scope)
	if err != nil {
		return ContainmentResult{}, err
	}
	if err := s.containmentScoped(f, scope); err != nil {
		return ContainmentResult{}, s.auditRefusal(ctx, p, o, err.Error(), err)
	}
	// The repeat check runs after validation so a refusal stays a refusal: a retried
	// request with a missing reason or a non-positive ttl is told so, not handed the
	// existing policy as if it had asked correctly.
	existing, err := s.activeContainment(ctx, findingID)
	if err != nil {
		return ContainmentResult{}, err
	}
	if existing != nil {
		return s.containmentRepeat(ctx, p, o, existing)
	}
	spec := containmentSpec(f, scope)
	spec.TTL = d.TTL
	spec.Reason = strings.TrimSpace(d.Reason)
	created, err := s.createTemporary(ctx, p, o, spec)
	if err != nil {
		return ContainmentResult{}, err
	}
	return ContainmentResult{Policy: created, Created: true}, nil
}

// containmentRepeat answers a create whose finding is already contained: the policy
// holding it, created false, and the audit entry that says the request was answered
// from the existing containment rather than refused.
func (s *policyService) containmentRepeat(ctx context.Context, p Principal, o op, existing *storage.PolicyRow) (ContainmentResult, error) {
	held, err := toPolicy(*existing, s.now())
	if err != nil {
		return ContainmentResult{}, Internal(err.Error())
	}
	s.attachClientTags(&held, rowClientIDs(existing))
	if err := s.auditResult(ctx, p, o, audit.OutcomeAllowed, "finding already contained by policy "+existing.ID); err != nil {
		return ContainmentResult{}, err
	}
	return ContainmentResult{Policy: held, Created: false}, nil
}

// FindingContainments [read] [scope: read] returns every policy linked to a finding,
// active or not, newest first. This is the finding's half of the both-way link: the
// containment that is enforcing now carries state active, and the ones that expired
// or were revoked are still there, because what happened to a finding before is part
// of what an operator responding to it now needs to read.
func (s *policyService) FindingContainments(ctx context.Context, findingID string) ([]policy.Policy, error) {
	o := op{action: "finding.list_containment", objectType: "finding", objectID: findingID, need: ScopeRead}
	if _, err := s.authorize(ctx, o); err != nil {
		return nil, err
	}
	// The view is the finding's history, so a closed finding is read rather than
	// refused: what contained it before is exactly what an operator reading a closed
	// finding's record wants to see. Only existence is checked — the rows themselves
	// come from the policy side of the link.
	if s.deps.Findings == nil {
		return nil, Internal("findings are not configured")
	}
	if _, err := s.deps.Findings.GetFinding(ctx, findingID); errors.Is(err, storage.ErrNoFinding) {
		return nil, NotFound("finding", findingID)
	} else if err != nil {
		return nil, Internal(err.Error())
	}
	rows, err := s.deps.Policies.ListPoliciesByFinding(ctx, findingID)
	if err != nil {
		return nil, Internal(err.Error())
	}
	out := make([]policy.Policy, 0, len(rows))
	for i := range rows {
		held, err := toPolicy(rows[i], s.now())
		if err != nil {
			return nil, Internal(err.Error())
		}
		s.attachClientTags(&held, rowClientIDs(&rows[i]))
		out = append(out, held)
	}
	return out, nil
}

// containmentFinding reads the finding a containment acts on and refuses the two
// states a containment cannot answer: a finding that does not exist, and a closed
// finding, which is immutable history — the behaviour it named has ended, and a
// temporary block against it would be a block enforcing nothing.
func (s *policyService) containmentFinding(ctx context.Context, id string) (storage.FindingRow, error) {
	if s.deps.Findings == nil {
		return storage.FindingRow{}, Internal("findings are not configured")
	}
	row, err := s.deps.Findings.GetFinding(ctx, id)
	if errors.Is(err, storage.ErrNoFinding) {
		return storage.FindingRow{}, NotFound("finding", id)
	}
	if err != nil {
		return storage.FindingRow{}, Internal(err.Error())
	}
	if row.Status == storage.FindingClosed {
		return storage.FindingRow{}, Conflict("finding " + id + " is closed; a closed finding is history, and containment responds to open behaviour")
	}
	return row, nil
}

// containmentScoped applies the containment's scope law. A finding that names no
// client has no containment — there is no client to contain, and the request is
// refused rather than applied to everyone, whatever the scope field says, because
// widening beyond the affected clients presupposes affected clients. A finding that
// does name one is scoped to it by default through the same clientScope gate every
// scoped policy passes; a deployment that cannot resolve the id is refused there,
// with the reason that gate already gives. The widened scope skips the gate by
// design: it governs every client and names no tag.
func (s *policyService) containmentScoped(f storage.FindingRow, scope string) error {
	if f.ClientID == "" {
		return Invalid("scope", "finding "+f.ID+" names no client to contain; a containment is client-scoped by design and is refused rather than applied to every client")
	}
	if scope == ContainmentScopeClient {
		if _, err := s.clientScope([]string{f.ClientID}); err != nil {
			return err
		}
	}
	return nil
}

// containmentScope parses the request's scope choice. Empty is the client scope —
// the default the issue names — and anything but the two documented values is a
// refusal rather than a guess.
func containmentScope(want string) (string, error) {
	switch want {
	case "":
		return ContainmentScopeClient, nil
	case ContainmentScopeClient, ContainmentScopeAll:
		return want, nil
	default:
		return "", Invalid("scope", "a containment scope is \"client\" (the default) or \"all\"")
	}
}

// containmentSpec derives the temporary policy a containment of this finding is: one
// subdomains rule on the finding's domain, enforced, named after the finding so the
// link is readable in a policy listing too, scoped to the finding's client or to
// everyone per the scope choice. The incident the temporary path requires is the
// finding itself — the containment answers it.
func containmentSpec(f storage.FindingRow, scope string) policy.TempPolicySpec {
	spec := policy.PolicySpec{
		Name:        "contain-" + f.ID,
		Description: "containment of " + f.Domain + " and its subdomains for " + scopeAudience(f, scope) + " — finding " + f.ID,
		Rules: []policy.Rule{{
			Pattern: f.Domain,
			Match:   policy.MatchSubdomains,
			Action:  policy.ActionNXDomain,
		}},
		Mode: policy.ModeEnforce,
	}
	if scope == ContainmentScopeClient {
		spec.ClientIDs = []string{f.ClientID}
	}
	return policy.TempPolicySpec{
		PolicySpec: spec,
		IncidentID: f.ID,
		FindingID:  f.ID,
	}
}

// scopeAudience names who the derived policy governs, for its description.
func scopeAudience(f storage.FindingRow, scope string) string {
	if scope == ContainmentScopeClient {
		return "client " + f.ClientID
	}
	return "every client"
}

// activeContainment finds the policy actively holding the finding's containment:
// active, not expired, linked by finding_id. Nil when none is.
func (s *policyService) activeContainment(ctx context.Context, findingID string) (*storage.PolicyRow, error) {
	rows, err := s.deps.Policies.ActivePolicies(ctx)
	if err != nil {
		return nil, Internal(err.Error())
	}
	for i := range rows {
		if rows[i].FindingID == findingID {
			return &rows[i], nil
		}
	}
	return nil, nil
}

// rowClientIDs splits a stored policy's client ids, with nil for the empty string so
// an unscoped row reads as one that names no client rather than one that names "".
func rowClientIDs(row *storage.PolicyRow) []string {
	if row.ClientIDs == "" {
		return nil
	}
	return strings.Split(row.ClientIDs, ",")
}
