package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// PolicyService owns every change to the block/allow rule set. Transport layers must not
// compile rules, evaluate previews, or decide approvals themselves.
type PolicyService interface {
	// ListPolicies [read] [scope: read] pages stored policies with enforcement state.
	ListPolicies(ctx context.Context, f PolicyFilter) (PolicyPage, error)
	// GetPolicy [read] [scope: read] returns one policy.
	GetPolicy(ctx context.Context, id string) (policy.Policy, error)
	// PreviewPolicy [read] [scope: read] compiles a candidate in memory and reports its
	// impact and the rule-table diff it would apply. It never persists anything and never
	// publishes.
	PreviewPolicy(ctx context.Context, spec policy.PolicySpec) (policy.ImpactPreview, error)
	// PreviewDelete [read] [scope: read] returns the content diff deleting a policy would
	// apply. It is the dry run for a destructive operation, reachable with read scope.
	PreviewDelete(ctx context.Context, id string) (policy.RuleDiff, error)
	// PreviewRevert [read] [scope: read] returns the content diff reverting the ruleset to a
	// prior generation would apply, without publishing.
	PreviewRevert(ctx context.Context, generation uint64) (policy.RuleDiff, error)
	// CreatePolicy [mutate] [scope: admin] creates a permanent policy.
	CreatePolicy(ctx context.Context, spec policy.PolicySpec) (policy.Policy, error)
	// CreateTemporary [mutate] [scope: respond] creates an expiring policy. The TTL is
	// mandatory and clamped to the configured maximum.
	CreateTemporary(ctx context.Context, spec policy.TempPolicySpec) (policy.Policy, error)
	// UpdatePolicy [mutate] [scope: admin] supersedes a policy, producing a new version.
	UpdatePolicy(ctx context.Context, id string, spec policy.PolicySpec) (policy.Policy, error)
	// RevertPolicy [mutate] [scope: admin] restores a prior version as a new version.
	RevertPolicy(ctx context.Context, ref policy.PolicyVersionRef) (policy.Policy, error)
	// RevertRuleset [mutate] [scope: admin] restores the compiled set to a prior generation.
	RevertRuleset(ctx context.Context, generation uint64) (RevertReport, error)
	// DeletePolicy [mutate] [scope: admin] revokes a policy, retaining its rows.
	DeletePolicy(ctx context.Context, id string) error
}

// PolicyFilter narrows a policy listing.
type PolicyFilter struct {
	State       policy.PolicyState      `json:"state,omitempty"`
	Source      policy.SourceKind       `json:"source,omitempty"`
	ClientID    string                  `json:"client_id,omitempty"`
	Enforcement policy.EnforcementState `json:"enforcement,omitempty"`
	Cursor      string                  `json:"cursor,omitempty"`
	Limit       int                     `json:"limit,omitempty"`
}

// PolicyPage is one page of policies.
type PolicyPage struct {
	Policies []policy.Policy `json:"policies"`
	Next     string          `json:"next,omitempty"`
}

// RevertReport describes a ruleset rollback.
type RevertReport struct {
	FromGeneration uint64 `json:"from_generation"`
	ToGeneration   uint64 `json:"to_generation"`
	RulesRemoved   int    `json:"rules_removed"`
	RulesRestored  int    `json:"rules_restored"`
}

type policyService struct{ base }

func (s *policyService) ListPolicies(ctx context.Context, f PolicyFilter) (PolicyPage, error) {
	if _, err := s.authorize(ctx, op{action: "policy.list", objectType: "policy", need: ScopeRead}); err != nil {
		return PolicyPage{}, err
	}
	state := ""
	if f.State != 0 {
		state = f.State.String()
	}
	rows, err := s.deps.Policies.ListPolicies(ctx, state, f.Cursor, s.limit(f.Limit)+1)
	if err != nil {
		return PolicyPage{}, Internal(err.Error())
	}
	page := PolicyPage{Policies: []policy.Policy{}}
	for i, row := range rows {
		if i == s.limit(f.Limit) {
			prev := rows[i-1]
			page.Next = storage.Cursor(prev.Name, prev.ID)
			break
		}
		pol, err := toPolicy(row)
		if err != nil {
			return PolicyPage{}, Internal(err.Error())
		}
		if f.Enforcement != 0 && pol.Enforcement.State != f.Enforcement {
			continue
		}
		page.Policies = append(page.Policies, pol)
	}
	return page, nil
}

func (s *policyService) GetPolicy(ctx context.Context, id string) (policy.Policy, error) {
	if _, err := s.authorize(ctx, op{action: "policy.get", objectType: "policy", objectID: id, need: ScopeRead}); err != nil {
		return policy.Policy{}, err
	}
	row, err := s.deps.Policies.GetPolicy(ctx, id)
	if errors.Is(err, storage.ErrNoSuchPolicy) {
		return policy.Policy{}, NotFound("policy", id)
	}
	if err != nil {
		return policy.Policy{}, Internal(err.Error())
	}
	return toPolicy(row)
}

// PreviewPolicy is inert by construction: the candidate is compiled into a throwaway set,
// replayed against recorded query history, and dropped. No row is inserted, no generation
// is published, and the live set is never touched.
func (s *policyService) PreviewPolicy(ctx context.Context, spec policy.PolicySpec) (policy.ImpactPreview, error) {
	if _, err := s.authorize(ctx, op{action: "policy.preview", objectType: "policy", need: ScopeRead}); err != nil {
		return policy.ImpactPreview{}, err
	}
	rules, err := candidateRules(spec)
	if err != nil {
		return policy.ImpactPreview{}, err
	}
	set, err := policy.Compile(policy.CompileSpec{
		Generation: 0,
		Compiler:   s.deps.CompilerVersion,
		CompiledAt: s.now(),
		Rules:      rules,
		Tags:       s.deps.ClientTags,
	})
	if err != nil {
		return policy.ImpactPreview{}, Invalid("rules", err.Error())
	}
	samples, err := s.deps.Queries.QuerySamples(ctx, s.now().Add(-24*time.Hour), policy.PreviewMaxSamples)
	if err != nil {
		return policy.ImpactPreview{}, Internal(err.Error())
	}
	window := policy.ImpactWindow{Hours: 24, Samples: make([]policy.QuerySample, 0, len(samples))}
	for _, row := range samples {
		window.Samples = append(window.Samples, policy.QuerySample{
			Name: row.Name, QType: row.QType, ClientID: row.ClientID,
			ClientTag: row.ClientTag, Hits: 1,
		})
	}
	// The diff is against the stored policy with the same name, so previewing an update
	// shows the rules that would be removed; a name with no stored policy is a create and
	// every rule is added. Ids are never compared (D65).
	current, err := s.currentRulesForName(ctx, spec.Name)
	if err != nil {
		return policy.ImpactPreview{}, err
	}
	preview := policy.Preview(set, window)
	preview.Diff = policy.DiffRules(current, rules)
	return preview, nil
}

// PreviewDelete returns the content a delete would remove, with read scope. It is the dry
// run for the destructive policy route; it writes nothing.
func (s *policyService) PreviewDelete(ctx context.Context, id string) (policy.RuleDiff, error) {
	if _, err := s.authorize(ctx, op{action: "policy.preview_delete", objectType: "policy", objectID: id, need: ScopeRead}); err != nil {
		return policy.RuleDiff{}, err
	}
	row, err := s.deps.Policies.GetPolicy(ctx, id)
	if errors.Is(err, storage.ErrNoSuchPolicy) {
		return policy.RuleDiff{}, NotFound("policy", id)
	}
	if err != nil {
		return policy.RuleDiff{}, Internal(err.Error())
	}
	rules, err := s.rulesOf(row)
	if err != nil {
		return policy.RuleDiff{}, Internal(err.Error())
	}
	return policy.DiffRules(rules, nil), nil
}

// PreviewRevert returns the diff from the live ruleset to a prior generation. It is the
// read-scope dry run for the destructive ruleset revert; it publishes nothing.
func (s *policyService) PreviewRevert(ctx context.Context, generation uint64) (policy.RuleDiff, error) {
	if _, err := s.authorize(ctx, op{action: "generation.preview_revert", objectType: "generation",
		objectID: strconv.FormatUint(generation, 10), need: ScopeRead}); err != nil {
		return policy.RuleDiff{}, err
	}
	if generation == 0 {
		return policy.RuleDiff{}, Invalid("generation", "generation must be a positive integer")
	}
	var current []policy.Rule
	latest, err := s.deps.Publisher.LatestGeneration(ctx)
	if err != nil {
		return policy.RuleDiff{}, Internal(err.Error())
	}
	if latest.Generation != 0 {
		current, err = s.deps.Publisher.RulesAt(ctx, latest.Generation)
		if err != nil {
			return policy.RuleDiff{}, Internal(err.Error())
		}
	}
	target, err := s.deps.Publisher.RulesAt(ctx, generation)
	if errors.Is(err, os.ErrNotExist) {
		return policy.RuleDiff{}, NotFound("generation", strconv.FormatUint(generation, 10))
	}
	if err != nil {
		return policy.RuleDiff{}, Internal(err.Error())
	}
	return policy.DiffRules(current, target), nil
}

// currentRulesForName returns the stored rules of the active policy carrying name, or an
// empty slice when there is none. It reads every active policy rather than adding a store
// query: the set is small and the service layer already owns this seam.
func (s *policyService) currentRulesForName(ctx context.Context, name string) ([]policy.Rule, error) {
	rows, err := s.deps.Policies.ActivePolicies(ctx)
	if err != nil {
		return nil, Internal(err.Error())
	}
	for _, row := range rows {
		if row.Name == name {
			rules, err := s.rulesOf(row)
			if err != nil {
				return nil, Internal(err.Error())
			}
			return rules, nil
		}
	}
	return nil, nil
}

func (s *policyService) rulesOf(row storage.PolicyRow) ([]policy.Rule, error) {
	var rules []policy.Rule
	err := json.Unmarshal([]byte(row.RulesJSON), &rules)
	return rules, err
}

// activePolicyNamed returns the active policy carrying name, ignoring excludeID. It reads
// ActivePolicies - the same set the compiler publishes - so a soft-deleted or expired policy
// does not reserve its name, and a policy never conflicts with itself.
func (s *policyService) activePolicyNamed(ctx context.Context, name, excludeID string) (*storage.PolicyRow, error) {
	rows, err := s.deps.Policies.ActivePolicies(ctx)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		if rows[i].Name == name && rows[i].ID != excludeID {
			return &rows[i], nil
		}
	}
	return nil, nil
}

// nameConflict is the one refusal shape for the active-name rule: 409 conflict naming the policy that already
// holds the name, on both create and update.
func nameConflict(name, existingID string) *Error {
	return Conflict("policy name " + strconv.Quote(name) + " is already used by active policy " + existingID)
}

func (s *policyService) CreatePolicy(ctx context.Context, spec policy.PolicySpec) (policy.Policy, error) {
	p, err := s.authorize(ctx, op{action: "policy.create", objectType: "policy", objectID: spec.Name, need: ScopeAdmin})
	if err != nil {
		return policy.Policy{}, err
	}
	if err := spec.Validate(); err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.create", objectType: "policy", objectID: spec.Name, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return policy.Policy{}, fromPolicyError(err)
	}
	// The active-name rule: a name must identify at most one ACTIVE policy. An agent operating by name
	// (which the MCP tools encourage) must never face an ambiguous name. Soft-deleted and
	// expired policies are not active, so they do not reserve theirs.
	if existing, err := s.activePolicyNamed(ctx, spec.Name, ""); err != nil {
		return policy.Policy{}, Internal(err.Error())
	} else if existing != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.create", objectType: "policy", objectID: spec.Name, need: ScopeAdmin},
			audit.OutcomeFailed, "name in use by active policy "+existing.ID)
		return policy.Policy{}, nameConflict(spec.Name, existing.ID)
	}
	// A permanent enforce policy is a wider change than a responder may make alone: it is
	// stored as pending_approval and only DecideApproval can activate it. Monitor policies
	// observe without enforcing, so they stay on the immediate path.
	// A nil approval store is a wiring defect (production wires it): keep the immediate path
	// rather than strand a pending policy that no principal could ever decide.
	pending := spec.Mode == policy.ModeEnforce
	state := policy.PolicyActive.String()
	if pending {
		state = policy.PolicyPendingApproval.String()
	}
	now := s.now()
	row := storage.PolicyRow{
		ID:          s.id("pol"),
		Name:        spec.Name,
		Description: spec.Description,
		Mode:        spec.Mode.String(),
		Priority:    spec.Priority,
		ClientIDs:   strings.Join(spec.ClientIDs, ","),
		RulesJSON:   mustRulesJSON(spec.Rules),
		State:       state,
		Version:     1,
		CreatedBy:   p.AgentID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Enforcement: policy.EnforcementAccepted.String(),
	}
	created, err := s.deps.Policies.CreatePolicy(ctx, row)
	if err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.create", objectType: "policy", objectID: spec.Name, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return policy.Policy{}, Internal(err.Error())
	}
	if pending {
		return s.requestApproval(ctx, p, created, now)
	}
	// Persist the authoring object first, then ask the engine-facing compiler to publish.
	// A busy publisher is not a lost policy: the row is stored and the next publish picks it
	// up, which is why the failure is reported as accepted-with-detail rather than rolled
	// back.
	if _, perr := s.deps.Publisher.Compile(ctx); perr != nil {
		detail := "stored; publish deferred: " + perr.Error()
		_ = s.deps.Policies.SetEnforcement(ctx, created.ID, policy.EnforcementAccepted.String(), 0, s.now(), detail)
		created.EnfDetail = detail
	}
	if err := s.auditResult(ctx, p, op{action: "policy.create", objectType: "policy", objectID: created.ID, need: ScopeAdmin},
		audit.OutcomeAllowed, ""); err != nil {
		return policy.Policy{}, err
	}
	return toPolicy(created)
}

// CreateTemporary is the respond-scope fast path: the policy expires, and the compiler
// stops including it once it has (storage.ActivePolicies filters on expiry). TTL is
// mandatory, and a TTL above the configured maximum is clamped, with the clamp reported in
// the returned enforcement detail so the caller is not silently obeyed.
func (s *policyService) CreateTemporary(ctx context.Context, spec policy.TempPolicySpec) (policy.Policy, error) {
	o := op{action: "policy.create_temporary", objectType: "policy", objectID: spec.Name, need: ScopeRespond}
	p, err := s.authorize(ctx, o)
	if err != nil {
		return policy.Policy{}, err
	}
	if err := spec.Validate(); err != nil {
		_ = s.auditResult(ctx, p, o, audit.OutcomeFailed, err.Error())
		return policy.Policy{}, fromPolicyError(err)
	}
	if spec.TTL <= 0 {
		_ = s.auditResult(ctx, p, o, audit.OutcomeFailed, "ttl must be positive")
		return policy.Policy{}, Invalid("ttl", "ttl must be positive; omit it to create a permanent policy")
	}
	if strings.TrimSpace(spec.IncidentID) == "" {
		_ = s.auditResult(ctx, p, o, audit.OutcomeFailed, "incident_id is required")
		return policy.Policy{}, Invalid("incident_id", "a temporary policy must name the incident it responds to")
	}
	// The active-name rule holds here too: a temporary policy is active, so it must not create a second
	// active holder of the name. Same predicate, same 409, same audit.
	if existing, err := s.activePolicyNamed(ctx, spec.Name, ""); err != nil {
		return policy.Policy{}, Internal(err.Error())
	} else if existing != nil {
		_ = s.auditResult(ctx, p, o, audit.OutcomeFailed, "name in use by active policy "+existing.ID)
		return policy.Policy{}, nameConflict(spec.Name, existing.ID)
	}
	ttl := spec.TTL
	clamped := false
	if ttl > s.deps.MaxTempTTL {
		ttl = s.deps.MaxTempTTL
		clamped = true
	}
	now := s.now()
	expires := now.Add(ttl)
	row := storage.PolicyRow{
		ID:          s.id("pol"),
		Name:        spec.Name,
		Description: spec.Description,
		Mode:        spec.Mode.String(),
		Priority:    spec.Priority,
		ClientIDs:   strings.Join(spec.ClientIDs, ","),
		RulesJSON:   mustRulesJSON(spec.Rules),
		State:       policy.PolicyActive.String(),
		Version:     1,
		CreatedBy:   p.AgentID,
		CreatedAt:   now,
		UpdatedAt:   now,
		ExpiresAt:   &expires,
		IncidentID:  spec.IncidentID,
		Reason:      spec.Reason,
		Enforcement: policy.EnforcementAccepted.String(),
	}
	created, err := s.deps.Policies.CreatePolicy(ctx, row)
	if err != nil {
		_ = s.auditResult(ctx, p, o, audit.OutcomeFailed, err.Error())
		return policy.Policy{}, Internal(err.Error())
	}
	if _, perr := s.deps.Publisher.Compile(ctx); perr != nil {
		detail := "stored; publish deferred: " + perr.Error()
		_ = s.deps.Policies.SetEnforcement(ctx, created.ID, policy.EnforcementAccepted.String(), 0, s.now(), detail)
		created.EnfDetail = detail
	}
	reason := spec.Reason
	if reason == "" {
		reason = "incident " + spec.IncidentID
	}
	if clamped {
		reason += "; ttl clamped to " + ttl.String()
	}
	if err := s.auditResult(ctx, p, o, audit.OutcomeAllowed, reason); err != nil {
		return policy.Policy{}, err
	}
	out, err := toPolicy(created)
	if err != nil {
		return policy.Policy{}, Internal(err.Error())
	}
	if clamped {
		out.Enforcement.Detail = "ttl clamped to " + ttl.String()
	}
	return out, nil
}

func (s *policyService) UpdatePolicy(ctx context.Context, id string, spec policy.PolicySpec) (policy.Policy, error) {
	p, err := s.authorize(ctx, op{action: "policy.update", objectType: "policy", objectID: id, need: ScopeAdmin})
	if err != nil {
		return policy.Policy{}, err
	}
	if err := spec.Validate(); err != nil {
		return policy.Policy{}, fromPolicyError(err)
	}
	row, err := s.deps.Policies.GetPolicy(ctx, id)
	if errors.Is(err, storage.ErrNoSuchPolicy) {
		return policy.Policy{}, NotFound("policy", id)
	}
	if err != nil {
		return policy.Policy{}, Internal(err.Error())
	}
	if row.State == policy.PolicyPendingApproval.String() {
		return policy.Policy{}, Conflict("policy " + id + " has a pending approval; decide it before editing")
	}
	// Monitor -> enforce in place is an escalation: the policy is already active, so no
	// approval guards the change. Refuse rather than silently re-route an operation whose 200
	// means "updated"; the documented path is a new enforce policy that goes through approval.
	if row.State == policy.PolicyActive.String() && row.Mode == policy.ModeMonitor.String() && spec.Mode == policy.ModeEnforce {
		_ = s.auditResult(ctx, p, op{action: "policy.update", objectType: "policy", objectID: id, need: ScopeAdmin},
			audit.OutcomeFailed, "monitor->enforce escalation refused: the approval path is required")
		return policy.Policy{}, BadRequest("changing an active monitor policy to enforce is an escalation; create an enforce policy (POST /api/v1/policies) and have a second admin approve it (POST /api/v1/approvals/{id}/decide)")
	}
	// The active-name rule: the update must not leave two active policies sharing a name (excluding itself,
	// so a no-op rename is not a conflict). Checked here, in the one service both REST and
	// MCP call, so the two faces cannot diverge.
	if existing, err := s.activePolicyNamed(ctx, spec.Name, row.ID); err != nil {
		return policy.Policy{}, Internal(err.Error())
	} else if existing != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.update", objectType: "policy", objectID: id, need: ScopeAdmin},
			audit.OutcomeFailed, "name in use by active policy "+existing.ID)
		return policy.Policy{}, nameConflict(spec.Name, existing.ID)
	}
	row.Name = spec.Name
	row.Description = spec.Description
	row.Mode = spec.Mode.String()
	row.Priority = spec.Priority
	row.ClientIDs = strings.Join(spec.ClientIDs, ",")
	row.RulesJSON = mustRulesJSON(spec.Rules)
	row.Version++
	row.Enforcement = policy.EnforcementAccepted.String()
	updated, err := s.deps.Policies.UpdatePolicy(ctx, row)
	if err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.update", objectType: "policy", objectID: id, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return policy.Policy{}, Internal(err.Error())
	}
	if _, perr := s.deps.Publisher.Compile(ctx); perr != nil {
		_ = s.deps.Policies.SetEnforcement(ctx, updated.ID, policy.EnforcementAccepted.String(), 0, s.now(),
			"stored; publish deferred: "+perr.Error())
	}
	if err := s.auditResult(ctx, p, op{action: "policy.update", objectType: "policy", objectID: id, need: ScopeAdmin},
		audit.OutcomeAllowed, "version "+strconv.FormatInt(updated.Version, 10)); err != nil {
		return policy.Policy{}, err
	}
	return toPolicy(updated)
}

func (s *policyService) RevertPolicy(ctx context.Context, ref policy.PolicyVersionRef) (policy.Policy, error) {
	p, err := s.authorize(ctx, op{action: "policy.revert", objectType: "policy", objectID: ref.PolicyID, need: ScopeAdmin})
	if err != nil {
		return policy.Policy{}, err
	}
	if ref.Version == 0 {
		return policy.Policy{}, Invalid("version", "version must be a positive integer")
	}
	row, err := s.deps.Policies.GetPolicy(ctx, ref.PolicyID)
	if errors.Is(err, storage.ErrNoSuchPolicy) {
		return policy.Policy{}, NotFound("policy", ref.PolicyID)
	}
	if err != nil {
		return policy.Policy{}, Internal(err.Error())
	}
	// A revert restores CONTENT, never state. Only an active policy can be reverted; the
	// lifecycle column is not written here, so SetPolicyState remains the only transition
	// writer and no revert can activate, revive or un-reject a policy.
	if row.State != policy.PolicyActive.String() {
		_ = s.auditResult(ctx, p, op{action: "policy.revert", objectType: "policy", objectID: ref.PolicyID, need: ScopeAdmin},
			audit.OutcomeFailed, "revert refused: policy is "+row.State+"; a revert restores content of an active policy only")
		return policy.Policy{}, Conflict("policy " + row.ID + " is " + row.State + "; a revert restores the content of an active policy only. To apply a prior version, submit a new policy from that version and have it approved — a rejection is final until a new request.")
	}
	old, err := s.deps.Policies.PolicyVersion(ctx, ref.PolicyID, int64(ref.Version))
	if errors.Is(err, storage.ErrNoSuchPolicyVersion) {
		return policy.Policy{}, NotFound("policy version", ref.PolicyID+"@"+strconv.FormatUint(uint64(ref.Version), 10))
	}
	if err != nil {
		return policy.Policy{}, Internal(err.Error())
	}
	// The active-name rule holds on revert too: the reverted version's name becomes the head's name, so check
	// it against the other active policies before the write (excluding this policy itself).
	if existing, err := s.activePolicyNamed(ctx, old.Name, row.ID); err != nil {
		return policy.Policy{}, Internal(err.Error())
	} else if existing != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.revert", objectType: "policy", objectID: ref.PolicyID, need: ScopeAdmin},
			audit.OutcomeFailed, "name in use by active policy "+existing.ID)
		return policy.Policy{}, nameConflict(old.Name, existing.ID)
	}
	// Restoring mode obeys the same escalation rule as an update: an active monitor policy
	// cannot become enforce through a revert either.
	if row.Mode == policy.ModeMonitor.String() && old.Mode == policy.ModeEnforce.String() {
		_ = s.auditResult(ctx, p, op{action: "policy.revert", objectType: "policy", objectID: ref.PolicyID, need: ScopeAdmin},
			audit.OutcomeFailed, "monitor->enforce escalation refused: the approval path is required")
		return policy.Policy{}, Conflict("changing an active monitor policy to enforce is an escalation; create an enforce policy (POST /api/v1/policies) and have a second admin approve it (POST /api/v1/approvals/{id}/decide)")
	}
	// Revert is an append, not an overwrite: the old content becomes version head+1.
	row.Name = old.Name
	row.Description = old.Description
	row.Mode = old.Mode
	row.Priority = old.Priority
	row.ClientIDs = old.ClientIDs
	row.RulesJSON = old.RulesJSON
	row.Version++
	row.Enforcement = policy.EnforcementAccepted.String()
	updated, err := s.deps.Policies.UpdatePolicy(ctx, row)
	if err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.revert", objectType: "policy", objectID: ref.PolicyID, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return policy.Policy{}, Internal(err.Error())
	}
	if _, perr := s.deps.Publisher.Compile(ctx); perr != nil {
		_ = s.deps.Policies.SetEnforcement(ctx, updated.ID, policy.EnforcementAccepted.String(), 0, s.now(),
			"stored; publish deferred: "+perr.Error())
	}
	if err := s.auditResult(ctx, p, op{action: "policy.revert", objectType: "policy", objectID: ref.PolicyID, need: ScopeAdmin},
		audit.OutcomeAllowed, "restored version "+strconv.FormatUint(uint64(ref.Version), 10)+" as version "+strconv.FormatInt(updated.Version, 10)); err != nil {
		return policy.Policy{}, err
	}
	return toPolicy(updated)
}

func (s *policyService) RevertRuleset(ctx context.Context, generation uint64) (RevertReport, error) {
	p, err := s.authorize(ctx, op{action: "generation.revert", objectType: "generation", objectID: strconv.FormatUint(generation, 10), need: ScopeAdmin})
	if err != nil {
		return RevertReport{}, err
	}
	if generation == 0 {
		return RevertReport{}, Invalid("generation", "generation must be a positive integer")
	}
	current, _ := s.deps.Publisher.LatestGeneration(ctx)
	res, err := s.deps.Publisher.RevertRuleset(ctx, generation)
	if err != nil {
		if errors.Is(err, ingest.ErrPublishBusy) {
			return RevertReport{}, Busy("another publication is in progress; retry shortly")
		}
		_ = s.auditResult(ctx, p, op{action: "generation.revert", objectType: "generation", objectID: strconv.FormatUint(generation, 10), need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return RevertReport{}, NotFound("generation", strconv.FormatUint(generation, 10))
	}
	report := RevertReport{
		FromGeneration: current.Generation,
		ToGeneration:   res.Generation,
		RulesRestored:  res.Rules,
	}
	if res.Rules < current.Rules {
		report.RulesRemoved = current.Rules - res.Rules
	}
	if err := s.auditResult(ctx, p, op{action: "generation.revert", objectType: "generation", objectID: strconv.FormatUint(res.Generation, 10), need: ScopeAdmin},
		audit.OutcomeAllowed, "content from generation "+strconv.FormatUint(generation, 10)); err != nil {
		return report, err
	}
	return report, nil
}

func (s *policyService) DeletePolicy(ctx context.Context, id string) error {
	p, err := s.authorize(ctx, op{action: "policy.delete", objectType: "policy", objectID: id, need: ScopeAdmin})
	if err != nil {
		return err
	}
	row, err := s.deps.Policies.GetPolicy(ctx, id)
	if errors.Is(err, storage.ErrNoSuchPolicy) {
		return NotFound("policy", id)
	}
	if err != nil {
		return Internal(err.Error())
	}
	if _, err := s.deps.Policies.RevokePolicy(ctx, row); err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.delete", objectType: "policy", objectID: id, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return Internal(err.Error())
	}
	_, _ = s.deps.Publisher.Compile(ctx)
	return s.auditResult(ctx, p, op{action: "policy.delete", objectType: "policy", objectID: id, need: ScopeAdmin},
		audit.OutcomeAllowed, "")
}

// candidateRules normalises an authoring body into compiled-form rules, without IDs: the
// compiler derives those. It is shared by preview and create so a preview evaluates exactly
// the rule shape a create would publish.
func candidateRules(spec policy.PolicySpec) ([]policy.Rule, error) {
	if spec.Name == "" {
		return nil, Invalid("name", "name is required")
	}
	out := make([]policy.Rule, 0, len(spec.Rules))
	for i, r := range spec.Rules {
		if r.Pattern == "" {
			return nil, Invalid("rules["+strconv.Itoa(i)+"].pattern", "pattern is required")
		}
		if r.Match == 0 || r.Action == 0 {
			return nil, Invalid("rules["+strconv.Itoa(i)+"]", "match and action are required")
		}
		r.ID = ""
		r.Source = policy.SourceManual
		r.NotBefore = time.Time{}
		r.NotAfter = time.Time{}
		if r.Priority == 0 {
			r.Priority = spec.Priority
		}
		id, err := policy.RuleID(r)
		if err != nil {
			return nil, Invalid("rules["+strconv.Itoa(i)+"]", err.Error())
		}
		r.ID = id
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, Invalid("rules", "at least one rule is required")
	}
	return out, nil
}

func mustRulesJSON(rules []policy.Rule) string {
	clean := make([]policy.Rule, len(rules))
	for i, r := range rules {
		r.ID = ""
		r.Source = policy.SourceManual
		clean[i] = r
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func fromPolicyError(err error) error {
	var ve *policy.ValueError
	if errors.As(err, &ve) {
		return Invalid(ve.Field, ve.Reason)
	}
	return Invalid("", err.Error())
}

func toPolicy(row storage.PolicyRow) (policy.Policy, error) {
	var spec policy.PolicySpec
	spec.Name = row.Name
	spec.Description = row.Description
	spec.Priority = row.Priority
	if err := spec.Mode.UnmarshalText([]byte(row.Mode)); err != nil {
		return policy.Policy{}, err
	}
	if row.ClientIDs != "" {
		spec.ClientIDs = strings.Split(row.ClientIDs, ",")
	}
	if err := json.Unmarshal([]byte(row.RulesJSON), &spec.Rules); err != nil {
		return policy.Policy{}, err
	}
	var state policy.PolicyState
	if err := state.UnmarshalText([]byte(row.State)); err != nil {
		return policy.Policy{}, err
	}
	var enf policy.EnforcementState
	if err := enf.UnmarshalText([]byte(row.Enforcement)); err != nil {
		return policy.Policy{}, err
	}
	out := policy.Policy{
		ID:          row.ID,
		Spec:        spec,
		Version:     uint32(row.Version),
		State:       state,
		CreatedAt:   row.CreatedAt,
		CreatedBy:   row.CreatedBy,
		Enforcement: policy.EnforcementStatus{State: enf, Generation: row.EnfGeneration, Detail: row.EnfDetail},
	}
	if row.VerifiedAt != nil {
		out.Enforcement.VerifiedAt = *row.VerifiedAt
	}
	if row.ExpiresAt != nil {
		out.ExpiresAt = *row.ExpiresAt
	}
	return out, nil
}
