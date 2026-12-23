package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/events"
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
	// prior generation would apply, without publishing. The target carries the revert's
	// monitor filtering, so the diff and the revert cannot disagree about monitor rules.
	PreviewRevert(ctx context.Context, generation uint64) (policy.RuleDiff, error)
	// CreatePolicy [mutate] [scope: admin] creates a permanent policy.
	CreatePolicy(ctx context.Context, spec policy.PolicySpec) (policy.Policy, error)
	// CreateTemporary [mutate] [scope: respond] creates an expiring policy. The TTL is
	// mandatory and clamped to the configured maximum.
	CreateTemporary(ctx context.Context, spec policy.TempPolicySpec) (policy.Policy, error)
	// ProposeContainment [read] [scope: read] derives the containment a create would
	// make for a finding and previews its impact, including the client coverage the
	// default scope actually governs and the widened preview an explicit "all" scope
	// would get. Writes nothing.
	ProposeContainment(ctx context.Context, findingID, scope string) (ContainmentProposal, error)
	// ContainFinding [mutate] [scope: respond] creates the finding's containment as a
	// temporary policy scoped to the finding's client by default, linked back to the
	// finding. Idempotent on the finding: while a containment is active, a repeat
	// returns the policy already holding it.
	ContainFinding(ctx context.Context, findingID string, d ContainmentCreate) (ContainmentResult, error)
	// FindingContainments [read] [scope: read] returns every policy linked to the
	// finding, active or expired or revoked, newest first: the finding's half of the
	// both-way link.
	FindingContainments(ctx context.Context, findingID string) ([]policy.Policy, error)
	// UpdatePolicy [mutate] [scope: admin] supersedes a policy, producing a new version.
	UpdatePolicy(ctx context.Context, id string, spec policy.PolicySpec) (policy.Policy, error)
	// RevertPolicy [mutate] [scope: admin] restores a prior version as a new version.
	RevertPolicy(ctx context.Context, ref policy.PolicyVersionRef) (policy.Policy, error)
	// RevertRuleset [mutate] [scope: admin] restores the compiled set to a prior generation.
	RevertRuleset(ctx context.Context, generation uint64) (RevertReport, error)
	// DeletePolicy [mutate] [scope: admin] revokes a policy, retaining its rows.
	DeletePolicy(ctx context.Context, id string) error
	// TestPolicy [observe] [scope: read] probes the live rule table for this policy's
	// patterns, refreshes its EnforcementStatus and returns it with Observed set
	// (contract 1.0.63). It is the ONLY writer of VerifiedBlocking: a "verified" claim
	// that some other path could also make would be a claim with no probe behind it.
	TestPolicy(ctx context.Context, id, clientTag string) (policy.EnforcementStatus, error)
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
	// MonitorDropped names each monitor policy whose rules the stored generation carried
	// and the revert did not restore, with the count. A generation published while monitor
	// policies still compiled carries their rules; restoring them would put monitor rules
	// back on the wire, so the revert drops them and says so here rather than restoring
	// them quietly.
	MonitorDropped []ingest.MonitorDrop `json:"monitor_dropped,omitempty"`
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
		pol, err := toPolicy(row, s.now())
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
	return toPolicy(row, s.now())
}

// PreviewPolicy is inert by construction: the candidate is compiled into a throwaway set,
// replayed against recorded query history, and dropped. No row is inserted, no generation
// is published, and the live set is never touched.
func (s *policyService) PreviewPolicy(ctx context.Context, spec policy.PolicySpec) (policy.ImpactPreview, error) {
	if _, err := s.authorize(ctx, op{action: "policy.preview", objectType: "policy", need: ScopeRead}); err != nil {
		return policy.ImpactPreview{}, err
	}
	return s.previewSpec(ctx, spec)
}

// previewSpec computes a candidate's impact preview: the shared body of every preview
// face. The policy preview authorizes as itself; the containment proposal authorizes
// as a finding read and then derives its candidate here, so the derivation and the
// operator's own hand-written spec are previewed by one pass and cannot disagree
// about what a preview means.
func (s *policyService) previewSpec(ctx context.Context, spec policy.PolicySpec) (policy.ImpactPreview, error) {
	scope, err := s.clientScope(spec.ClientIDs)
	if err != nil {
		return policy.ImpactPreview{}, err
	}
	rules, err := candidateRules(spec, scope, s.deps.Clients.Tags())
	if err != nil {
		return policy.ImpactPreview{}, err
	}
	set, err := policy.Compile(policy.CompileSpec{
		Generation: 0,
		Compiler:   s.deps.CompilerVersion,
		CompiledAt: s.now(),
		Rules:      rules,
		Tags:       s.deps.Clients.Tags(),
	})
	if err != nil {
		return policy.ImpactPreview{}, Invalid("rules", err.Error())
	}
	window, truncated, err := s.sampleWindow(ctx)
	if err != nil {
		return policy.ImpactPreview{}, err
	}
	// The diff is against the stored policy with the same name, so previewing an update
	// shows the rules that would be removed; a name with no stored policy is a create and
	// every rule is added. Ids are never compared (D65). Mode is treated the way the
	// compiler treats it: a monitor candidate contributes no rules to the live set, so
	// its diff is empty against nothing and reports only what leaves the set against an
	// enforce policy.
	current, err := s.currentRulesForName(ctx, spec.Name)
	if err != nil {
		return policy.ImpactPreview{}, err
	}
	diffRules := rules
	if spec.Mode == policy.ModeMonitor {
		diffRules = nil
	}
	preview := policy.Preview(set, window)
	preview.ClientCoverage = s.tagCoverage(scope)
	preview.Diff = policy.DiffRules(current, diffRules)
	// Storage may have cut the window before the pure preview ever saw it; either cut
	// makes the counts lower bounds, and the response says so once for both.
	preview.HistoryTruncated = preview.HistoryTruncated || truncated
	return preview, nil
}

// sampleWindow replays the last 24 hours of recorded queries the way a preview
// counts them: the history every candidate is measured against. truncated says the
// store cut the sample short, which the preview reports as a lower bound.
func (s *policyService) sampleWindow(ctx context.Context) (policy.ImpactWindow, bool, error) {
	sampleRows, truncated, err := s.deps.Queries.QuerySamples(ctx, s.now().Add(-24*time.Hour), policy.PreviewMaxSamples)
	if err != nil {
		return policy.ImpactWindow{}, false, Internal(err.Error())
	}
	window := policy.ImpactWindow{Hours: 24, Samples: make([]policy.QuerySample, 0, len(sampleRows))}
	for _, row := range sampleRows {
		// Hits is the group's query count, so a name queried many times counts that many
		// times, not once.
		//
		// The data plane records which client asked (its binding id) when the recorder
		// knew one, and its tag on every row. Either way the log never records the
		// address the query came from, so the sources are the addresses the client's
		// prefixes cover — one representative per prefix, its base address, taken from
		// the id when the row carries one and otherwise from every binding that
		// produces the recorded tag. A client with no prefixes either way (an id the
		// config no longer binds, a tag no binding produces) replays with no address,
		// and a network-scoped rule does not admit it: the preview says the rule does
		// not touch that history rather than guessing a network for it.
		declared := s.deps.Clients.PrefixesForID(row.ClientID)
		if row.ClientID == "" {
			declared = s.deps.Clients.PrefixesForTag(row.ClientTag)
		}
		var sources []netip.Addr
		for _, p := range declared {
			sources = append(sources, sampleAddr(p))
		}
		window.Samples = append(window.Samples, policy.QuerySample{
			Name: row.Name, QType: row.QType, ClientID: row.ClientID,
			ClientTag: row.ClientTag, Hits: row.Hits, Sources: sources,
		})
	}
	return window, truncated, nil
}

// sampleAddr picks the address a replayed sample asks from inside one prefix a
// client's binding declares: the prefix's base address, unmapped so a 4-in-6
// spelling of an IPv4 prefix asks the same question the packet path asks. A
// bare address (which config also accepts) is its own representative.
//
// A binding prefix that does not parse has already passed config validation, so
// this is a config/validator disagreement, not an operator mistake — it panics
// rather than skipping the prefix, because a skipped prefix would replay that
// client's history with no address and a network-scoped rule would quietly not
// apply to it.
func sampleAddr(p string) netip.Addr {
	if pref, err := netip.ParsePrefix(p); err == nil {
		return pref.Masked().Addr().Unmap()
	}
	if a, err := netip.ParseAddr(p); err == nil {
		return a.Unmap()
	}
	panic("app: client prefix " + strconv.Quote(p) + " passed config validation but does not parse")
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
	// The target is what the revert would publish, not the generation's stored record:
	// rules owned by policies that are monitor mode now are dropped, the same filter
	// RevertRuleset applies, so the preview can never promise a revert that re-applies
	// monitor rules. The current side stays as stored — the live set may still carry them,
	// and their removal is part of the diff an operator needs to see.
	target, err := s.deps.Publisher.RevertRulesAt(ctx, generation)
	if errors.Is(err, os.ErrNotExist) {
		return policy.RuleDiff{}, NotFound("generation", strconv.FormatUint(generation, 10))
	}
	if err != nil {
		return policy.RuleDiff{}, Internal(err.Error())
	}
	return policy.DiffRules(current, target), nil
}

// currentRulesForName returns the rules the live set carries from the active policy holding
// name, or an empty slice when there is none. A monitor policy contributes no rules to the
// live set - the compiler never turns its rules into live rules - so it counts as no stored
// rules for the diff, exactly as it does at publish time. It reads every active policy
// rather than adding a store query: the set is small and the service layer already owns
// this seam.
func (s *policyService) currentRulesForName(ctx context.Context, name string) ([]policy.Rule, error) {
	rows, err := s.deps.Policies.ActivePolicies(ctx)
	if err != nil {
		return nil, Internal(err.Error())
	}
	for _, row := range rows {
		if row.Name == name {
			if row.Mode == policy.ModeMonitor.String() {
				return nil, nil
			}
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

// toPolicyBlockers lifts the compiler's refusal detail into the transport-neutral shape the
// service error carries.
func toPolicyBlockers(blocks []ingest.PolicyBlock) []PolicyBlocker {
	out := make([]PolicyBlocker, 0, len(blocks))
	for _, b := range blocks {
		out = append(out, PolicyBlocker{
			Kind:  string(b.Kind),
			ID:    b.ID,
			Name:  b.Name,
			Rules: b.Rules,
		})
	}
	return out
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
	// The scope gate runs before the write, so a client_ids list that cannot be resolved is
	// refused instead of stored and compiled as "every client".
	scope, err := s.clientScope(spec.ClientIDs)
	if err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.create", objectType: "policy", objectID: spec.Name, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return policy.Policy{}, err
	}
	// A rule scoped to a tag the policy's own scope cannot carry could never fire. The compiler
	// refuses it, and a stored row the compiler refuses wedges every later publish for the whole
	// installation, so the refusal belongs here: before the write, with nothing stored. Preview
	// already runs this, which is what makes the two agree.
	if _, err := candidateRules(spec, scope, s.deps.Clients.Tags()); err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.create", objectType: "policy", objectID: spec.Name, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return policy.Policy{}, err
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
		Networks:    strings.Join(spec.Networks, ","),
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
		pol, aerr := s.requestApproval(ctx, p, created, now)
		if aerr == nil {
			s.attachClientTags(&pol, spec.ClientIDs)
		}
		return pol, aerr
	}
	// Persist the authoring object first, then ask the engine-facing compiler to publish.
	// A busy publisher is not a lost policy: the row is stored and the next publish picks it
	// up, which is why the failure is reported as accepted-with-detail rather than rolled
	// back.
	if res, perr := s.deps.Publisher.Compile(ctx); perr != nil {
		detail := "stored; publish deferred: " + perr.Error()
		_ = s.deps.Policies.SetEnforcement(ctx, created.ID, policy.EnforcementAccepted.String(), 0, s.now(), detail)
		created.EnfDetail = detail
	} else {
		s.publishCompiled(res, "apply")
	}
	if err := s.auditResult(ctx, p, op{action: "policy.create", objectType: "policy", objectID: created.ID, need: ScopeAdmin},
		audit.OutcomeAllowed, ""); err != nil {
		return policy.Policy{}, err
	}
	out, err := toPolicy(created, s.now())
	if err != nil {
		return policy.Policy{}, err
	}
	s.attachClientTags(&out, spec.ClientIDs)
	return out, nil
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
	return s.createTemporary(ctx, p, o, spec)
}

// auditRefusal records a refused write and returns what the caller returns: the
// denial itself, unless the record could not be written — a refusal nobody can
// read is worse than a missing record, so the audit failure wins.
func (s *policyService) auditRefusal(ctx context.Context, p Principal, o op, detail string, denial error) error {
	if err := s.auditResult(ctx, p, o, audit.OutcomeFailed, detail); err != nil {
		return err
	}
	return denial
}

// createTemporary is the one temporary-policy write path: everything after the
// authorization. The authoring route authorizes as policy.create_temporary; the
// containment service authorizes as finding.contain and then runs this same body, so
// a containment is stored, compiled, published, swept and audited exactly like any
// other temporary policy — the finding link is provenance it carries, not a second
// enforcement path.
func (s *policyService) createTemporary(ctx context.Context, p Principal, o op, spec policy.TempPolicySpec) (policy.Policy, error) {
	if err := s.validateTempSpec(ctx, p, o, spec); err != nil {
		return policy.Policy{}, err
	}
	// The active-name rule holds here too: a temporary policy is active, so it must not create a second
	// active holder of the name. Same predicate, same 409, same audit.
	if existing, err := s.activePolicyNamed(ctx, spec.Name, ""); err != nil {
		return policy.Policy{}, Internal(err.Error())
	} else if existing != nil {
		return policy.Policy{}, s.auditRefusal(ctx, p, o, "name in use by active policy "+existing.ID, nameConflict(spec.Name, existing.ID))
	}
	return s.storeTemporary(ctx, p, o, spec)
}

// validateTempSpec holds the gates every temporary-policy write passes before the
// store is touched: the spec's own shape, the scope it names, the rules that scope
// can carry, the ttl and incident it must carry, and — when the write is a
// containment — the finding its link names.
func (s *policyService) validateTempSpec(ctx context.Context, p Principal, o op, spec policy.TempPolicySpec) error {
	if err := spec.Validate(); err != nil {
		return s.auditRefusal(ctx, p, o, err.Error(), fromPolicyError(err))
	}
	// Same scope gate as the permanent path: the fast path is exactly where a responder
	// narrows a block to the client that is causing the incident, so an unresolvable
	// client_ids here must not become a block on everyone.
	scope, err := s.clientScope(spec.ClientIDs)
	if err != nil {
		return s.auditRefusal(ctx, p, o, err.Error(), err)
	}
	// As on the permanent path: a rule the policy's scope cannot carry is refused before the
	// write, because a stored row the compiler refuses stops every publish.
	if _, err := candidateRules(spec.PolicySpec, scope, s.deps.Clients.Tags()); err != nil {
		return s.auditRefusal(ctx, p, o, err.Error(), err)
	}
	if spec.TTL <= 0 {
		return s.auditRefusal(ctx, p, o, "ttl must be positive", Invalid("ttl", "ttl must be positive; omit it to create a permanent policy"))
	}
	if strings.TrimSpace(spec.IncidentID) == "" {
		return s.auditRefusal(ctx, p, o, "incident_id is required", Invalid("incident_id", "a temporary policy must name the incident it responds to"))
	}
	// A finding link, when one is carried, must name a finding that exists: the link
	// is provenance a reader follows, so it cannot point at an id nobody read. The
	// authoring routes never set the field — only the containment service does, and it
	// has the finding in hand — but this is the write path, so it holds the invariant
	// regardless of who calls it.
	if spec.FindingID == "" {
		return nil
	}
	if s.deps.Findings == nil {
		return s.auditRefusal(ctx, p, o, "findings are not configured", Internal("findings are not configured"))
	}
	if _, err := s.deps.Findings.GetFinding(ctx, spec.FindingID); err != nil {
		if errors.Is(err, storage.ErrNoFinding) {
			return s.auditRefusal(ctx, p, o, "finding_id names no finding", Invalid("finding_id", "a containment must name a finding that exists"))
		}
		return Internal(err.Error())
	}
	return nil
}

// storeTemporary writes the validated spec as a temporary policy, publishes it, and
// records the allowed outcome. The write is shared by the authoring route and the
// containment service; only the op and the principal differ.
func (s *policyService) storeTemporary(ctx context.Context, p Principal, o op, spec policy.TempPolicySpec) (policy.Policy, error) {
	ttl, clamped := s.clampTempTTL(spec.TTL)
	row := s.tempRow(spec, ttl, s.now(), p.AgentID)
	created, err := s.deps.Policies.CreatePolicy(ctx, row)
	if err != nil {
		return policy.Policy{}, s.auditRefusal(ctx, p, o, err.Error(), Internal(err.Error()))
	}
	if res, perr := s.deps.Publisher.Compile(ctx); perr != nil {
		detail := "stored; publish deferred: " + perr.Error()
		// The policy stands; the note says its publish was deferred. A note that could
		// not be written joins the detail rather than failing a stored policy.
		if serr := s.deps.Policies.SetEnforcement(ctx, created.ID, policy.EnforcementAccepted.String(), 0, s.now(), detail); serr != nil {
			detail += "; status note failed: " + serr.Error()
		}
		created.EnfDetail = detail
	} else {
		s.publishCompiled(res, "apply", spec.IncidentID)
	}
	reason := spec.Reason
	if reason == "" {
		reason = "incident " + spec.IncidentID
	} else {
		reason = "incident " + spec.IncidentID + "; " + reason
	}
	if clamped {
		reason += "; ttl clamped to " + ttl.String()
	}
	if err := s.auditResult(ctx, p, o, audit.OutcomeAllowed, reason); err != nil {
		return policy.Policy{}, err
	}
	out, err := toPolicy(created, s.now())
	if err != nil {
		return policy.Policy{}, Internal(err.Error())
	}
	s.attachClientTags(&out, spec.ClientIDs)
	if clamped {
		out.Enforcement.Detail = "ttl clamped to " + ttl.String()
	}
	return out, nil
}

// clampTempTTL caps a requested ttl at the deployment's maximum, reporting whether it
// did: a responder asking for longer still gets a containment, and the answer says
// what its ttl really is.
func (s *policyService) clampTempTTL(ttl time.Duration) (time.Duration, bool) {
	if ttl > s.deps.MaxTempTTL {
		return s.deps.MaxTempTTL, true
	}
	return ttl, false
}

// tempRow is the stored shape of a validated temporary spec: active from its first
// version, expiring on its own, the finding link carried as provenance.
func (s *policyService) tempRow(spec policy.TempPolicySpec, ttl time.Duration, now time.Time, agent string) storage.PolicyRow {
	expires := now.Add(ttl)
	return storage.PolicyRow{
		ID:          s.id("pol"),
		Name:        spec.Name,
		Description: spec.Description,
		Mode:        spec.Mode.String(),
		Priority:    spec.Priority,
		ClientIDs:   strings.Join(spec.ClientIDs, ","),
		Networks:    strings.Join(spec.Networks, ","),
		RulesJSON:   mustRulesJSON(spec.Rules),
		State:       policy.PolicyActive.String(),
		Version:     1,
		CreatedBy:   agent,
		CreatedAt:   now,
		UpdatedAt:   now,
		ExpiresAt:   &expires,
		IncidentID:  spec.IncidentID,
		Reason:      spec.Reason,
		FindingID:   spec.FindingID,
		Enforcement: policy.EnforcementAccepted.String(),
	}
}

func (s *policyService) UpdatePolicy(ctx context.Context, id string, spec policy.PolicySpec) (policy.Policy, error) {
	p, err := s.authorize(ctx, op{action: "policy.update", objectType: "policy", objectID: id, need: ScopeAdmin})
	if err != nil {
		return policy.Policy{}, err
	}
	if err := spec.Validate(); err != nil {
		return policy.Policy{}, fromPolicyError(err)
	}
	// An update can introduce, change or clear client_ids, so it passes the same gate a
	// create does: a scope that names nothing must not be written over the live policy.
	scope, err := s.clientScope(spec.ClientIDs)
	if err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.update", objectType: "policy", objectID: id, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return policy.Policy{}, err
	}
	// An update can bring a rule the new scope cannot carry; refuse it before the write for the
	// same reason a create does, and name the rule rather than the policy.
	if _, err := candidateRules(spec, scope, s.deps.Clients.Tags()); err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.update", objectType: "policy", objectID: id, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return policy.Policy{}, err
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
	row.Networks = strings.Join(spec.Networks, ",")
	row.RulesJSON = mustRulesJSON(spec.Rules)
	row.Version++
	row.Enforcement = policy.EnforcementAccepted.String()
	updated, err := s.deps.Policies.UpdatePolicy(ctx, row)
	if err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.update", objectType: "policy", objectID: id, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return policy.Policy{}, Internal(err.Error())
	}
	if res, perr := s.deps.Publisher.Compile(ctx); perr != nil {
		_ = s.deps.Policies.SetEnforcement(ctx, updated.ID, policy.EnforcementAccepted.String(), 0, s.now(),
			"stored; publish deferred: "+perr.Error())
	} else {
		s.publishCompiled(res, "apply")
	}
	if err := s.auditResult(ctx, p, op{action: "policy.update", objectType: "policy", objectID: id, need: ScopeAdmin},
		audit.OutcomeAllowed, "version "+strconv.FormatInt(updated.Version, 10)); err != nil {
		return policy.Policy{}, err
	}
	out, err := toPolicy(updated, s.now())
	if err != nil {
		return policy.Policy{}, err
	}
	s.attachClientTags(&out, spec.ClientIDs)
	return out, nil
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
	row.Networks = old.Networks
	row.RulesJSON = old.RulesJSON
	row.Version++
	row.Enforcement = policy.EnforcementAccepted.String()
	updated, err := s.deps.Policies.UpdatePolicy(ctx, row)
	if err != nil {
		_ = s.auditResult(ctx, p, op{action: "policy.revert", objectType: "policy", objectID: ref.PolicyID, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return policy.Policy{}, Internal(err.Error())
	}
	if res, perr := s.deps.Publisher.Compile(ctx); perr != nil {
		_ = s.deps.Policies.SetEnforcement(ctx, updated.ID, policy.EnforcementAccepted.String(), 0, s.now(),
			"stored; publish deferred: "+perr.Error())
	} else {
		s.publishCompiled(res, "apply")
	}
	if err := s.auditResult(ctx, p, op{action: "policy.revert", objectType: "policy", objectID: ref.PolicyID, need: ScopeAdmin},
		audit.OutcomeAllowed, "restored version "+strconv.FormatUint(uint64(ref.Version), 10)+" as version "+strconv.FormatInt(updated.Version, 10)); err != nil {
		return policy.Policy{}, err
	}
	return toPolicy(updated, s.now())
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
		var blocked *ingest.RevertBlockedError
		if errors.As(err, &blocked) {
			// A refused rollback is a denial, recorded with the same actor and object as any
			// other generation.revert outcome so an operator can trace who tried what. The object
			// is the generation the operator asked for, on both the denial and the success.
			blockers := toPolicyBlockers(blocked.Sources)
			if aerr := s.auditResult(ctx, p, op{action: "generation.revert", objectType: "generation", objectID: strconv.FormatUint(generation, 10), need: ScopeAdmin},
				audit.OutcomeDenied, "refused: "+blockerSummary(blockers)+" would re-apply the removed rules"); aerr != nil {
				return RevertReport{}, aerr
			}
			return RevertReport{}, RevertBlocked(generation, blockers)
		}
		if errors.Is(err, ingest.ErrPublishBusy) {
			return RevertReport{}, Busy("another publication is in progress; retry shortly")
		}
		_ = s.auditResult(ctx, p, op{action: "generation.revert", objectType: "generation", objectID: strconv.FormatUint(generation, 10), need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		if errors.Is(err, ingest.ErrNoGeneration) {
			return RevertReport{}, NotFound("generation", strconv.FormatUint(generation, 10))
		}
		// A store, snapshot-decode or compile failure names something real but unreadable: telling
		// the caller the generation is absent would be false, so the cause is reported as an
		// internal failure instead.
		return RevertReport{}, Internal(err.Error())
	}
	report := RevertReport{
		FromGeneration: current.Generation,
		ToGeneration:   res.Generation,
		RulesRestored:  res.Rules,
		MonitorDropped: res.MonitorDropped,
	}
	if res.Rules < current.Rules {
		report.RulesRemoved = current.Rules - res.Rules
	}
	// The object names the generation the operator asserted; the reason names the generation
	// that was actually published, so the two fields carry different facts and neither is
	// silently the other.
	if err := s.auditResult(ctx, p, op{action: "generation.revert", objectType: "generation", objectID: strconv.FormatUint(generation, 10), need: ScopeAdmin},
		audit.OutcomeAllowed, "published generation "+strconv.FormatUint(res.Generation, 10)+" with content from generation "+strconv.FormatUint(generation, 10)); err != nil {
		return report, err
	}
	if res.Generation != current.Generation {
		_ = s.publishEvent(events.TypePolicyReverted, PolicyRevertedEvent{
			FromGeneration: current.Generation, ToGeneration: res.Generation, Rules: res.Rules, Cause: "revert",
		})
	}
	return report, nil
}

// blockerSummary names the sources a refusal blames, by kind, for the audit reason.
func blockerSummary(blockers []PolicyBlocker) string {
	parts := make([]string, 0, len(blockers))
	for _, b := range blockers {
		parts = append(parts, b.Kind+" "+b.ID)
	}
	return strings.Join(parts, ", ")
}

// prober is the live rule table this process can ask. A single-process arrangement sets Engine and
// gets the loader that answers queries; the shipped topology sets Prober to a client of the
// resolver's verification socket. Neither set means there is nowhere to ask, and the caller must
// report that rather than invent an observation.
func (s *policyService) prober() Prober {
	if s.deps.Prober != nil {
		return s.deps.Prober
	}
	if s.deps.Engine != nil {
		return s.deps.Engine
	}
	return nil
}

// scopedProber is the optional half of Prober: a live table that can take a client tag
// and a source address. The verification client and the in-process loader both
// implement it; a test double that cannot answer a scope is refused rather than
// silently asked the unscoped question.
type scopedProber interface {
	VerifyFor(ctx context.Context, patterns []string, expected policy.Action, clientTag string, source netip.Addr) ([]dns.Verification, error)
}

// probeCase is one vantage point a policy test probes from: the rule asked,
// and the client tag and source address the data plane would answer from.
type probeCase struct {
	rule policy.Rule
	tag  string
	addr netip.Addr
}

// probeFrom asks the live table the question a source carrying the case's tag
// at its address would ask. An empty tag and a zero address are the unscoped
// question; a non-empty one on a table that cannot take it is an error, never
// an allow.
func probeFrom(ctx context.Context, p Prober, c probeCase) ([]dns.Verification, error) {
	if scoped, ok := p.(scopedProber); ok {
		return scoped.VerifyFor(ctx, []string{c.rule.Pattern}, c.rule.Action, c.tag, c.addr)
	}
	if c.tag != "" {
		return nil, errors.New("the live rule table cannot answer a client-scoped probe")
	}
	if c.addr.IsValid() {
		return nil, errors.New("the live rule table cannot answer a network-scoped probe")
	}
	return p.Verify(ctx, []string{c.rule.Pattern}, c.rule.Action)
}

// monitorEnforcement reports the enforcement status a monitor policy can honestly carry.
// A monitor policy's rules never reach a generation, so the states the mode makes possible
// are unknown and accepted, and no probe can verify blocking for it. A row stamped before
// monitor policies were excluded from the rule table can carry an enforce-shaped state —
// the bug compiled their rules and every publish stamped them loaded_by_engine, a probe
// could even have stamped verified_blocking — and reporting that state as current would
// claim the engine holds rules it does not. The stamp moves into the detail; the state
// says what the mode makes true.
func monitorEnforcement(stored policy.EnforcementStatus) policy.EnforcementStatus {
	const reason = "monitor policies never reach the rule table: there is no blocking to verify"
	switch stored.State {
	case policy.EnforcementUnknown, policy.EnforcementAccepted:
		stored.Detail = reason
		return stored
	default:
		// A stamp an enforce policy could carry — loaded_by_engine, verified_blocking,
		// failed — is not one the mode makes possible; the remap below handles it.
		stored.Detail = "stored state " + stored.State.String() +
			" predates monitor policies being excluded from the rule table; " + reason
		stored.State = policy.EnforcementAccepted
		// Accepted has no probe behind it, and the stamp's own verification time belongs
		// to the evidence the detail now describes, not to the state being reported.
		stored.VerifiedAt = time.Time{}
		return stored
	}
}

// TestPolicy is the probe and the single writer of VerifiedBlocking: a rule that says the
// engine blocks is only "verified" when a probe observed it, so the write happens here and
// nowhere else.
//
// It pushes each of the policy's patterns through the same evaluator the listener uses and
// writes the derived state through SetEnforcement, which touches the enforcement columns only:
// the lifecycle state column is not in that statement, so SetPolicyState remains the sole
// transition writer and a probe cannot activate or revive anything.
//
// When this process has no live rule table to ask (neither Deps.Prober nor Deps.Engine is set) the
// stored status is returned unchanged and nothing is claimed: a verification that did not run must
// not report success. When there is a prober and it cannot be reached, the answer says so — the
// probe's own fault, naming the socket, in Detail — and still nothing is written.
func (s *policyService) TestPolicy(ctx context.Context, id, clientTag string) (policy.EnforcementStatus, error) {
	o := op{action: "policy.test", objectType: "policy", objectID: id, need: ScopeRead}
	p, err := s.authorize(ctx, o)
	if err != nil {
		return policy.EnforcementStatus{}, err
	}
	row, err := s.deps.Policies.GetPolicy(ctx, id)
	if errors.Is(err, storage.ErrNoSuchPolicy) {
		return policy.EnforcementStatus{}, NotFound("policy", id)
	}
	if err != nil {
		return policy.EnforcementStatus{}, Internal(err.Error())
	}
	pol, err := toPolicy(row, s.now())
	if err != nil {
		return policy.EnforcementStatus{}, Internal(err.Error())
	}
	status := pol.Enforcement
	_ = s.auditResult(ctx, p, o, audit.OutcomeAllowed, "")
	// A monitor policy never reaches the rule table, so there is no live block of its own
	// to verify: a block a probe would observe on its patterns belongs to an enforce
	// policy. Probing anyway would stamp one policy's evidence onto another's row, so the
	// stored state plus the reason is the whole answer, and nothing is written.
	if row.Mode == policy.ModeMonitor.String() {
		return monitorEnforcement(status), nil
	}
	prober := s.prober()
	if prober == nil {
		return status, nil
	}

	rules, err := s.rulesOf(row)
	if err != nil {
		return policy.EnforcementStatus{}, Internal(err.Error())
	}
	if len(rules) == 0 {
		return policy.EnforcementStatus{}, Internal("policy " + id + " carries no rules to probe")
	}
	// A scoped policy is enforced only for the tags its clients resolve to. Probing it with
	// no identity asks the question an unbound source asks, and an unbound source is exactly
	// who the rule does not cover — so the probe would report allow for a policy that blocks
	// its intended clients. The tags come from the policy's client_ids when it carries them,
	// and from each rule's own clients otherwise: a temporary block scoped on the rule, which
	// is the shape policies.create accepts, keeps its tags there and not on the policy row.
	// Probe each tag a rule is scoped to, or the one the caller named, and keep the unscoped
	// question only for a rule that covers every client.
	//
	// The network scope works the same way: a rule scoped to prefixes is probed from an
	// address inside its first (lexically smallest) prefix — the base address — because a
	// probe from no address is the question a source with no address asks, and that source
	// is outside every network scope. A rule with both scopes is probed with a tag it names
	// and an address inside its network, one probe per combination.
	scopedAddr := func(r policy.Rule) netip.Addr {
		if len(r.Networks) == 0 {
			return netip.Addr{}
		}
		// The stored scope is canonical, so the first prefix is deterministic. The
		// base address is inside it by construction; a probe is an evaluation, not
		// a packet, so "network base" needs no address-assignment meaning here.
		p, err := netip.ParsePrefix(r.Networks[0])
		if err != nil {
			// Unreachable for stored rules, which canonicalNetworks validated;
			// a zero address reports the rule absent rather than probing it
			// unscoped, which would claim a verification that never ran.
			return netip.Addr{}
		}
		return p.Addr().Unmap()
	}
	var cases []probeCase
	switch {
	case clientTag != "":
		for _, r := range rules {
			cases = append(cases, probeCase{r, clientTag, scopedAddr(r)})
		}
	case row.ClientIDs != "":
		tags, err := s.deps.Clients.TagsForIDs(strings.Split(row.ClientIDs, ","))
		if err != nil {
			return policy.EnforcementStatus{}, Internal(err.Error())
		}
		if len(tags) == 0 {
			tags = []string{""}
		}
		for _, tag := range tags {
			for _, r := range rules {
				cases = append(cases, probeCase{r, tag, scopedAddr(r)})
			}
		}
	default:
		for _, r := range rules {
			addr := scopedAddr(r)
			if len(r.Clients) == 0 {
				cases = append(cases, probeCase{r, "", addr})
				continue
			}
			for _, tag := range r.Clients {
				cases = append(cases, probeCase{r, tag, addr})
			}
		}
	}
	next := policy.EnforcementLoadedByEngine
	// generation is the number the resolver reported, never the row's own: the row's generation is
	// what this process last wrote, and stamping it beside a fresh observation would date the
	// evidence with the management plane's bookkeeping instead of with the rule table that was
	// actually read. One probe must also see one generation — a table that moved between two rules
	// of the same policy did not observe one state, so nothing is stamped.
	var generation uint64
	generationKnown := false
	detail := ""
	blocked := false
	var observed *policy.ObservedAnswer
	for _, c := range cases {
		probes, err := probeFrom(ctx, prober, c)
		if err != nil {
			_ = s.auditResult(ctx, p, o, audit.OutcomeFailed, "probe failed: "+err.Error())
			status.State = policy.EnforcementFailed
			status.Detail = "verification could not observe the live rule table: " + err.Error()
			return status, nil
		}
		for _, v := range probes {
			if !generationKnown {
				generation, generationKnown = v.Generation, true
			} else if v.Generation != generation {
				_ = s.auditResult(ctx, p, o, audit.OutcomeFailed,
					fmt.Sprintf("probe observed generations %d and %d in one policy", generation, v.Generation))
				status.State = policy.EnforcementFailed
				status.Detail = fmt.Sprintf("verification observed two generations in one probe (%d, then %d): "+
					"the rule table moved while the policy was being probed, so nothing was stamped", generation, v.Generation)
				return status, nil
			}
			if observed == nil {
				observed = &policy.ObservedAnswer{Rcode: v.Rcode}
			}
			if !v.OK {
				next = policy.EnforcementFailed
				detail = v.Pattern + ": " + v.Detail
				if c.tag != "" {
					detail = "client tag " + c.tag + ": " + detail
				}
				if c.addr.IsValid() {
					detail = "source " + c.addr.String() + ": " + detail
				}
				continue
			}
			if observedBlocks(v) {
				blocked = true
			}
		}
	}
	switch {
	case next == policy.EnforcementFailed:
		// The probe disagreed with the rule. That is an observation about this call, not a
		// durable fact about the policy: a caller may probe any tag, including one the
		// policy does not cover, and writing `failed` from such a probe would let a read
		// request change the row it read. Report it and leave stored enforcement alone.
		status.State = next
		status.Detail = detail
		status.Observed = observed
		return status, nil
	case blocked && generation == 0:
		// A blocking observation arrived carrying no generation. Nothing here re-derives one - the
		// management plane does not hold the rule table and cannot date a probe it did not run -
		// so the claim is not made: an observation that cannot say which generation it saw is not
		// an observation of a state, and the row keeps what it held.
		_ = s.auditResult(ctx, p, o, audit.OutcomeFailed,
			"probe observed a block but reported generation 0, which names no published set")
		status.State = policy.EnforcementFailed
		status.Detail = "verification observed blocking but reported generation 0, which names no " +
			"published set, so nothing was stamped"
		return status, nil
	case blocked:
		next = policy.EnforcementVerifiedBlocking
		// Name the probed scope on success too. The failure detail has always carried
		// it, so a verified blocking on a scoped policy otherwise reads as if the
		// scope were not part of the question.
		if detail == "" {
			var named []string
			seenTag := map[string]bool{}
			seenAddr := map[string]bool{}
			for _, c := range cases {
				if c.tag != "" && !seenTag[c.tag] {
					seenTag[c.tag] = true
					named = append(named, "client tag "+c.tag)
				}
				if c.addr.IsValid() && !seenAddr[c.addr.String()] {
					seenAddr[c.addr.String()] = true
					named = append(named, "source "+c.addr.String())
				}
			}
			if len(named) > 0 {
				detail = strings.Join(named, ", ")
			}
		}
	default:
		// Every rule was observed to permit (an allow/exception policy probed against
		// itself). "verified_blocking" is a claim about blocking and the probe has just
		// observed that this policy does none, so the claim is not made and nothing is
		// written: the policy keeps the enforcement state it already had. The observation is
		// still returned, so the caller is not left guessing why the state did not move.
		status.Observed = observed
		status.Detail = ""
		return status, nil
	}
	at := s.now()
	if err := s.deps.Policies.SetEnforcement(ctx, row.ID, next.String(), generation, at, detail); err != nil {
		_ = s.auditResult(ctx, p, o, audit.OutcomeFailed, "enforcement write failed: "+err.Error())
		return policy.EnforcementStatus{}, Internal(err.Error())
	}
	status.State = next
	status.Generation = generation
	status.VerifiedAt = at
	status.Detail = detail
	status.Observed = observed
	return status, nil
}

// blockingRcodes are the response codes a probe can observe that mean the answer refused the
// name. NXDOMAIN (3) is the one the evaluator produces for a block. REFUSED (5) is also a
// refusal, so it counts if the resolver ever produces it — it does not today: dns.rcodeFor maps
// every action except NXDOMAIN to NOERROR. NOERROR (0) is deliberately absent because the
// evaluator uses it for both allow and NODATA, so the observed action decides (see
// observedBlocks). SERVFAIL (2) and anything else are failures to answer rather than policy
// verdicts and are not counted as blocking.
func blockingRcode(rcode int) bool {
	switch rcode {
	case mdns.RcodeNameError, mdns.RcodeRefused:
		return true
	}
	return false
}

// observedBlocks reports whether one probe's observation is a blocking outcome — the condition
// under which EnforcementVerifiedBlocking is an honest claim. The rcode is the
// primary evidence; NODATA shares NOERROR with allow, so the evaluated action distinguishes it.
func observedBlocks(v dns.Verification) bool {
	if blockingRcode(v.Rcode) {
		return true
	}
	return v.Observed == policy.ActionNXDomain || v.Observed == policy.ActionNoData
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
	res, cerr := s.deps.Publisher.Compile(ctx)
	if err := s.auditResult(ctx, p, op{action: "policy.delete", objectType: "policy", objectID: id, need: ScopeAdmin},
		audit.OutcomeAllowed, ""); err != nil {
		return err
	}
	// The delete only reaches a resolver if the compile that followed landed a generation
	// without the rule. A refusal means the row is revoked but still enforced, so nothing is
	// announced: the operator's event stream must not say a block is gone while it still is.
	// An unchanged compile is the same silence for the same reason: the rule was already out
	// of the compiled set (for example it was removed when another policy carrying it was
	// deleted), so revoking this row changed the data plane by nothing. There is no
	// policy.deleted frame without a generation to name, because no generation moved.
	if cerr == nil && res.Refusal() == nil && !res.Unchanged {
		_ = s.publishEvent(events.TypePolicyPublished, PolicyPublishedEvent{
			Generation: res.Generation, Rules: res.Rules, ContentHash: string(res.ContentHash), Cause: "delete",
			IncidentID: row.IncidentID,
		})
		_ = s.publishEvent(events.TypePolicyDeleted, PolicyDeletedEvent{
			PolicyID: id, Name: row.Name, Generation: res.Generation, Cause: "delete",
			IncidentID: row.IncidentID,
		})
	}
	return nil
}

// quoteTags renders a tag universe for an error message, sorted and quoted, so an operator sees
// exactly the tags a rule may name.
func quoteTags(tags []string) string {
	if len(tags) == 0 {
		return "no tags (no clients[] binding declares one)"
	}
	parts := make([]string, 0, len(tags))
	for _, t := range tags {
		parts = append(parts, strconv.Quote(t))
	}
	return strings.Join(parts, ", ")
}

// candidateRules normalises an authoring body into compiled-form rules, without IDs: the
// compiler derives those. It is shared by preview and create so a preview evaluates exactly
// the rule shape a create would publish, and so both refuse exactly what the compiler refuses
// — a stored row the compiler refuses stops every later publish, not just its own. scope is
// the policy-level client scope already resolved to tags (empty when the policy declares
// none); tags is the deployment's whole tag universe, the set a rule may name. The policy's
// network scope (spec.Networks) intersects every rule the same way. All are applied before
// the rule ID is derived, because the ID is a digest over the rule including its client tags
// and its networks.
func candidateRules(spec policy.PolicySpec, scope, tags []string) ([]policy.Rule, error) {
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
		if err := policy.RestrictClients(&r, scope); err != nil {
			var ve *policy.ValueError
			if errors.As(err, &ve) {
				return nil, Invalid("rules["+strconv.Itoa(i)+"].clients", ve.Reason)
			}
			return nil, Invalid("rules["+strconv.Itoa(i)+"].clients", err.Error())
		}
		// The network scope is validated and intersected here for the same reason the
		// client scope is: a rule that reaches storage with an unparsable or emptied
		// scope would stop every later publish, so the write refuses it first.
		if err := policy.RestrictNetworks(&r, spec.Networks); err != nil {
			var ve *policy.ValueError
			if errors.As(err, &ve) {
				return nil, Invalid("rules["+strconv.Itoa(i)+"].networks", ve.Reason)
			}
			return nil, Invalid("rules["+strconv.Itoa(i)+"].networks", err.Error())
		}
		// The compiler resolves a rule's tags against the same universe and refuses one no
		// binding produces; refusing it here keeps the write and the publish in agreement.
		known := make(map[string]bool, len(tags))
		for _, t := range tags {
			known[t] = true
		}
		for _, t := range r.Clients {
			if !known[t] {
				// Report the tag, not the rule: the tag is the typo an operator can act on, and
				// the tags that do exist are what they have to choose from.
				return nil, Invalid("rules["+strconv.Itoa(i)+"].clients",
					strconv.Quote(t)+" is not a tag any clients[] binding produces, so a rule scoped to it could never fire; "+
						"this deployment binds "+quoteTags(tags))
			}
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

// clientScope resolves a policy's client_ids into the tags its rules compile to. It is the
// gate both create paths and the preview pass through, so a scope can never be accepted on
// one face and ignored on another.
//
// A deployment with no client vocabulary refuses a scoped request and says which flag
// supplies one; an id no binding declares is refused naming the id and the ids that do
// exist. Neither is ever stored and dropped: a block whose scope was silently discarded
// applies to every client, which is the more dangerous of the two failures.
func (s *policyService) clientScope(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if !s.deps.Clients.Declared() {
		return nil, Invalid("client_ids",
			"this deployment describes no client identity, so client_ids cannot be resolved to a client tag "+
				"and a scoped policy would apply to every client; start aegisd with -resolver-config pointing at "+
				"the resolver's configuration file")
	}
	tags, err := s.deps.Clients.TagsForIDs(ids)
	if err != nil {
		return nil, Invalid("client_ids", err.Error())
	}
	return tags, nil
}

// attachClientTags names on the response the tag each named client id resolves to. The ids
// were resolved (and every one verified) on the way in, so this cannot fail: it repeats the
// resolution the compiled rules will enforce, in the order the spec named the clients. The
// reader of a create or update response sees the identity enforcement runs on — the tag, and
// the tag-mates it carries — rather than only the ids the request spelled.
func (s *policyService) attachClientTags(out *policy.Policy, ids []string) {
	if len(ids) == 0 || out == nil {
		return
	}
	seen := make(map[string]bool, len(ids))
	refs := make([]policy.ClientTagRef, 0, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		tag, ok := s.deps.Clients.TagForID(id)
		if !ok {
			// clientScope refused unknown ids before any write, so a miss here means the
			// vocabulary changed under a running request: leave the entry out rather than
			// print a tag the resolver no longer carries.
			continue
		}
		refs = append(refs, policy.ClientTagRef{ClientID: id, Tag: tag})
	}
	out.ClientTags = refs
}

// tagCoverage lists, per tag the candidate compiles to, the clients that tag covers from the
// client vocabulary: the shared-tag membership an approval must be judged against, whether
// or not those clients queried anything in the replayed window. Tags are sorted (clientScope
// sorts them); the client list per tag is capped with the true count beside it.
func (s *policyService) tagCoverage(tags []string) []policy.TagCoverage {
	if len(tags) == 0 {
		return nil
	}
	out := make([]policy.TagCoverage, 0, len(tags))
	for _, tag := range tags {
		ids := s.deps.Clients.IDsForTag(tag)
		cov := policy.TagCoverage{Tag: tag, ClientCount: len(ids)}
		if len(ids) > policy.CoverageClientsPerTag {
			ids = ids[:policy.CoverageClientsPerTag]
		}
		cov.Clients = ids
		out = append(out, cov)
	}
	return out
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

func toPolicy(row storage.PolicyRow, now time.Time) (policy.Policy, error) {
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
	if row.Networks != "" {
		spec.Networks = strings.Split(row.Networks, ",")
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
		IncidentID:  row.IncidentID,
		Reason:      row.Reason,
		FindingID:   row.FindingID,
		Enforcement: policy.EnforcementStatus{State: enf, Generation: row.EnfGeneration, Detail: row.EnfDetail},
	}
	if row.ExpiresAt != nil {
		out.ExpiresAt = *row.ExpiresAt
	}
	if row.VerifiedAt != nil {
		out.Enforcement.VerifiedAt = *row.VerifiedAt
	}
	// Expiry is a read filter in storage: an expired row is still stored as active and
	// ActivePolicies stops selecting it. Reading it back as active would tell an operator the
	// opposite of what the data plane enforces, so the reported state is derived from the same
	// deadline the selection filter uses. Nothing is written: SetPolicyState remains the only
	// lifecycle writer.
	if out.State == policy.PolicyActive && row.ExpiresAt != nil && !now.UTC().Before(*row.ExpiresAt) {
		out.State = policy.PolicyExpired
	}
	return out, nil
}
