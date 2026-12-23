package policy

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// PolicyMode separates observation from enforcement. A monitor-mode policy's rules never
// reach the rule table the resolver serves from: they are authoring material for the
// preview, which reports what they would match.
type PolicyMode uint8

const (
	// ModeMonitor holds rules that never reach the rule table. The preview replays them
	// against recorded history; the data plane never sees them.
	ModeMonitor PolicyMode = iota + 1
	// ModeEnforce applies the policy's rules.
	ModeEnforce
)

// String returns the documented wire value.
func (m PolicyMode) String() string {
	switch m {
	case ModeMonitor:
		return "monitor"
	case ModeEnforce:
		return "enforce"
	default:
		return "policy.PolicyMode(" + strconv.Itoa(int(m)) + ")"
	}
}

// MarshalText emits the lowercase wire value (Encoding rules §3).
func (m PolicyMode) MarshalText() ([]byte, error) {
	switch m {
	case ModeMonitor, ModeEnforce:
		return []byte(m.String()), nil
	default:
		return nil, &ValueError{Field: "PolicyMode", Value: strconv.Itoa(int(m)), Reason: "not a wire value"}
	}
}

// UnmarshalText accepts only a documented wire value.
func (m *PolicyMode) UnmarshalText(b []byte) error {
	switch string(b) {
	case "monitor":
		*m = ModeMonitor
	case "enforce":
		*m = ModeEnforce
	default:
		return &ValueError{Field: "PolicyMode", Value: quote(string(b)), Reason: "not a wire value"}
	}
	return nil
}

// UnmarshalJSON accepts only a JSON string carrying a documented wire value.
func (m *PolicyMode) UnmarshalJSON(b []byte) error {
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return &ValueError{Field: "PolicyMode", Value: quote(string(b)), Reason: "must be a JSON string"}
	}
	return m.UnmarshalText(b[1 : len(b)-1])
}

// PolicyState is the authoring lifecycle, orthogonal to EnforcementState.
type PolicyState uint8

const (
	// PolicyDraft is authored but not active.
	PolicyDraft PolicyState = iota + 1
	// PolicyPendingApproval waits for an admin decision.
	PolicyPendingApproval
	// PolicyActive is part of the compiled set.
	PolicyActive
	// PolicyExpired is a temporary policy past its TTL.
	PolicyExpired
	// PolicyRevoked is deleted but retained for audit and revert.
	PolicyRevoked
)

// String returns the documented wire value.
func (s PolicyState) String() string {
	switch s {
	case PolicyDraft:
		return "draft"
	case PolicyPendingApproval:
		return "pending_approval"
	case PolicyActive:
		return "active"
	case PolicyExpired:
		return "expired"
	case PolicyRevoked:
		return "revoked"
	default:
		return "policy.PolicyState(" + strconv.Itoa(int(s)) + ")"
	}
}

// MarshalText emits the lowercase wire value.
func (s PolicyState) MarshalText() ([]byte, error) {
	switch s {
	case PolicyDraft, PolicyPendingApproval, PolicyActive, PolicyExpired, PolicyRevoked:
		return []byte(s.String()), nil
	default:
		return nil, &ValueError{Field: "PolicyState", Value: strconv.Itoa(int(s)), Reason: "not a wire value"}
	}
}

// UnmarshalText accepts only a documented wire value.
func (s *PolicyState) UnmarshalText(b []byte) error {
	switch string(b) {
	case "draft":
		*s = PolicyDraft
	case "pending_approval":
		*s = PolicyPendingApproval
	case "active":
		*s = PolicyActive
	case "expired":
		*s = PolicyExpired
	case "revoked":
		*s = PolicyRevoked
	default:
		return &ValueError{Field: "PolicyState", Value: quote(string(b)), Reason: "not a wire value"}
	}
	return nil
}

// UnmarshalJSON accepts only a JSON string carrying a documented wire value.
func (s *PolicyState) UnmarshalJSON(b []byte) error {
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return &ValueError{Field: "PolicyState", Value: quote(string(b)), Reason: "must be a JSON string"}
	}
	return s.UnmarshalText(b[1 : len(b)-1])
}

// EnforcementState is the distinction between "the API accepted it", "the engine loaded
// it", and "the engine provably blocks it". Never collapse these into a bool.
type EnforcementState uint8

const (
	// EnforcementUnknown has no derived state yet.
	EnforcementUnknown EnforcementState = iota
	// EnforcementAccepted was stored but not observed in a generation.
	EnforcementAccepted
	// EnforcementLoadedByEngine is present in the live generation.
	EnforcementLoadedByEngine
	// EnforcementVerifiedBlocking was probed and blocks.
	EnforcementVerifiedBlocking
	// EnforcementFailed did not reach the live generation.
	EnforcementFailed
)

// String returns the documented wire value.
func (e EnforcementState) String() string {
	switch e {
	case EnforcementUnknown:
		return "unknown"
	case EnforcementAccepted:
		return "accepted"
	case EnforcementLoadedByEngine:
		return "loaded_by_engine"
	case EnforcementVerifiedBlocking:
		return "verified_blocking"
	case EnforcementFailed:
		return "failed"
	default:
		return "policy.EnforcementState(" + strconv.Itoa(int(e)) + ")"
	}
}

// MarshalText emits the lowercase wire value.
func (e EnforcementState) MarshalText() ([]byte, error) {
	switch e {
	case EnforcementUnknown, EnforcementAccepted, EnforcementLoadedByEngine, EnforcementVerifiedBlocking, EnforcementFailed:
		return []byte(e.String()), nil
	default:
		return nil, &ValueError{Field: "EnforcementState", Value: strconv.Itoa(int(e)), Reason: "not a wire value"}
	}
}

// UnmarshalText accepts only a documented wire value.
func (e *EnforcementState) UnmarshalText(b []byte) error {
	switch string(b) {
	case "unknown":
		*e = EnforcementUnknown
	case "accepted":
		*e = EnforcementAccepted
	case "loaded_by_engine":
		*e = EnforcementLoadedByEngine
	case "verified_blocking":
		*e = EnforcementVerifiedBlocking
	case "failed":
		*e = EnforcementFailed
	default:
		return &ValueError{Field: "EnforcementState", Value: quote(string(b)), Reason: "not a wire value"}
	}
	return nil
}

// UnmarshalJSON accepts only a JSON string carrying a documented wire value.
func (e *EnforcementState) UnmarshalJSON(b []byte) error {
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return &ValueError{Field: "EnforcementState", Value: quote(string(b)), Reason: "must be a JSON string"}
	}
	return e.UnmarshalText(b[1 : len(b)-1])
}

// ObservedAnswer is what a probe actually saw (contract 1.0.63): the response code the engine
// would answer with. It is evidence carried as data. Detail stays human prose and must never
// hold an rcode or an address: a value a client can read has to be a field a client can compare.
//
// Answers is reserved and always absent: a policy probe is dns.Engine.Verify, which reports the
// rcode and the action it observed, not a record set, so no producer of this type has addresses
// to put in it. It is declared rather than removed because the field is additive and a probe
// that did return records would otherwise change the type. A reader must not read its absence
// as "the name has no addresses".
type ObservedAnswer struct {
	Rcode   int      `json:"rcode"`
	Answers []string `json:"answers,omitempty"`
}

// EnforcementStatus is the derived view returned alongside every policy.
type EnforcementStatus struct {
	State      EnforcementState `json:"state"`
	Generation uint64           `json:"generation"`
	VerifiedAt time.Time        `json:"verified_at"`
	Detail     string           `json:"detail,omitempty"`
	// Observed is set only on a response produced by a probe (TestPolicy). A pointer keeps
	// the extension additive for every existing reader and writer (1.0.63).
	Observed *ObservedAnswer `json:"observed,omitempty"`
}

// PolicySpec is an authoring request for a permanent policy.
type PolicySpec struct {
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	Rules       []Rule     `json:"rules"`
	Mode        PolicyMode `json:"mode"`
	Priority    int32      `json:"priority"`
	ClientIDs   []string   `json:"client_ids,omitempty"`
	// Networks is the policy-level network scope, intersected into every rule the
	// policy contributes (RestrictNetworks): the same CIDR spelling Rule.Networks
	// takes, validated and canonicalised at authoring. Empty means the policy
	// declares no network scope of its own.
	Networks []string `json:"networks,omitempty"`
}

// Validate checks the authoring body. It is the service layer's gate; storage records,
// it does not invent policy semantics.
func (s PolicySpec) Validate() error {
	if s.Name == "" {
		return &ValueError{Field: "name", Value: `""`, Reason: "is required"}
	}
	if s.Mode == 0 {
		return &ValueError{Field: "mode", Value: "0", Reason: "is required"}
	}
	if len(s.Rules) == 0 {
		return &ValueError{Field: "rules", Value: "[]", Reason: "at least one rule is required"}
	}
	for i, r := range s.Rules {
		if r.Pattern == "" {
			return &ValueError{Field: "rules[" + strconv.Itoa(i) + "].pattern", Value: `""`, Reason: "is required"}
		}
		if r.Match == 0 {
			return &ValueError{Field: "rules[" + strconv.Itoa(i) + "].match", Value: "0", Reason: "not a wire value"}
		}
		if r.Action == 0 {
			return &ValueError{Field: "rules[" + strconv.Itoa(i) + "].action", Value: "0", Reason: "not a wire value"}
		}
	}
	return nil
}

// TempPolicySpec is the respond-scope fast path: expiry is mandatory.
type TempPolicySpec struct {
	PolicySpec
	TTL        time.Duration `json:"ttl"`
	IncidentID string        `json:"incident_id"`
	Reason     string        `json:"reason"`
	// FindingID names the finding this temporary policy responds to, when it was created
	// as a containment. The field is part of the spec rather than a separate creation
	// mode so a containment runs the one temporary-policy path that already exists —
	// same validation, same compile, same publish, same expiry sweep — and only carries
	// provenance the plain path does not. It is set by the containment service, which
	// has read the finding; the authoring routes do not accept it, and the service
	// refuses a link to a finding that does not exist, so the column cannot name
	// something nobody read. Empty for every other temporary policy.
	FindingID string `json:"finding_id,omitempty"`
}

// Policy is the stored authoring object plus its derived enforcement view.
type Policy struct {
	ID          string            `json:"id"`
	Spec        PolicySpec        `json:"spec"`
	Version     uint32            `json:"version"`
	State       PolicyState       `json:"state"`
	Enforcement EnforcementStatus `json:"enforcement"`
	CreatedAt   time.Time         `json:"created_at"`
	CreatedBy   string            `json:"created_by"`
	ExpiresAt   time.Time         `json:"expires_at,omitempty"`
	// IncidentID and Reason are the responder's provenance for a temporary policy. They are
	// returned at the top level, not inside Spec: Spec is the authoring body shared with
	// permanent policies, while these two are what makes a temporary policy answerable to the
	// incident that caused it. Omitted for a permanent policy.
	IncidentID string `json:"incident_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
	// FindingID names the finding this policy was created to contain, when it was. It is
	// the other half of the both-way link: a containment policy says which finding
	// produced it, and a finding's containment view finds the policy again. Like
	// IncidentID it is responder provenance, never authoring content: updates and
	// reverts do not move it. Omitted for every policy that is not a containment.
	FindingID string `json:"finding_id,omitempty"`
	// ClientTags names the tag each client the policy names scopes by, so a reader of a
	// create or update response sees the identity enforcement actually runs on — one entry
	// per named id, in the order the spec named them. It is filled by the service that
	// resolved the ids, never stored, and omitted for an unscoped policy, which names no
	// client and covers them all.
	ClientTags []ClientTagRef `json:"client_tags,omitempty"`
}

// ClientTagRef is one row of a policy response's client tag mapping: the client id the
// policy names and the tag the compiled rule enforces on. The tag is the identity a shared
// tag carries to every client with it, so this pair is what tells an operator a policy
// scoped to one client also governs its tag-mates.
type ClientTagRef struct {
	ClientID string `json:"client_id"`
	Tag      string `json:"tag"`
}

// TagCoverage is one tag of a preview's client coverage: the clients the tag covers. The
// count is the true membership; the list is capped at CoverageClientsPerTag entries so a
// tag shared by very many clients cannot make the preview unbounded, and a list shorter
// than the count says exactly that: more carry the tag than are listed.
type TagCoverage struct {
	Tag string `json:"tag"`
	// ClientCount is how many clients the tag covers, whether or not all are listed.
	ClientCount int      `json:"client_count"`
	Clients     []string `json:"clients"`
}

// CoverageClientsPerTag caps the listed clients per tag in a preview's coverage; the count
// beside the list is never capped, so the pair states the whole truth at bounded size.
const CoverageClientsPerTag = 10

// PolicyVersionRef addresses one prior version of a policy for revert.
type PolicyVersionRef struct {
	PolicyID string `json:"policy_id"`
	Version  uint32 `json:"version"`
}

// ClientImpact is one row of an impact preview.
type ClientImpact struct {
	ClientID  string `json:"client_id"`
	ClientTag string `json:"client_tag"`
	Hits24h   int64  `json:"hits_24h"`
}

// ImpactPreview is the dry-run result of a prospective rule set against recorded query
// history. Produced by a pure function over (candidate set, query log window).
type ImpactPreview struct {
	CandidateGeneration uint64 `json:"candidate_generation"`
	WindowHours         int    `json:"window_hours"`
	MatchedQueries      int64  `json:"matched_queries"`
	// HistoryTruncated is true when the window held more samples than the preview replays,
	// so every count in this preview is a lower bound, not a total. A preview that counts
	// what it saw must say when it did not see all of it.
	HistoryTruncated bool           `json:"history_truncated"`
	AffectedClients  int            `json:"affected_clients"`
	TopClients       []ClientImpact `json:"top_clients"`
	SampleMatches    []string       `json:"sample_matches"`
	CollateralRisk   bool           `json:"collateral_risk"`
	// ClientCoverage lists, for each tag the candidate's client scope compiles to, every
	// client that tag covers — not only the clients the policy named, and not only the
	// clients observed querying in the window: the tag's whole membership, straight from the
	// client vocabulary, so a policy that names one client of a shared tag cannot be approved
	// against the belief that it covers one client. TopClients reports who was seen
	// matching; this reports who would be governed. Filled by the service from the client
	// list (a pure function of the compiled set cannot see the vocabulary), present only
	// when the candidate names client_ids — an absent list means the candidate is unscoped
	// and covers every client.
	ClientCoverage []TagCoverage `json:"client_coverage,omitempty"`
	// Diff is what the candidate would change in the rule table. It compares content by
	// (pattern, match, action, client scope, network scope) and never by rule id: ids
	// are provenance-bearing (D65), so an id that moves while the rule stays the same
	// is not a change — while a rule narrowed to a different network is a change, not
	// noise, because its scope decides whose traffic it touches.
	Diff RuleDiff `json:"diff"`
}

// RuleRef is a rule's content without its provenance-bearing id, for diffs and
// previews. The scopes are part of the content: a rule scoped to one client set or
// one network is a different rule from the unscoped one with the same pattern,
// match and action, so both are carried unconditionally — including their zero
// value — for the same reason BlockedRule prints every field: a field omitted when
// empty would let a scope change read as no change.
type RuleRef struct {
	Pattern  string    `json:"pattern"`
	Match    MatchType `json:"match"`
	Action   Action    `json:"action"`
	Clients  []string  `json:"clients"`
	Networks []string  `json:"networks"`
}

// BlockedRule is a rule a refused revert would let a later publish apply, with every field
// that makes it behave differently from the target generation's rule for the same name.
// Pattern, match and action alone are not enough: a rule scoped to one client set, given a
// different priority or category, or carrying a time window is a different rule even when
// those three fields agree, and a revert that ignores the difference is accepted and then
// quietly undone. Category counts because it is part of the rule's canonical encoding and so of
// its content hash: a refusal whose printed rule omitted it would name no difference at all when
// category is the only thing that differs.
//
// Every identity field is printed unconditionally, including its zero value, because a field
// that is omitted when it is zero re-creates the same defect one level down: priority 0 is the
// default, not an edge, so `omitempty` would print a rule at priority 0 and a rule at priority 7
// as the same JSON and leave the refusal naming no difference. A reader therefore never has to
// infer that an absent field means zero: an unscoped rule prints `"clients":[]`, an unscheduled
// one prints `"not_before":null`, and an unclassified one prints `"category":""`.
type BlockedRule struct {
	Pattern   string     `json:"pattern"`
	Match     MatchType  `json:"match"`
	Action    Action     `json:"action"`
	Category  string     `json:"category"`
	Clients   []string   `json:"clients"`
	Networks  []string   `json:"networks"`
	Priority  int32      `json:"priority"`
	NotBefore *time.Time `json:"not_before"`
	NotAfter  *time.Time `json:"not_after"`
}

// BlockedRuleOf projects a compiled rule onto the fields a refusal reports. It sits beside the
// type so a field cannot be added to one and forgotten in the other, and BehaviourKey reads the
// same projection, so what a refusal compares a rule by and what it prints about it are one
// list: a field that decides the refusal is a field the operator can see.
func BlockedRuleOf(r Rule) BlockedRule {
	// A nil client scope must print as [] rather than null so the field is present and reads
	// as "scoped to no client", which is what an unscoped rule means. The network scope
	// prints the same way, for the same reason.
	clients := make([]string, len(r.Clients))
	copy(clients, r.Clients)
	sort.Strings(clients)
	networks := make([]string, len(r.Networks))
	copy(networks, r.Networks)
	sort.Strings(networks)
	out := BlockedRule{
		Pattern:  r.Pattern,
		Match:    r.Match,
		Action:   r.Action,
		Category: r.Category,
		Priority: r.Priority,
		Clients:  clients,
		Networks: networks,
	}
	if !r.NotBefore.IsZero() {
		t := r.NotBefore.UTC()
		out.NotBefore = &t
	}
	if !r.NotAfter.IsZero() {
		t := r.NotAfter.UTC()
		out.NotAfter = &t
	}
	return out
}

// BehaviourKey is the identity of the reported rule: every reported field, in a
// canonical encoding. Two blocked rules are the same rule only when this is equal.
func (b BlockedRule) BehaviourKey() string {
	var notBefore, notAfter time.Time
	if b.NotBefore != nil {
		notBefore = *b.NotBefore
	}
	if b.NotAfter != nil {
		notAfter = *b.NotAfter
	}
	clients := append([]string(nil), b.Clients...)
	networks := append([]string(nil), b.Networks...)
	sort.Strings(clients)
	sort.Strings(networks)
	return strings.Join([]string{
		b.Pattern,
		b.Match.String(),
		b.Action.String(),
		b.Category,
		strconv.FormatInt(int64(b.Priority), 10),
		strings.Join(clients, ","),
		strings.Join(networks, ","),
		notBefore.UTC().Format(time.RFC3339Nano),
		notAfter.UTC().Format(time.RFC3339Nano),
	}, "\x00")
}

// RuleBehaviourKey is the identity a revert compares a stored rule by, encoded by
// the same function BehaviourKey uses, over the same projection BlockedRuleOf
// builds: provenance (ID, Source, FeedID, PolicyID) is excluded because it names
// where a rule came from, not what it does, so a rule that moves between sources
// without changing behaviour is the same rule. Routing both through one encoding
// is what keeps the comparison and the report from disagreeing about which fields
// make a rule: adding a field to BlockedRule adds it to both.
func RuleBehaviourKey(r Rule) string {
	return BlockedRuleOf(r).BehaviourKey()
}

// RuleChange is one rule whose content changed while its pattern stayed the same.
type RuleChange struct {
	Pattern string  `json:"pattern"`
	From    RuleRef `json:"from"`
	To      RuleRef `json:"to"`
}

// RuleDiff is the content-level delta a candidate would apply. Added and Removed are
// whole rules; Changed is a same-pattern rule whose match, action or scope differs —
// the scopes are content, so a rule narrowed to another network is a change, not
// noise, and the paired From/To refs carry both scopes.
type RuleDiff struct {
	Added   []RuleRef    `json:"added"`
	Removed []RuleRef    `json:"removed"`
	Changed []RuleChange `json:"changed"`
}

// DiffRules computes the content delta from current to candidate, ignoring rule ids (D65).
// Rules are paired by pattern first, so a match/action/scope change is reported as
// Changed rather than as one removal plus one addition. Order is deterministic.
func DiffRules(current, candidate []Rule) RuleDiff {
	diff := RuleDiff{Added: []RuleRef{}, Removed: []RuleRef{}, Changed: []RuleChange{}}

	// Exact-tuple sets decide what is unchanged regardless of order or ids.
	curExact := make(map[string]RuleRef, len(current))
	for _, r := range current {
		curExact[tupleKey(r)] = refOf(r)
	}
	candExact := make(map[string]RuleRef, len(candidate))
	for _, r := range candidate {
		candExact[tupleKey(r)] = refOf(r)
	}

	// Group the leftovers by pattern so a same-pattern pair becomes one change.
	curByPattern := make(map[string][]RuleRef)
	for _, r := range current {
		if _, same := candExact[tupleKey(r)]; !same {
			curByPattern[r.Pattern] = append(curByPattern[r.Pattern], refOf(r))
		}
	}
	candByPattern := make(map[string][]RuleRef)
	for _, r := range candidate {
		if _, same := curExact[tupleKey(r)]; !same {
			candByPattern[r.Pattern] = append(candByPattern[r.Pattern], refOf(r))
		}
	}

	patterns := make([]string, 0, len(curByPattern)+len(candByPattern))
	seen := map[string]bool{}
	for p := range curByPattern {
		seen[p] = true
		patterns = append(patterns, p)
	}
	for p := range candByPattern {
		if !seen[p] {
			patterns = append(patterns, p)
		}
	}
	sort.Strings(patterns)

	for _, pattern := range patterns {
		from := curByPattern[pattern]
		to := candByPattern[pattern]
		for len(from) > 0 && len(to) > 0 {
			diff.Changed = append(diff.Changed, RuleChange{Pattern: pattern, From: from[0], To: to[0]})
			from, to = from[1:], to[1:]
		}
		diff.Removed = append(diff.Removed, from...)
		diff.Added = append(diff.Added, to...)
	}
	sort.Slice(diff.Added, func(i, j int) bool { return refLess(diff.Added[i], diff.Added[j]) })
	sort.Slice(diff.Removed, func(i, j int) bool { return refLess(diff.Removed[i], diff.Removed[j]) })
	return diff
}

func tupleKey(r Rule) string {
	return strings.Join([]string{
		r.Pattern, r.Match.String(), r.Action.String(),
		strings.Join(r.Clients, ","), strings.Join(r.Networks, ","),
	}, "\x00")
}

func refOf(r Rule) RuleRef {
	clients := make([]string, len(r.Clients))
	copy(clients, r.Clients)
	sort.Strings(clients)
	networks := make([]string, len(r.Networks))
	copy(networks, r.Networks)
	sort.Strings(networks)
	return RuleRef{Pattern: r.Pattern, Match: r.Match, Action: r.Action, Clients: clients, Networks: networks}
}

func refLess(a, b RuleRef) bool {
	if a.Pattern != b.Pattern {
		return a.Pattern < b.Pattern
	}
	if a.Match != b.Match {
		return a.Match < b.Match
	}
	if a.Action != b.Action {
		return a.Action < b.Action
	}
	if c, d := strings.Join(a.Clients, ","), strings.Join(b.Clients, ","); c != d {
		return c < d
	}
	return strings.Join(a.Networks, ",") < strings.Join(b.Networks, ",")
}

// QuerySample is one aggregated row of recorded query history for a preview.
type QuerySample struct {
	Name      string `json:"name"`
	QType     uint16 `json:"qtype"`
	ClientID  string `json:"client_id"`
	ClientTag string `json:"client_tag"`
	Hits      int64  `json:"hits"`
	// Sources are the source addresses the sample is replayed from. The query log
	// records the client identity a source resolved to, not the address itself,
	// so the caller supplies the addresses the client's bindings cover — the
	// addresses that client's traffic could have come from. A sample is counted
	// once when ANY of them reaches a rule: the address is unknown, and the
	// client's own prefixes are the honest replay set. A sample with no sources
	// (an unbound client, or a caller with no bindings) is replayed with no
	// address, which a network-scoped rule does not admit.
	Sources []netip.Addr `json:"sources,omitempty"`
}

// ImpactWindow is the query history a preview replays. Samples is bounded by the caller
// so a preview cannot turn into a table scan.
type ImpactWindow struct {
	Hours   int           `json:"hours"`
	Samples []QuerySample `json:"samples"`
}

// PreviewMaxSamples bounds an impact window, per the contract.
const PreviewMaxSamples = 200000

// replaySample replays one history sample through Evaluate, from every source
// address the sample carries. A sample with sources is counted once when any of
// them reaches a rule — the recorded row does not name the address, so the
// caller's set of possible addresses is the honest replay; a sample with none is
// replayed with no address, which a network-scoped rule does not admit. The
// first matching evaluation is returned, so the preview's collateral check sees
// the rule the traffic actually hit, not a later, different one.
func replaySample(set *CompiledSet, s QuerySample) (Evaluation, bool) {
	in := MatchInput{
		QName:     s.Name,
		QType:     s.QType,
		QClass:    1,
		Now:       time.Time{},
		ClientTag: s.ClientTag,
	}
	if len(s.Sources) == 0 {
		dec := Evaluate(set, in)
		return dec, len(dec.Matched) > 0
	}
	for _, src := range s.Sources {
		in.SourceAddr = src
		dec := Evaluate(set, in)
		if len(dec.Matched) > 0 {
			return dec, true
		}
	}
	return Evaluation{}, false
}

// Preview replays a query-history window through Evaluate and aggregates the result. It
// is a pure function: it never touches live traffic and never publishes anything. The set
// argument must come from Compile; Preview inherits Evaluate's contract.
func Preview(set *CompiledSet, w ImpactWindow) ImpactPreview {
	out := ImpactPreview{
		CandidateGeneration: set.Generation,
		WindowHours:         w.Hours,
		CollateralRisk:      false,
	}
	type clientHits struct {
		id   string
		tag  string
		hits int64
	}
	clients := map[string]*clientHits{}
	seenMatch := map[string]struct{}{}
	samples := w.Samples
	if len(samples) > PreviewMaxSamples {
		samples = samples[:PreviewMaxSamples]
		out.HistoryTruncated = true
	}
	for _, s := range samples {
		dec, matched := replaySample(set, s)
		if !matched {
			continue
		}
		out.MatchedQueries += s.Hits
		if s.ClientID != "" || s.ClientTag != "" {
			key := s.ClientID + "\x00" + s.ClientTag
			c, ok := clients[key]
			if !ok {
				c = &clientHits{id: s.ClientID, tag: s.ClientTag}
				clients[key] = c
			}
			c.hits += s.Hits
		}
		if len(out.SampleMatches) < 50 {
			if _, dup := seenMatch[s.Name]; !dup {
				seenMatch[s.Name] = struct{}{}
				out.SampleMatches = append(out.SampleMatches, s.Name)
			}
		}
		for _, r := range dec.Matched {
			if r.Action == ActionAllow {
				out.CollateralRisk = true
			}
		}
	}
	out.AffectedClients = len(clients)
	for _, c := range clients {
		out.TopClients = append(out.TopClients, ClientImpact{ClientID: c.id, ClientTag: c.tag, Hits24h: c.hits})
	}
	sort.Slice(out.TopClients, func(i, j int) bool {
		if out.TopClients[i].Hits24h == out.TopClients[j].Hits24h {
			return out.TopClients[i].ClientTag < out.TopClients[j].ClientTag
		}
		return out.TopClients[i].Hits24h > out.TopClients[j].Hits24h
	})
	if len(out.TopClients) > 10 {
		out.TopClients = out.TopClients[:10]
	}
	return out
}
