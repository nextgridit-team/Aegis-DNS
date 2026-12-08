// Package policy holds the rule model shared by both planes and the single
// decision function, Evaluate.
//
// It is pure: no I/O, no clock reads, no network, and no imports outside the
// standard library. The data plane (internal/dns) and the management plane both
// evaluate rules through this package and nothing else, so the two can never
// disagree about why a name was blocked (ADR-0003, ADR-0008 §3).
//
// Contract: docs/service-interfaces.md § package policy, contract v1.0.2.
package policy

import "strconv"

// ValueError is the typed error of every decode path ("Encoding rules" §6). It
// carries the dotted name of what was rejected, the rejected value rendered for a
// log line, and one clause naming the rule that was broken. Transports branch on
// errors.As and never on Error() text; the snapshot loader folds it into
// "malformed".
type ValueError struct {
	// Field is the dotted name being decoded, e.g. "Hash", "MatchType",
	// "rules[12].pattern".
	Field string
	// Value is the rejected value, quoted and truncated to 64 bytes so a malformed
	// multi-megabyte input cannot be echoed verbatim.
	Value string
	// Reason is one clause: the rule that was broken.
	Reason string
}

// Error implements error. The form is fixed by the contract.
func (e *ValueError) Error() string {
	return "policy: invalid " + e.Field + " " + e.Value + ": " + e.Reason
}

// quote renders a string in Go syntax and truncates it to 64 bytes.
func quote(s string) string {
	const max = 64
	if len(s) > max {
		return strconv.Quote(s[:max]) + "..."
	}
	return strconv.Quote(s)
}

// MatchType is the domain-suffix semantics of a rule. Values are stable and are
// persisted in the compiled snapshot; do not renumber.
type MatchType uint8

const (
	// MatchExact matches only the pattern itself.
	MatchExact MatchType = iota + 1
	// MatchSubdomains matches the pattern and every name beneath it.
	MatchSubdomains
	// MatchWildcard preserves an authored "*.example.com" and matches one or more
	// labels beneath it, never the apex (RFC 4592).
	MatchWildcard
)

// String returns the documented wire value of the match type.
func (m MatchType) String() string {
	switch m {
	case MatchExact:
		return "exact"
	case MatchSubdomains:
		return "subdomains"
	case MatchWildcard:
		return "wildcard"
	default:
		return "policy.MatchType(" + strconv.Itoa(int(m)) + ")"
	}
}

// MarshalText emits the lowercase wire value, per "Encoding rules" §3.
func (m MatchType) MarshalText() ([]byte, error) {
	switch m {
	case MatchExact, MatchSubdomains, MatchWildcard:
		return []byte(m.String()), nil
	default:
		return nil, &ValueError{Field: "MatchType", Value: strconv.Itoa(int(m)), Reason: "not a wire value"}
	}
}

// UnmarshalText accepts only a documented wire value and rejects anything else.
func (m *MatchType) UnmarshalText(b []byte) error {
	switch string(b) {
	case "exact":
		*m = MatchExact
	case "subdomains":
		*m = MatchSubdomains
	case "wildcard":
		*m = MatchWildcard
	default:
		return &ValueError{Field: "MatchType", Value: quote(string(b)), Reason: "not a wire value"}
	}
	return nil
}

// UnmarshalJSON accepts only a JSON string carrying a documented wire value, so a
// numeric `"match": 1` cannot decode silently.
func (m *MatchType) UnmarshalJSON(b []byte) error {
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return &ValueError{Field: "MatchType", Value: quote(string(b)), Reason: "must be a JSON string"}
	}
	return m.UnmarshalText(b[1 : len(b)-1])
}

// Action is the disposition a matching rule imposes on a query.
type Action uint8

const (
	// ActionAllow permits resolution, overriding a broader block.
	ActionAllow Action = iota + 1
	// ActionNXDomain synthesizes NXDOMAIN.
	ActionNXDomain
	// ActionNoData synthesizes NOERROR with an empty answer.
	ActionNoData
)

// String returns the documented wire value of the action.
func (a Action) String() string {
	switch a {
	case ActionAllow:
		return "allow"
	case ActionNXDomain:
		return "nxdomain"
	case ActionNoData:
		return "nodata"
	default:
		return "policy.Action(" + strconv.Itoa(int(a)) + ")"
	}
}

// MarshalText emits the lowercase wire value, per "Encoding rules" §3.
func (a Action) MarshalText() ([]byte, error) {
	switch a {
	case ActionAllow, ActionNXDomain, ActionNoData:
		return []byte(a.String()), nil
	default:
		return nil, &ValueError{Field: "Action", Value: strconv.Itoa(int(a)), Reason: "not a wire value"}
	}
}

// UnmarshalText accepts only a documented wire value and rejects anything else.
func (a *Action) UnmarshalText(b []byte) error {
	switch string(b) {
	case "allow":
		*a = ActionAllow
	case "nxdomain":
		*a = ActionNXDomain
	case "nodata":
		*a = ActionNoData
	default:
		return &ValueError{Field: "Action", Value: quote(string(b)), Reason: "not a wire value"}
	}
	return nil
}

// UnmarshalJSON accepts only a JSON string carrying a documented wire value, so a
// numeric `"action": 2` cannot decode silently.
func (a *Action) UnmarshalJSON(b []byte) error {
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return &ValueError{Field: "Action", Value: quote(string(b)), Reason: "must be a JSON string"}
	}
	return a.UnmarshalText(b[1 : len(b)-1])
}

// rank is the evaluation rank of an action: the fourth key of the evaluation
// total order, where NXDomain > NoData > Allow so a true tie fails closed. It is
// deliberately not the numeric value of Action, which is a storage detail.
func (a Action) rank() int {
	switch a {
	case ActionNXDomain:
		return 3
	case ActionNoData:
		return 2
	case ActionAllow:
		return 1
	default:
		return 0
	}
}

// SourceKind records the provenance of a rule; it drives revert and audit rendering.
type SourceKind uint8

const (
	// SourceManual marks a rule authored by an operator or agent.
	SourceManual SourceKind = iota + 1
	// SourceFeed marks a rule compiled from an external feed.
	SourceFeed
	// SourceTemporary marks a rule from an expiring incident-response policy.
	SourceTemporary
)

// String returns the documented wire value of the source kind.
func (s SourceKind) String() string {
	switch s {
	case SourceManual:
		return "manual"
	case SourceFeed:
		return "feed"
	case SourceTemporary:
		return "temporary"
	default:
		return "policy.SourceKind(" + strconv.Itoa(int(s)) + ")"
	}
}

// MarshalText emits the lowercase wire value, per "Encoding rules" §3.
func (s SourceKind) MarshalText() ([]byte, error) {
	switch s {
	case SourceManual, SourceFeed, SourceTemporary:
		return []byte(s.String()), nil
	default:
		return nil, &ValueError{Field: "SourceKind", Value: strconv.Itoa(int(s)), Reason: "not a wire value"}
	}
}

// UnmarshalText accepts only a documented wire value and rejects anything else.
func (s *SourceKind) UnmarshalText(b []byte) error {
	switch string(b) {
	case "manual":
		*s = SourceManual
	case "feed":
		*s = SourceFeed
	case "temporary":
		*s = SourceTemporary
	default:
		return &ValueError{Field: "SourceKind", Value: quote(string(b)), Reason: "not a wire value"}
	}
	return nil
}

// UnmarshalJSON accepts only a JSON string carrying a documented wire value.
func (s *SourceKind) UnmarshalJSON(b []byte) error {
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return &ValueError{Field: "SourceKind", Value: quote(string(b)), Reason: "must be a JSON string"}
	}
	return s.UnmarshalText(b[1 : len(b)-1])
}
