package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// object builds an input schema: properties plus the required list.
func object(props map[string]any, required ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// The fragments below exist so the catalog above reads as a table rather than as nested maps.
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

// dur is a duration on the wire. D69(c): a duration is a string a driving agent can read
// ("2h"), never a nanosecond count that looks like a number and means something else.
func dur(desc string) map[string]any {
	return map[string]any{"type": "string", "examples": []string{"2h", "30m"},
		"description": desc + " (Go duration string, e.g. \"2h\")"}
}

func enumOf(desc string, values ...string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": values}
}

func enumArray(desc string) map[string]any {
	return map[string]any{"type": "array", "description": desc,
		"items": map[string]any{"type": "string", "enum": []string{"read", "respond", "admin", "evidence"}}}
}

func strArray(desc string) map[string]any {
	return map[string]any{"type": "array", "description": desc,
		"items": map[string]any{"type": "string"}}
}

// ruleSchema is the shape of one policy rule, shared by preview/create/update so the three
// cannot drift apart.
func ruleSchema() map[string]any {
	item := object(map[string]any{
		"pattern":    str("Domain pattern: lowercase ASCII (punycode), no trailing dot."),
		"match":      enumOf("How the pattern matches a queried name.", "exact", "subdomains", "wildcard"),
		"action":     enumOf("What to do on a match.", "allow", "nxdomain", "nodata"),
		"category":   str("Optional category recorded with the rule."),
		"clients":    strArray("Client tags this rule is scoped to. Empty means every client."),
		"networks":   strArray("IPv4/IPv6 CIDR prefixes this rule is scoped to, e.g. [\"10.0.0.0/8\", \"2001:db8::/64\"]. A query from an address inside one applies the rule; empty means every source. Host bits are masked, prefixes sorted and deduplicated on accept; an IPv4-mapped IPv6 prefix (\"::ffff:10.0.0.0/104\") is refused — it never matches a real source, so the v4 spelling is required."),
		"not_before": str("Optional start of the rule's validity, RFC 3339."),
		"not_after":  str("Optional end of the rule's validity, RFC 3339."),
	}, "pattern", "match", "action")
	return map[string]any{"type": "array", "description": "Rules this policy contributes.",
		"items": item}
}

// duration decodes a Go duration string. A number is rejected rather than read as
// nanoseconds: silently accepting "7200" would let a client send seconds and get nanoseconds.
type duration struct{ D time.Duration }

func (d *duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if s == "" {
		d.D = 0
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.D = v
	return nil
}

// args decodes a tool argument object, rejecting unknown fields: a misspelled argument must
// be an error, not a field that silently defaults and makes the call mean something else.
func args(raw json.RawMessage, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return app.Invalid("", "invalid arguments: "+err.Error())
	}
	return nil
}

// parseTimeOpt parses an optional RFC 3339 timestamp. Empty means the zero time.
func parseTimeOpt(field, s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, app.Invalid(field, "must be an RFC 3339 timestamp, e.g. 2026-12-07T10:00:00Z")
	}
	return t.UTC(), nil
}

// parseScopes validates requested scope names here so a typo is an argument error rather
// than a credential that was silently narrowed.
func parseScopes(in []string) ([]app.Scope, error) {
	out := make([]app.Scope, 0, len(in))
	for _, s := range in {
		sc := app.Scope(strings.ToLower(strings.TrimSpace(s)))
		switch sc {
		case app.ScopeRead, app.ScopeRespond, app.ScopeAdmin:
			out = append(out, sc)
		case "":
			return nil, app.Invalid("scopes", "an empty scope name is not a scope")
		default:
			return nil, app.Invalidf("scopes", "%q is not a scope; use read, respond or admin", s)
		}
	}
	return out, nil
}

// policyArgs is an authoring argument object plus the shape switches the REST body carries in
// the same object (handlers_policies.go, createPolicyBody/previewBody): a ttl makes the policy
// temporary, delete_policy_id / revert_generation ask the preview tool for a destructive dry
// run. Both faces therefore take the same input rather than two dialects of it.
type policyArgs struct {
	spec       policy.PolicySpec
	ttl        time.Duration
	incidentID string
	reason     string
	deleteID   string
	revertGen  uint64
}

// decodePolicyArgs reads the authoring object. The spec is validated here; the switches are
// validated by the tool that uses them, because which combination is legal depends on the
// operation.
func decodePolicyArgs(raw json.RawMessage) (policyArgs, error) {
	var in struct {
		// ID is accepted and ignored here: policies.update carries the object it applies to
		// in the same argument object, and rejecting it would make the tools' inputs differ
		// for no reason.
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		Description      string            `json:"description"`
		Mode             policy.PolicyMode `json:"mode"`
		Priority         int32             `json:"priority"`
		ClientIDs        []string          `json:"client_ids"`
		Networks         []string          `json:"networks"`
		Rules            []policy.Rule     `json:"rules"`
		TTL              string            `json:"ttl"`
		IncidentID       string            `json:"incident_id"`
		Reason           string            `json:"reason"`
		DeletePolicyID   string            `json:"delete_policy_id"`
		RevertGeneration uint64            `json:"revert_generation"`
	}
	if err := args(raw, &in); err != nil {
		return policyArgs{}, err
	}
	out := policyArgs{incidentID: in.IncidentID, reason: in.Reason,
		deleteID: in.DeletePolicyID, revertGen: in.RevertGeneration}
	if in.TTL != "" {
		d, err := time.ParseDuration(in.TTL)
		if err != nil {
			return policyArgs{}, app.Invalid("ttl", "must be a Go duration string such as \"30m\" or \"24h\"")
		}
		if d <= 0 {
			return policyArgs{}, app.Invalid("ttl", "a ttl must be positive")
		}
		out.ttl = d
	}
	if strings.TrimSpace(in.Name) == "" {
		return policyArgs{}, app.Invalid("name", "a policy name is required")
	}
	if len(in.Rules) == 0 {
		return policyArgs{}, app.Invalid("rules", "a policy needs at least one rule")
	}
	spec := policy.PolicySpec{
		Name: in.Name, Description: in.Description,
		Mode: in.Mode, Priority: in.Priority, ClientIDs: in.ClientIDs,
		Networks: in.Networks,
	}
	for i, r := range in.Rules {
		if strings.TrimSpace(r.Pattern) == "" {
			return policyArgs{}, app.Invalidf("rules", "rule %d has no pattern", i)
		}
		if r.Match == 0 {
			return policyArgs{}, app.Invalidf("rules", "rule %d needs a match type", i)
		}
		if r.Action == 0 {
			return policyArgs{}, app.Invalidf("rules", "rule %d needs an action", i)
		}
		r.Pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Pattern), "."))
		// Source is the platform's to set: the service stamps manual on a caller-authored
		// rule, and a client that could name its own source could make a manual block read
		// as a feed-derived one in the compiled provenance.
		r.Source = 0
		spec.Rules = append(spec.Rules, r)
	}
	out.spec = spec
	return out, nil
}

// decodePolicySpec is the spec alone, for the tools whose object has no shape switch
// (policies.update, policies.get).
func decodePolicySpec(raw json.RawMessage) (policy.PolicySpec, error) {
	a, err := decodePolicyArgs(raw)
	if err != nil {
		return policy.PolicySpec{}, err
	}
	return a.spec, nil
}

// decodePreviewArgs reads a preview request, which may carry a candidate spec *or* a dry-run
// switch for a destructive operation. The spec is required only when neither switch is set:
// "preview deleting this policy" has no candidate to describe.
func decodePreviewArgs(raw json.RawMessage) (policyArgs, error) {
	// Decode the switches first, without the spec validation, so the switch itself can decide
	// whether a spec is required at all.
	var probe struct {
		DeletePolicyID   string `json:"delete_policy_id"`
		RevertGeneration uint64 `json:"revert_generation"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return policyArgs{}, app.Invalid("", "arguments must be a JSON object")
	}
	if probe.DeletePolicyID != "" {
		a, err := decodePolicyArgs(raw)
		if err != nil {
			// A dry-run delete needs the id, not a candidate: tolerate an absent spec.
			if e := app.CodeOf(err); e == app.CodeInvalidArgument {
				return policyArgs{deleteID: probe.DeletePolicyID}, nil
			}
			return policyArgs{}, err
		}
		a.deleteID = probe.DeletePolicyID
		return a, nil
	}
	if probe.RevertGeneration != 0 {
		a, err := decodePolicyArgs(raw)
		if err != nil {
			if e := app.CodeOf(err); e == app.CodeInvalidArgument {
				return policyArgs{revertGen: probe.RevertGeneration}, nil
			}
			return policyArgs{}, err
		}
		a.revertGen = probe.RevertGeneration
		return a, nil
	}
	return decodePolicyArgs(raw)
}
