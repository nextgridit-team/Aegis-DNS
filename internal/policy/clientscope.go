package policy

import (
	"sort"
	"strings"
)

// RestrictClients narrows a rule's client scope to its intersection with a policy-level
// scope and rewrites r.Clients in sorted order. An empty scope means the policy declares no
// client scope of its own, and the rule keeps whatever scope it already carries.
//
// There are two spellings of "this applies to these clients": a rule's own clients[] tags
// and a policy's client_ids, resolved through the resolver's bindings. Intersecting them is
// what lets the two compose without either one widening the other — a policy narrowed to one
// client cannot re-scope one of its rules to a different one, and a rule narrowed further
// stays narrowed. Emptying the intersection would leave a rule that can never fire, which
// reads exactly like a working block, so it is a ValueError naming both sides instead.
//
// The rewrite is sorted because a rule's clients are part of its canonical encoding: the same
// scope listed in a different order would produce a different rule id and a different set
// hash for a set that means the same thing.
func RestrictClients(r *Rule, scope []string) error {
	if len(scope) == 0 {
		return nil
	}
	want := append([]string(nil), scope...)
	sort.Strings(want)
	want = dedupeStrings(want)
	if len(r.Clients) == 0 {
		r.Clients = want
		return nil
	}
	out := make([]string, 0, len(r.Clients))
	for _, tag := range want {
		for _, have := range r.Clients {
			if have == tag {
				out = append(out, tag)
				break
			}
		}
	}
	if len(out) == 0 {
		return &ValueError{
			Field: "clients",
			Value: quote(strings.Join(r.Clients, ",")),
			Reason: quote(strings.Join(r.Clients, ",")) + " shares no tag with the policy's client scope (" +
				strings.Join(want, ",") + "); a rule scoped to it could never fire",
		}
	}
	r.Clients = out
	return nil
}

// dedupeStrings returns the distinct non-empty values of an already sorted slice.
func dedupeStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if len(out) > 0 && out[len(out)-1] == s {
			continue
		}
		out = append(out, s)
	}
	return out
}
