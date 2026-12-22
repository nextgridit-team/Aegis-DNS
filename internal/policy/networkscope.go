package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// The network scope, and how it composes with the client scope and global rules.
//
// There are three spellings of "which queries does this rule see": global (no scope
// at all), the client scope (Rule.Clients, matched against the tag the resolver
// resolved from the source address) and the network scope (Rule.Networks, matched
// against the source address itself). A rule carries all three independently, and a
// query sees the rule only when every scope it carries admits the query:
//
//   - a global rule is visible to every query;
//   - a client-scoped rule is visible only to queries whose resolved tag is in
//     Rule.Clients (an unknown tag hides the rule, exactly as an unknown address
//     hides a network-scoped one);
//   - a network-scoped rule is visible only to queries whose source address is
//     inside one of Rule.Networks' prefixes;
//   - a rule with both is visible only when both hold — the scopes intersect, so
//     neither can widen the other.
//
// Precedence between a scoped rule and a global rule that match the same query is
// the documented evaluation total order (CompareRules) and nothing else: label
// count, match type, priority, action rank, rule id. Scope is visibility, not
// rank — a scoped rule does not outrank the global rule it overlaps, it merely
// stops existing for queries outside its scope, so within a scope the scoped rule
// and the global rule compete under the same five keys and the usual tie-breaks
// decide. An operator who wants the scoped rule to win at equal specificity gives
// it a higher priority, exactly as they would between two global rules.
//
// The source address is the packet's, before any identity resolution: a rule scoped
// to 10.0.0.0/8 applies to every query from that prefix whatever client binding the
// address resolves to, and to queries from unbound addresses inside the prefix too —
// containment is the only question. An address that is unknown (MatchInput zero
// value: a preview replay of history that recorded none, a probe that named none)
// hides every network-scoped rule, for the same reason an empty tag hides every
// client-scoped one: reading "unknown" as "outside every scope" cannot over-block,
// which is the only fail-closed direction a scope has.

// RestrictNetworks narrows a rule's network scope to its intersection with a
// policy-level scope and rewrites r.Networks in canonical form (masked, sorted,
// deduplicated). An empty scope means the policy declares no network scope of its
// own, and the rule keeps whatever scope it already carries.
//
// It is the mirror of RestrictClients and exists for the same reason: a policy
// narrowed to one network cannot re-scope one of its rules to a different one, and
// a rule narrowed further stays narrowed. Emptying the intersection would leave a
// rule that can never fire, which reads exactly like a working block, so it is a
// ValueError naming both sides instead.
//
// The rewrite is canonical because a rule's networks are part of its canonical
// encoding: the same scope spelled "10.0.0.1/8", unmasked, or in a different order
// would produce a different rule id and a different set hash for a set that means
// the same thing.
func RestrictNetworks(r *Rule, scope []string) error {
	if len(scope) == 0 {
		return nil
	}
	want, err := CanonicalNetworks(scope, "networks")
	if err != nil {
		return err
	}
	if len(r.Networks) == 0 {
		r.Networks = want
		return nil
	}
	have, err := CanonicalNetworks(r.Networks, "rules.networks")
	if err != nil {
		return err
	}
	out := make([]string, 0, len(have))
	for _, n := range want {
		for _, h := range have {
			if h == n {
				out = append(out, n)
				break
			}
		}
	}
	if len(out) == 0 {
		return &ValueError{
			Field: "networks",
			Value: quote(strings.Join(r.Networks, ",")),
			Reason: quote(strings.Join(r.Networks, ",")) + " shares no prefix with the policy's network scope (" +
				strings.Join(want, ",") + "); a rule scoped to it could never fire",
		}
	}
	r.Networks = out
	return nil
}

// CanonicalNetworks validates every entry and returns the list in canonical form:
// parsed, masked, re-rendered, sorted and deduplicated. A list that does not parse
// is an error naming the offending entry, never a silently dropped prefix — a rule
// scoped to a typo'd network reads exactly like a working one.
func CanonicalNetworks(in []string, field string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(in))
	for _, n := range in {
		p, err := parseNetwork(n)
		if err != nil {
			return nil, &ValueError{Field: field, Value: quote(n), Reason: err.Error()}
		}
		out = append(out, p.String())
	}
	sort.Strings(out)
	return dedupeStrings(out), nil
}

// parseNetwork reads one CIDR prefix and returns it masked. It refuses the two
// spellings that would otherwise become dead scopes rather than errors:
//
//   - an IPv4-mapped IPv6 prefix ("::ffff:10.0.0.0/104"): netip parses it, but no
//     source address a listener ever sees is a 16-byte IPv4-mapped value, so a rule
//     scoped to it matches nothing while reading exactly like a working one;
//   - a zoned address ("fe80::1%eth0/64"): the query path never carries a zone.
//
// Both come with the spelling that was meant, because the typo an operator can act
// on is the one the message names. The error is a plain sentence; the caller wraps
// it in a ValueError that names the field and the offending entry.
func parseNetwork(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Addr().Is4In6() {
		if v4 := p.Addr().Unmap(); p.Bits() >= 96 {
			// The mapped spelling of an IPv4 prefix; name the v4 form it means.
			return netip.Prefix{}, fmt.Errorf(
				"an IPv4-mapped IPv6 prefix never matches a source address; write %s",
				quote(netip.PrefixFrom(v4, p.Bits()-96).String()))
		}
		return netip.Prefix{}, errors.New("an IPv4-mapped IPv6 prefix never matches a source address")
	}
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, errors.New("a zoned address never matches a source address")
	}
	return p.Masked(), nil
}

// buildNetScopes pre-parses every scoped rule's networks, keyed by rule id. It runs
// in Compile, never on the query path, so Evaluate's scope check is a map lookup
// and a handful of bit compares rather than a CIDR parse per candidate. The map is
// nil when no rule carries a scope, which costs nothing for the common set.
func buildNetScopes(rules []Rule) map[string][]netip.Prefix {
	var out map[string][]netip.Prefix
	for i := range rules {
		nets := rules[i].Networks
		if len(nets) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string][]netip.Prefix, len(nets))
		}
		prefixes := make([]netip.Prefix, 0, len(nets))
		for _, n := range nets {
			// Already validated by validateRules: canonical, masked, in range.
			p, err := netip.ParsePrefix(n)
			if err != nil {
				// Unreachable through Compile; kept as a loud stop rather than a
				// silent skip so a future validation gap cannot become a dead scope.
				panic("policy: buildNetScopes on an unvalidated prefix " + quote(n))
			}
			prefixes = append(prefixes, p)
		}
		out[rules[i].ID] = prefixes
	}
	return out
}

// scopeToNetworks drops the candidates whose network scope does not admit addr,
// compacting in place so the caller's slice is reused and the total order collect
// produced is preserved. It is the Evaluate-time half of the scope: prefixes come
// from netScopes (parsed once by Compile), and an unknown address (zero value)
// admits no scoped rule, mirroring the empty ClientTag's treatment of client-scoped
// rules. A rule carrying a scope the set has no parsed prefixes for is a set that
// did not come from Compile, which Evaluate already refuses loudly; the same stop
// applies here rather than letting the rule fire for every source.
func (s *CompiledSet) scopeToNetworks(matched []Rule, addr netip.Addr) []Rule {
	out := matched[:0]
	for i := range matched {
		r := &matched[i]
		if len(r.Networks) == 0 {
			out = append(out, *r)
			continue
		}
		prefixes, ok := s.netScopes[r.ID]
		if !ok {
			panic("policy: Evaluate called with a CompiledSet whose network scopes were not compiled " +
				"(a decoded SnapshotFile carries no scope table; call Compile first)")
		}
		if networkApplies(prefixes, addr) {
			out = append(out, *r)
		}
	}
	return out
}

// networkApplies reports whether a rule's parsed network scope admits addr. An
// unknown address (zero value) admits nothing, mirroring the empty ClientTag's
// treatment of client-scoped rules.
//
// The address is unmapped first, for the same reason TagFor unmaps: a wildcard
// listener reports an IPv4 peer as the 4-in-6 form, and Prefix.Contains is
// family-strict, so an unmapped check here would make every IPv4 network scope
// inert for one — and only one — caller that forgot the house rule. Unmapping is
// idempotent for native v4 and v6 addresses.
func networkApplies(prefixes []netip.Prefix, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
