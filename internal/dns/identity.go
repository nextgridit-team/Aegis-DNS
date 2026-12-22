package dns

// Client identity resolution (M1.5 criterion 1, D38(b)). The listener resolves a source
// address to a client once per query; the tag is the identity the policy evaluator and
// (in a later slice) the route table see, and the binding's id is what the query log
// records beside it. No address crosses that boundary.

import (
	"net/netip"
	"sort"
	"strconv"

	"github.com/nextgridit-team/aegis-dns/internal/config"
)

// ClientTagFunc resolves a source address to a client tag. It is a named type so a
// *ClientIndex method value can live behind an atomic pointer and be replaced
// wholesale by a config reload, without the packet path taking a lock.
type ClientTagFunc func(netip.Addr) string

// ClientResolution is what one source address resolves to: the binding's tag — the
// identity the policy evaluator scopes rules by — and the binding's id, which the query
// log records so client filters and findings can key on it. Both are empty when no
// binding contains the address: the unbound case is a value, not an error, and the
// recorded row stores empty client fields rather than a guessed owner.
type ClientResolution struct {
	Tag string
	ID  string
}

// ClientResolveFunc resolves a source address to the client it belongs to. It is a
// named type for the same reason ClientTagFunc is: a *ClientIndex method value behind
// an atomic pointer, replaced wholesale by a reload, never locked on the packet path.
type ClientResolveFunc func(netip.Addr) ClientResolution

// ClientIndex maps a source address to a client by longest-prefix match. It is
// built once per config load — the table is immutable after construction, so the query
// path only reads it — and a reload replaces the whole index rather than editing it.
type ClientIndex struct {
	entries []clientPrefix
}

type clientPrefix struct {
	prefix netip.Prefix
	tag    string
	id     string
}

// NewClientIndex builds the index from the validated bindings. The rule it
// implements is D42(a): the most specific prefix containing the source wins, so
// entries are stored longest-first and the first containment hit is the answer. The
// secondary order is for determinism only; it never selects a tag.
func NewClientIndex(bindings []config.ClientBinding) *ClientIndex {
	idx := &ClientIndex{}
	for _, b := range bindings {
		for _, raw := range b.Prefixes {
			p, err := parsePrefix(raw)
			if err != nil {
				// config.Validate parses the same strings, so an error here is a
				// programming error upstream. Failing silently would turn it into an
				// unbound source — the one direction that must never fail quiet.
				panic("dns: NewClientIndex got an unparseable prefix " + strconv.Quote(raw) + ": " + err.Error())
			}
			idx.entries = append(idx.entries, clientPrefix{prefix: p, tag: b.Tag, id: b.ID})
		}
	}
	// Longest prefix first, so the first match is the most specific one.
	sort.Slice(idx.entries, func(i, j int) bool {
		if idx.entries[i].prefix.Bits() != idx.entries[j].prefix.Bits() {
			return idx.entries[i].prefix.Bits() > idx.entries[j].prefix.Bits()
		}
		return idx.entries[i].prefix.String() < idx.entries[j].prefix.String()
	})
	return idx
}

// Resolve returns the client the address belongs to: the binding's tag and its id, both
// empty when no prefix contains it.
//
// The address is unmapped first because the shipped listener binds a wildcard address,
// and a wildcard UDP/TCP socket on Linux reports an IPv4 peer as the 4-in-6 form
// (::ffff:a.b.c.d). netip.Prefix.Contains is family-strict, so a 4-in-6 address never
// matches an IPv4 binding: without this the client would be unbound for every IPv4
// client of a dual-stack resolver, and every tag-scoped rule would be inert. Failing
// quiet here is the one direction the identity contract says must never happen.
func (c *ClientIndex) Resolve(addr netip.Addr) ClientResolution {
	if c == nil || !addr.IsValid() {
		return ClientResolution{}
	}
	addr = addr.Unmap()
	for _, e := range c.entries {
		if e.prefix.Contains(addr) {
			return ClientResolution{Tag: e.tag, ID: e.id}
		}
	}
	return ClientResolution{}
}

// TagFor returns the tag bound to addr, or "" when no prefix contains it. It is the
// tag-only view of Resolve, so the management path and the listener can never disagree
// about which client an address belongs to: one table, one longest-prefix walk.
func (c *ClientIndex) TagFor(addr netip.Addr) string {
	return c.Resolve(addr).Tag
}

// Len reports how many prefixes are indexed, for status and tests.
func (c *ClientIndex) Len() int {
	if c == nil {
		return 0
	}
	return len(c.entries)
}

// Tags returns the distinct tags these bindings produce, sorted, so the compile-time
// tag universe and the resolver's answers come from one object. Several bindings may
// share a tag (D42(b)), so this is shorter than the binding list.
func (c *ClientIndex) Tags() []string {
	if c == nil {
		return nil
	}
	seen := make(map[string]bool, len(c.entries))
	out := make([]string, 0, len(c.entries))
	for _, e := range c.entries {
		if e.tag == "" || seen[e.tag] {
			continue
		}
		seen[e.tag] = true
		out = append(out, e.tag)
	}
	sort.Strings(out)
	return out
}

// parsePrefix accepts a CIDR prefix or a bare address, the same shapes config accepts.
//
// House rule (D48): a caller that cannot parse one of these strings panics; it never
// skips the entry and never returns. A swallowed parse error becomes an unbound source,
// and an unbound source silently loses the scoped rules that apply to it — the one
// direction this package must never fail in. The strings reaching here were parsed by
// config.Validate already, so an error is a programming fault, not operator input.
//
// This is the package's ONLY entry point to netip parsing; a direct netip.ParsePrefix or
// netip.ParseAddr call elsewhere would bypass the rule, and
// TestNetipParsingGoesThroughParsePrefix fails if one appears.
func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// TagCoverage is the set of addresses that resolve to one client tag: a tag and the
// sorted, disjoint prefixes it owns. It is what the reload guard compares across a
// config edit (D46), so it is prefixes and not a count — an operator needs to see which
// addresses changed hands.
type TagCoverage struct {
	Tag      string
	Prefixes []netip.Prefix
}

// coverageByTag is the address set each tag owns under one binding list: a tag's own
// prefixes minus every prefix another tag holds more specifically inside them, because
// resolution returns the most specific binding. A broader prefix held by another tag
// takes nothing away, since the narrower binding wins inside it.
func coverageByTag(bindings []config.ClientBinding) map[string][]netip.Prefix {
	own := make(map[string][]netip.Prefix, len(bindings))
	for _, b := range bindings {
		for _, raw := range b.Prefixes {
			p, err := parsePrefix(raw)
			if err != nil {
				// House rule (D48): panic, never skip. A swallowed error here would
				// silently shrink a tag's coverage and turn a real loss into an
				// accepted reload.
				panic("dns: coverageByTag got an unparseable prefix " + strconv.Quote(raw) + ": " + err.Error())
			}
			own[b.Tag] = append(own[b.Tag], p)
		}
	}
	out := make(map[string][]netip.Prefix, len(own))
	for tag, prefixes := range own {
		var cuts []netip.Prefix
		for other, others := range own {
			if other != tag {
				cuts = append(cuts, others...)
			}
		}
		out[tag] = subtractPrefixes(prefixes, cuts, true)
	}
	return out
}

// subtractPrefixes removes every cut from bases and returns the sorted remainder.
//
// nestedOnly is what separates the two questions this arithmetic answers: a tag's own
// coverage subtracts only cuts strictly inside its prefixes (a broader prefix never
// outranks a narrower one), while a coverage loss subtracts every overlap, because any
// address the new set claims is an address the tag no longer has.
func subtractPrefixes(bases, cuts []netip.Prefix, nestedOnly bool) []netip.Prefix {
	out := append([]netip.Prefix(nil), bases...)
	for _, cut := range cuts {
		var next []netip.Prefix
		for _, b := range out {
			next = append(next, subtractPrefix(b, cut, nestedOnly)...)
		}
		out = next
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
			return c < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

// subtractPrefix removes cut from base and returns what is left: base itself, nothing,
// or the halves that cut does not cover.
func subtractPrefix(base, cut netip.Prefix, nestedOnly bool) []netip.Prefix {
	if !base.Overlaps(cut) {
		return []netip.Prefix{base}
	}
	if cut.Bits() <= base.Bits() {
		if nestedOnly && cut.Bits() < base.Bits() {
			return []netip.Prefix{base}
		}
		return nil
	}
	lo, hi := halves(base)
	out := make([]netip.Prefix, 0, 2)
	out = append(out, subtractPrefix(lo, cut, nestedOnly)...)
	out = append(out, subtractPrefix(hi, cut, nestedOnly)...)
	return out
}

// halves splits p into its two child prefixes.
func halves(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits()
	lo := netip.PrefixFrom(p.Addr(), bits+1).Masked()
	b := lo.Addr().AsSlice()
	// The bit that separates the halves is the (bits+1)th from the left, i.e. index
	// bits in the address.
	b[bits/8] |= 0x80 >> uint(bits%8)
	hi, ok := netip.AddrFromSlice(b)
	if !ok {
		panic("dns: halves could not rebuild an address from its own bytes")
	}
	return lo, netip.PrefixFrom(hi, bits+1)
}
