// Package intelligence turns third-party feed bytes into normalized entries.
//
// The boundary is D53's: an adapter reads bytes and yields entries. It never sees
// storage, never builds a policy.Rule and never knows what a snapshot is — policy
// compilation is a separate stage over entries. Drops are returned as counts by reason
// rather than logged, because "nothing is silently dropped" is a property a test can
// assert only if the adapter hands back the numbers.
package intelligence

import "strings"

// Match is how widely an entry applies. The zero value is not a valid match: every
// adapter must decide, and a caller that turns Exact into Subdomains has widened a
// host block into a domain block, which criterion 2 exists to catch.
type Match uint8

const (
	MatchUnset Match = iota
	// MatchExact applies to the name and nothing else.
	MatchExact
	// MatchSubdomains applies to the name and every name under it.
	MatchSubdomains
)

func (m Match) String() string {
	switch m {
	case MatchExact:
		return "exact"
	case MatchSubdomains:
		return "subdomains"
	}
	return "unset"
}

// Action is what the data plane does with a matching question.
type Action uint8

const (
	ActionUnset Action = iota
	// ActionNXDomain answers NXDOMAIN.
	ActionNXDomain
	// ActionRedirect answers with the entry's sink address.
	ActionRedirect
)

func (a Action) String() string {
	switch a {
	case ActionNXDomain:
		return "nxdomain"
	case ActionRedirect:
		return "redirect"
	}
	return "unset"
}

// Entry is one normalized blocklist entry: the unit an adapter produces and the
// compiler later turns into a policy.Rule.
type Entry struct {
	// Pattern is the normalized name: lowercase, no trailing dot, no wildcard syntax.
	Pattern string
	Match   Match
	Action  Action
	// Sink is the address the source line named, verbatim, and empty for a domain-list
	// entry that named none. It is provenance: the answer path never reads it unless
	// Action is ActionRedirect.
	Sink string
	// Serial is the source's own serial for the bytes this entry came from, so an entry
	// can be traced to the fetch that produced it without a database lookup.
	Serial string
	// Line is the 1-based line in the source, for provenance in a golden file.
	Line int
}

// DropReason names why a name in the source produced no entry. The set is closed and the
// identity is per NAME, not per line (D55): every name token either becomes an entry or
// contributes exactly one of these, and a line may contribute several of either — a hosts
// line with two names yields two entries, and a line with two unusable names contributes
// two drops. Blank and comment-only lines are the exception that keeps the arithmetic
// checkable: they contribute exactly one DropEmpty and no names.
type DropReason uint8

const (
	// DropSelfEntry is a hosts-file self line: localhost and its aliases, loopback names.
	DropSelfEntry DropReason = iota + 1
	// DropIPLiteral is a "name" that is an address rather than a domain.
	DropIPLiteral
	// DropPathOrPort is an entry carrying a path, a scheme or a port.
	DropPathOrPort
	// DropPublicSuffix is an entry that is itself a public suffix (com, co.uk); blocking
	// one is either a mistake or an attempt to block the internet.
	DropPublicSuffix
	// DropComment is a comment-only line: content the adapter read and understood as a note
	// rather than an entry.
	DropComment
	// DropBlank is a whitespace-only line. It is separated from DropComment because the two
	// say different things to a later stage: a comment is a positive statement that there is
	// nothing to import, a blank line is an absence (D58).
	DropBlank
	// DropMalformed is a line whose shape or characters are not a usable name.
	DropMalformed
	// DropException is an allow rule (@@ in adblock, rpz-passthru in RPZ). M2's evaluator has
	// no allow rules, so honouring nothing silently would widen enforcement without saying so.
	DropException
	// DropElementRule is an adblock element-hiding or script rule: not a DNS rule at all.
	DropElementRule
	// DropUnknownModifier is an adblock entry carrying a $modifier this build does not know.
	// The modifier's name is reported by the adapter, so a list that grows a syntax we ignore is
	// visible rather than half-imported.
	DropUnknownModifier

	numDropReasons
)

func (r DropReason) String() string {
	switch r {
	case DropSelfEntry:
		return "self-entry"
	case DropIPLiteral:
		return "ip-literal"
	case DropPathOrPort:
		return "path-or-port"
	case DropPublicSuffix:
		return "public-suffix"
	case DropComment:
		return "comment"
	case DropBlank:
		return "blank"
	case DropMalformed:
		return "malformed"
	case DropException:
		return "exception"
	case DropElementRule:
		return "element-rule"
	case DropUnknownModifier:
		return "unknown-modifier"
	}
	return "unknown"
}

// Drops counts what the adapter refused, by reason. The unit is the NAME (D55): every name that
// becomes no entry contributes exactly one drop, and the two line-level cases (a comment-only
// line, a blank line) contribute one each without contributing a name. It is monotone: counts for
// what has already been read are final, and they are complete once the adapter returns io.EOF.
type Drops struct {
	counts [numDropReasons]uint32
}

func (d *Drops) add(r DropReason) {
	if r < 1 || r >= numDropReasons {
		return
	}
	d.counts[r]++
}

// NewDrops builds a Drops from per-reason counts, so an adapter outside this package (or a
// test) can report a summary without reaching into the counters.
func NewDrops(counts map[DropReason]uint64) Drops {
	var d Drops
	for reason, n := range counts {
		if reason < 1 || reason >= numDropReasons {
			continue
		}
		for i := uint64(0); i < n; i++ {
			d.add(reason)
		}
	}
	return d
}

// Content reports the drops that represent content the adapter refused — everything except
// comment and blank lines. It is what an emptiness decision must read: absence is never
// evidence, so a later stage may act on a counted refusal but never on "no entries" alone
// (D58).
func (d Drops) Content() uint64 {
	return d.Total() - d.At(DropComment) - d.At(DropBlank)
}

// At reports how many lines were dropped for one reason.
func (d Drops) At(r DropReason) uint64 {
	if r < 1 || r >= numDropReasons {
		return 0
	}
	return uint64(d.counts[r])
}

// Total reports the number of dropped source lines across every reason.
func (d Drops) Total() uint64 {
	var n uint64
	for _, c := range d.counts {
		n += uint64(c)
	}
	return n
}

// String renders every reason with a non-zero count, in a stable order, for a log line
// or a test's output.
func (d Drops) String() string {
	var b strings.Builder
	for r := DropReason(1); r < numDropReasons; r++ {
		if n := d.At(r); n > 0 {
			if b.Len() > 0 {
				b.WriteByte(',')
			}
			b.WriteString(r.String())
			b.WriteByte('=')
			b.WriteString(itoa(n))
		}
	}
	if b.Len() == 0 {
		return "none"
	}
	return b.String()
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
