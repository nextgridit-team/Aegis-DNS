package policy

import (
	"sort"
	"strings"
	"time"
)

// Reason values carried by Evaluation.Reason. They are implementation constants
// rather than exported API: the contract fixes the four strings, not a type.
const (
	reasonNoMatch    = "no_match"
	reasonExact      = "exact"
	reasonSubdomains = "subdomains"
	reasonWildcard   = "wildcard"
)

// Evaluate is the ONE decision function (ADR-0003, ADR-0008 §3). The packet
// handler, the dns.Engine.Evaluate/Verify management path, QueryService.TestResolve
// and PolicyService's preview all reach matching through this call; no other
// package re-implements it. It accepts only a *CompiledSet produced by Compile —
// never a decoded one, never a []Rule — and its cost is bounded by label depth and
// the candidates on the matching suffixes, not by len(set.Rules) (see
// "Compilation and the match index"). It is pure: no I/O, no clock read, no
// allocation beyond Matched, and no sort.
//
// A nil set is treated as the empty set (cold start before the first snapshot
// loads): everything is allowed, which is what the load protocol's "resolution
// continues" guarantee requires.
//
// The index used is chosen by in.ClientTag and nothing else: the unscoped index for
// a question with no tag, that tag's index for a tag the set was compiled against,
// and the unscoped index for a tag it was not — the same narrowing an unbound source
// gets (D40(a)), never a scan of every rule. All the indexes were built by Compile
// in one call, so a tag cannot be half-scoped within a generation.
//
// The network scope is applied after the index, to the candidates collect returned:
// a rule that carries Rule.Networks is visible only to a source address inside one
// of its prefixes (an unknown address hides it), whatever index produced it. The
// check is a map lookup over prefixes Compile parsed, so it costs nothing for
// scopeless rules and is bounded by the candidates on the matching suffixes, like
// every other part of the call.
//
// Passing a CompiledSet that Compile did not produce is a programming error, not
// an input error: such a value carries no index, and answering it from a scan would
// silently reintroduce the linear path the contract forbids. It panics, with a
// message naming the mistake, rather than failing open — a resolver that silently
// stops blocking is worse than a program that stops loudly.
func Evaluate(set *CompiledSet, in MatchInput) Evaluation {
	ev := Evaluation{Action: ActionAllow, Reason: reasonNoMatch}
	if set == nil {
		return ev
	}
	if set.index == nil {
		panic("policy: Evaluate called with a CompiledSet that did not come from Compile " +
			"(a decoded SnapshotFile carries no match index; call Compile first)")
	}
	ev.Generation = set.Generation

	ix := set.index
	if in.ClientTag != "" {
		if tagged, ok := set.tagIndexes[in.ClientTag]; ok {
			ix = tagged
		}
	}
	matched, _ := ix.collect(in.QName, in.Now, nil)
	matched = set.scopeToNetworks(matched, in.SourceAddr)
	if len(matched) == 0 {
		ev.Matched = nil
		return ev
	}

	// collect returns candidates already in the evaluation total order, so the
	// first is the winner and Matched needs no sorting.
	winner := &matched[0]
	ev.Action = winner.Action
	ev.RuleID = winner.ID
	ev.Matched = matched
	ev.Reason = reasonFor(winner.Match)
	return ev
}

// reasonFor maps a match type to its Evaluation.Reason value.
func reasonFor(m MatchType) string {
	switch m {
	case MatchExact:
		return reasonExact
	case MatchSubdomains:
		return reasonSubdomains
	case MatchWildcard:
		return reasonWildcard
	default:
		return reasonNoMatch
	}
}

// activeAt reports whether the rule is in force at now, i.e. now is inside
// [NotBefore, NotAfter). A zero NotAfter means no expiry.
func (r *Rule) activeAt(now time.Time) bool {
	if r.NotBefore.After(now) {
		return false
	}
	if !r.NotAfter.IsZero() && !now.Before(r.NotAfter) {
		return false
	}
	return true
}

// CompareRules orders two rules under the five-key total order of "Evaluation
// order" §2, returning -1 when a sorts before b (a wins), 0 when they are equal,
// and +1 otherwise.
//
// It is the only encoding of the five keys in the codebase: SortRules is built on
// it, the index merge uses it, and the snapshot loader compares a published slice
// against a SortRules output rather than re-implementing it (ADR-0003).
func CompareRules(a, b Rule) int {
	if la, lb := labelCount(a.Pattern), labelCount(b.Pattern); la != lb {
		if la > lb {
			return -1
		}
		return 1
	}
	if a.Match != b.Match {
		// exact > subdomains > wildcard, which is ascending numeric order.
		if a.Match < b.Match {
			return -1
		}
		return 1
	}
	if a.Priority != b.Priority {
		if a.Priority > b.Priority {
			return -1
		}
		return 1
	}
	if ra, rb := a.Action.rank(), b.Action.rank(); ra != rb {
		if ra > rb {
			return -1
		}
		return 1
	}
	switch {
	case a.ID < b.ID:
		return -1
	case a.ID > b.ID:
		return 1
	default:
		return 0
	}
}

// ValidateOrder reports whether rules is already in the documented total order,
// comparing adjacent pairs with CompareRules. It is the snapshot loader's ONE order
// check ("Snapshot file envelope and load protocol" step 4): the loader must call
// it rather than re-implementing a comparison at the load site or sorting a copy
// and diffing it, because either would be the second implementation of the five
// keys that ADR-0003 forbids.
//
// A non-nil result is a *ValueError naming the first offending ordered pair — both
// indices and both rule IDs. It does not mutate or copy the slice; it allocates
// nothing on the success path.
func ValidateOrder(rules []Rule) error {
	for i := 0; i+1 < len(rules); i++ {
		a, b := &rules[i], &rules[i+1]
		if CompareRules(*a, *b) > 0 {
			return &ValueError{
				Field:  "rules[" + itoa(i) + "]/rules[" + itoa(i+1) + "]",
				Value:  quote(a.ID) + " then " + quote(b.ID),
				Reason: "rules are not in the documented total order",
			}
		}
	}
	return nil
}

// itoa is strconv.Itoa for the error path, kept local so the hot comparison loop
// imports nothing extra.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

// SortRules sorts rules in place into the evaluation total order. It is the single
// implementation of the order: Compile sorts with it and the loader validates a
// published slice against its output. Sorting exists for determinism and
// validation — the evaluator never depends on input slice order to produce a
// verdict.
func SortRules(rules []Rule) {
	sort.SliceStable(rules, func(i, j int) bool { return CompareRules(rules[i], rules[j]) < 0 })
}

// labelCount counts the labels in a pattern, counting a leading "*" as one label
// so that "*.example.com" counts 3.
func labelCount(pattern string) int {
	if pattern == "" {
		return 0
	}
	return strings.Count(pattern, ".") + 1
}
