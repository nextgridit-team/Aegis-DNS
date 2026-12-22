package policy

import (
	"fmt"
	"strings"
)

// Compile is the only way a *CompiledSet comes into existence, in either plane:
// the management plane compiles before publishing a SnapshotFile, the data plane
// compiles again after parsing one (a decoded CompiledSet carries no index and is
// data, not a live set), and a policy preview compiles a candidate set that is
// never published.
//
// It
//  1. validates every rule and rejects the whole slice on the first violation with
//     a *ValueError — the rule clauses of the "malformed" list are exactly this
//     check — and canonicalises each rule's network scope (masked, sorted,
//     deduplicated), so the digest and both planes agree on one spelling;
//  2. calls SortRules on its own copy, so the result is always in the documented
//     total order whatever order the caller supplied;
//  3. computes ContentHash over the canonical rule encoding;
//  4. builds the unscoped match index, one index per tag in spec.Tags, and the
//     parsed network-scope table the evaluator's scope check reads.
//
// Step 4 is one pass in one call for a reason (M1.5 criterion 4): an index built
// later would let one generation answer a tag one way and another tag differently,
// which is a silent scope bug rather than a slow path. Every index built here is
// read-only afterwards and dies with this set.
//
// It is pure — no I/O, no clock read, no shared state — and it runs during
// snapshot load and at compile/publish time, never on the query path.
func Compile(spec CompileSpec) (*CompiledSet, error) {
	rules := append([]Rule(nil), spec.Rules...)
	tags := dedupeTags(spec.Tags)
	if err := validateRules(rules, tags); err != nil {
		return nil, err
	}
	SortRules(rules)
	for i := range rules {
		// A digest over timestamps is only stable if the timestamps are: the same
		// instant in two zones must hash to the same bytes.
		rules[i].NotBefore = rules[i].NotBefore.UTC()
		rules[i].NotAfter = rules[i].NotAfter.UTC()
	}

	digest, err := contentDigest(rules)
	if err != nil {
		return nil, err
	}
	tagIndexes := make(map[string]*matchIndex, len(tags))
	for _, tag := range tags {
		tagIndexes[tag] = buildIndex(rules, func(r *Rule) bool {
			return len(r.Clients) == 0 || namesTag(r, tag)
		})
	}
	return &CompiledSet{
		Generation:  spec.Generation,
		CompiledAt:  spec.CompiledAt.UTC(),
		Compiler:    spec.Compiler,
		Rules:       rules,
		ContentHash: digest,
		index:       buildIndex(rules, unscoped),
		tagIndexes:  tagIndexes,
		netScopes:   buildNetScopes(rules),
	}, nil
}

// dedupeTags returns the distinct, non-empty tags in a stable order, so two Compile
// calls over the same spec build the same index set.
func dedupeTags(tags []string) []string {
	seen := make(map[string]bool, len(tags))
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// unscoped is the base index's rule filter: a rule with no client scope applies to
// every client, and a question carrying no tag may see nothing else.
func unscoped(r *Rule) bool { return len(r.Clients) == 0 }

// namesTag reports whether the rule's client scope includes tag.
func namesTag(r *Rule, tag string) bool {
	for _, t := range r.Clients {
		if t == tag {
			return true
		}
	}
	return false
}

// contentDigest is the SHA-256 over the canonical set encoding ("Encoding rules" §7).
//
// ContentHash writes that encoding into the hash one rule at a time (criterion 7: the criterion
// is about the bytes, not about the encoder's allocation strategy). canonicalSet still carries
// the reference encoder that produces the same bytes in one buffer, and the test holds the
// streaming writer to it — so this is the digest path, and canonicalSet is the specification it
// is checked against rather than a second implementation of the digest.
func contentDigest(rules []Rule) (Hash, error) {
	return ContentHash(rules)
}

// validateRules enforces the per-rule part of the contract's "malformed" list.
// It is deliberately strict: a rule that reaches the index unvalidated is a rule
// that silently never matches, which is how a blocklist becomes a no-op.
//
// tags is the tag universe the set is compiled against, already deduped and
// non-empty-free. A scoped rule naming a tag outside it is refused (D38(c)): no
// source can ever carry that tag, so the rule would be dead while reading exactly
// like a working one.
func validateRules(rules []Rule, tags []string) error {
	known := make(map[string]bool, len(tags))
	for _, t := range tags {
		known[t] = true
	}
	seen := make(map[string]int, len(rules))
	for i := range rules {
		r := &rules[i]
		field := fmt.Sprintf("rules[%d]", i)

		if r.ID == "" {
			return &ValueError{Field: field + ".id", Value: `""`, Reason: "empty"}
		}
		if prev, dup := seen[r.ID]; dup {
			// A unique rule ID is contractual, and the error names both rules.
			return &ValueError{
				Field:  fmt.Sprintf("rules[%d].id/rules[%d].id", prev, i),
				Value:  quote(r.ID),
				Reason: "duplicate rule ID",
			}
		}
		seen[r.ID] = i

		for _, tag := range r.Clients {
			if tag == "" {
				return &ValueError{Field: field + ".clients", Value: `""`, Reason: "empty client tag"}
			}
			if !known[tag] {
				// D38(c): report the tag, not the rule, because the tag is the typo
				// an operator can act on.
				return &ValueError{
					Field:  field + ".clients",
					Value:  quote(tag),
					Reason: "no clients[] binding produces this tag; a rule scoped to it could never fire",
				}
			}
		}

		// The network scope is canonicalised here rather than only at authoring:
		// Compile is the one function both planes run, so the publisher's hash and
		// the loader's recompute cover the same masked, sorted, deduplicated bytes
		// whichever spelling the author used.
		if len(r.Networks) > 0 {
			nets, err := CanonicalNetworks(r.Networks, field+".networks")
			if err != nil {
				return err
			}
			r.Networks = nets
		}

		// The enum encoders already reject an unknown value; reuse them instead of
		// writing a second validity table that can drift.
		if _, err := r.Match.MarshalText(); err != nil {
			return &ValueError{Field: field + ".match", Value: fmt.Sprintf("%d", r.Match), Reason: "not a wire value"}
		}
		if _, err := r.Action.MarshalText(); err != nil {
			return &ValueError{Field: field + ".action", Value: fmt.Sprintf("%d", r.Action), Reason: "not a wire value"}
		}
		if _, err := r.Source.MarshalText(); err != nil {
			return &ValueError{Field: field + ".source", Value: fmt.Sprintf("%d", r.Source), Reason: "not a wire value"}
		}

		if err := validatePattern(r, field+".pattern"); err != nil {
			return err
		}

		if !r.NotAfter.IsZero() && !r.NotAfter.After(r.NotBefore) {
			return &ValueError{
				Field:  field + ".not_after",
				Value:  quote(r.ID),
				Reason: "a non-zero not_after must be after not_before",
			}
		}
	}
	return nil
}

// validatePattern enforces the invariant stated on Rule.Pattern: a complete,
// valid lowercase ASCII domain name with no trailing dot and no empty labels, and
// a MatchWildcard rule that carries its literal "*." prefix.
func validatePattern(r *Rule, field string) error {
	p := r.Pattern
	if p == "" {
		return &ValueError{Field: field, Value: quote(r.ID), Reason: "empty pattern"}
	}

	if r.Match == MatchWildcard {
		apex, ok := strings.CutPrefix(p, "*.")
		if !ok || apex == "" {
			return &ValueError{
				Field:  field,
				Value:  quote(p),
				Reason: `a MatchWildcard rule must carry its "*." prefix (else it matches nothing)`,
			}
		}
		p = apex
	} else if strings.HasPrefix(p, "*.") {
		return &ValueError{
			Field:  field,
			Value:  quote(r.Pattern),
			Reason: `a "*." pattern requires MatchWildcard`,
		}
	}

	if strings.HasSuffix(p, ".") || strings.HasPrefix(p, ".") || strings.Contains(p, "..") {
		return &ValueError{Field: field, Value: quote(r.Pattern), Reason: "empty label"}
	}
	if len(p) > 253 {
		return &ValueError{Field: field, Value: quote(r.Pattern), Reason: "longer than 253 characters"}
	}
	for _, label := range strings.Split(p, ".") {
		if len(label) > 63 {
			return &ValueError{Field: field, Value: quote(r.Pattern), Reason: "label longer than 63 characters"}
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return &ValueError{
				Field:  field,
				Value:  quote(r.Pattern),
				Reason: "must be lowercase ASCII with no trailing dot",
			}
		}
	}
	return nil
}
