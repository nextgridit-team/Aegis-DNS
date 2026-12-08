package policy

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"
)

// syntheticRules builds n valid rules with unique IDs and distinct patterns, in
// the shape a real blocklist has: mostly subdomain entries, some exact, a few
// wildcards.
func syntheticRules(n int) []Rule {
	rules := make([]Rule, 0, n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("r-%07d", i)
		zone := i % 997
		var r Rule
		switch i % 10 {
		case 0:
			r = Rule{ID: id, Pattern: fmt.Sprintf("exact%d.zone%d.test", i, zone), Match: MatchExact}
		case 1:
			r = Rule{ID: id, Pattern: fmt.Sprintf("*.wild%d.zone%d.test", i, zone), Match: MatchWildcard}
		default:
			r = Rule{ID: id, Pattern: fmt.Sprintf("d%d.zone%d.test", i, zone), Match: MatchSubdomains}
		}
		r.Action = ActionNXDomain
		r.Source = SourceFeed
		rules = append(rules, r)
	}
	return rules
}

// TestIndexWorkIsBoundedBySuffixChain is the deterministic sub-linearity proof:
// the same three rules are reachable for one query whatever the total rule count,
// so the number of rule entries examined must not move when the set grows 100x.
// It measures work done, not elapsed time, so it cannot flake on a loaded host.
func TestIndexWorkIsBoundedBySuffixChain(t *testing.T) {
	const qname = "a.victim.test"

	var counts []int
	for _, n := range []int{1_000, 10_000, 100_000} {
		rules := append(syntheticRules(n),
			Rule{ID: "victim-exact", Pattern: "a.victim.test", Match: MatchExact, Action: ActionNXDomain, Source: SourceFeed},
			Rule{ID: "victim-sub", Pattern: "victim.test", Match: MatchSubdomains, Action: ActionNXDomain, Source: SourceFeed},
			Rule{ID: "victim-wild", Pattern: "*.victim.test", Match: MatchWildcard, Action: ActionNXDomain, Source: SourceFeed},
		)
		set := mustCompile(t, rules)
		if len(set.Rules) != n+3 {
			t.Fatalf("%d rules compiled to %d", n+3, len(set.Rules))
		}

		// The chain for "a.victim.test" is "a.victim.test", "victim.test", "test":
		// only three rule entries live on it, regardless of the other n rules.
		_, examined := set.index.collect(qname, base, nil)
		if examined != 3 {
			t.Fatalf("with %d rules examined %d entries for %s, want 3", len(set.Rules), examined, qname)
		}
		counts = append(counts, examined)

		// And the decision itself must still be the winner the table would pick.
		got := Evaluate(set, MatchInput{QName: qname, Now: base})
		if got.RuleID != "victim-exact" {
			t.Fatalf("with %d rules winner = %q, want victim-exact", len(set.Rules), got.RuleID)
		}
		if ids := matchedIDs(got.Matched); !reflect.DeepEqual(ids, []string{"victim-exact", "victim-wild", "victim-sub"}) {
			t.Fatalf("with %d rules matched = %v", len(set.Rules), ids)
		}
	}

	if counts[0] != counts[len(counts)-1] {
		t.Fatalf("examined work grew with rule count: %v", counts)
	}
}

// TestEvaluateIgnoresSliceOrderWithIndex proves the index does not inherit slice
// order: the same rules compiled from different input orders must yield the same
// winner and the same Matched ordering.
func TestEvaluateIgnoresSliceOrderWithIndex(t *testing.T) {
	rules := []Rule{
		rule("r-allow", "a.test", MatchExact, ActionAllow),
		rule("r-nodata", "a.test", MatchExact, ActionNoData),
		rule("r-nx", "a.test", MatchExact, ActionNXDomain),
		rule("r-broader", "test", MatchSubdomains, ActionNXDomain),
		rule("r-wild", "*.test", MatchWildcard, ActionNXDomain),
	}
	in := MatchInput{QName: "a.test", Now: base}
	want := Evaluate(mustCompile(t, rules), in)

	permutations := [][]int{
		{0, 1, 2, 3, 4},
		{4, 3, 2, 1, 0},
		{2, 0, 4, 1, 3},
		{1, 4, 0, 3, 2},
	}
	for _, p := range permutations {
		permuted := make([]Rule, len(p))
		for i, src := range p {
			permuted[i] = rules[src]
		}
		set := mustCompile(t, permuted)
		got := Evaluate(set, in)
		if got.Action != want.Action || got.RuleID != want.RuleID || got.Reason != want.Reason {
			t.Fatalf("permutation %v: got %s/%s/%s, want %s/%s/%s",
				p, got.Action, got.RuleID, got.Reason, want.Action, want.RuleID, want.Reason)
		}
		if a, b := matchedIDs(got.Matched), matchedIDs(want.Matched); !reflect.DeepEqual(a, b) {
			t.Fatalf("permutation %v: matched order = %v, want %v", p, a, b)
		}
	}
}

// oracleCandidates applies "Evaluation order" step 1 directly from the document,
// with no index and no shared helper, and returns the candidates in total order.
// It lives only in this test file: it is the independent check that the index
// returns the same candidate set the definition requires, not a second
// implementation in production code.
func oracleCandidates(rules []Rule, qname string, now time.Time) []Rule {
	var out []Rule
	for _, r := range rules {
		if r.NotBefore.After(now) {
			continue
		}
		if !r.NotAfter.IsZero() && !now.Before(r.NotAfter) {
			continue
		}
		var hit bool
		switch r.Match {
		case MatchExact:
			hit = qname == r.Pattern
		case MatchSubdomains:
			hit = qname == r.Pattern || strings.HasSuffix(qname, "."+r.Pattern)
		case MatchWildcard:
			apex := strings.TrimPrefix(r.Pattern, "*.")
			hit = qname != apex && strings.HasSuffix(qname, "."+apex)
		}
		if hit {
			out = append(out, r)
		}
	}
	SortRules(out)
	return out
}

// TestEvaluateDeepSuffixChain is review 002 B1. A query name whose suffix chain
// produces more ordered runs than a fixed-size cursor could hold used to panic
// inside the one decision function; DNS permits up to 127 labels and the name is
// attacker-chosen, so the array must not carry a fixed bound.
func TestEvaluateDeepSuffixChain(t *testing.T) {
	const depth = 17
	labels := make([]string, depth)
	for i := range labels {
		labels[i] = fmt.Sprintf("l%d", i)
	}
	qname := strings.Join(labels, ".")

	var rules []Rule
	for i := 0; i < depth; i++ {
		suffix := strings.Join(labels[i:], ".")
		rules = append(rules, Rule{
			ID: fmt.Sprintf("sub-%02d", i), Pattern: suffix,
			Match: MatchSubdomains, Action: ActionNXDomain, Source: SourceFeed,
		})
		if i > 0 {
			// A wildcard is only a run for a key strictly beneath the query name,
			// so the deepest key contributes a subdomain run only.
			rules = append(rules, Rule{
				ID: fmt.Sprintf("wild-%02d", i), Pattern: "*." + suffix,
				Match: MatchWildcard, Action: ActionNXDomain, Source: SourceFeed,
			})
		}
	}
	// 17 subdomain runs + 16 wildcard runs = 33 ordered runs. The old cursor was
	// a 32-element stack array sliced by this length, which panicked.
	set := mustCompile(t, rules)

	cand, examined := set.index.collect(qname, base, nil)
	if len(cand) != 33 || examined != 33 {
		t.Fatalf("deep chain: %d candidates, %d examined; want 33 and 33", len(cand), examined)
	}

	got := Evaluate(set, MatchInput{QName: qname, Now: base})
	want := oracleCandidates(set.Rules, qname, base)
	if a, b := matchedIDs(got.Matched), matchedIDs(want); !reflect.DeepEqual(a, b) {
		t.Fatalf("deep chain matched %v, definition says %v", a, b)
	}
	if got.RuleID != want[0].ID {
		t.Fatalf("deep chain winner %q, want %q", got.RuleID, want[0].ID)
	}
}

// TestIndexMatchesCandidateDefinition cross-checks the indexed path against the
// contract's own candidate definition over deterministic pseudo-random rule sets.
func TestIndexMatchesCandidateDefinition(t *testing.T) {
	rnd := rand.New(rand.NewSource(20261206))

	randomName := func(maxDepth int) string {
		depth := 1 + rnd.Intn(maxDepth)
		labels := make([]string, depth)
		for i := range labels {
			labels[i] = fmt.Sprintf("n%d", rnd.Intn(5))
		}
		return strings.Join(labels, ".")
	}

	for iter := 0; iter < 60; iter++ {
		rules := make([]Rule, 0, 30)
		for i := 0; i < 30; i++ {
			pattern := randomName(3)
			m := MatchType(1 + rnd.Intn(3))
			if m == MatchWildcard {
				pattern = "*." + pattern
			}
			// Half the rules are time-bounded, so candidacy is exercised too.
			var notAfter time.Time
			if i%2 == 0 {
				notAfter = base.Add(time.Duration(rnd.Intn(90)-45) * time.Hour)
			}
			rules = append(rules, Rule{
				ID:       fmt.Sprintf("r-%03d", iter*100+i),
				Pattern:  pattern,
				Match:    m,
				Action:   Action(1 + rnd.Intn(3)),
				Source:   SourceManual,
				NotAfter: notAfter,
			})
		}

		compiled := mustCompile(t, rules)
		for q := 0; q < 25; q++ {
			qname := randomName(12) // long chains: review 002 B1 lived past depth 3
			got := Evaluate(compiled, MatchInput{QName: qname, Now: base})
			want := oracleCandidates(compiled.Rules, qname, base)

			if a, b := matchedIDs(got.Matched), matchedIDs(want); !reflect.DeepEqual(a, b) {
				t.Fatalf("iter %d qname %q: index matched %v, definition says %v", iter, qname, a, b)
			}
			if len(want) > 0 && got.RuleID != want[0].ID {
				t.Fatalf("iter %d qname %q: winner %q, want %q", iter, qname, got.RuleID, want[0].ID)
			}
		}
	}
}

var benchmarkEvaluation Evaluation

// BenchmarkEvaluate is the scaling harness: one fixed query against sets of
// growing size. The reported ns/op is what the log quotes; the deterministic work
// bound is asserted in TestIndexWorkIsBoundedBySuffixChain.
func BenchmarkEvaluate(b *testing.B) {
	for _, n := range []int{1_000, 10_000, 25_000, 100_000, 250_000} {
		set := mustCompile(b, syntheticRules(n))
		in := MatchInput{QName: "d7.zone7.test", Now: base}
		b.Run(fmt.Sprintf("hit/rules=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchmarkEvaluation = Evaluate(set, in)
			}
		})
	}

	// The common case for a blocklist is a name with no candidate: the cost of
	// finding nothing must be constant too.
	set := mustCompile(b, syntheticRules(250_000))
	in := MatchInput{QName: "a.b.c.nothing.test", Now: base}
	b.Run("miss/rules=250000", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchmarkEvaluation = Evaluate(set, in)
		}
	})
}
