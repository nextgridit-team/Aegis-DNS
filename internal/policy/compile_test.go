package policy

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// mustCompile builds a compiled, indexed set for a test or benchmark that needs one.
func mustCompile(tb testing.TB, rules []Rule) *CompiledSet {
	tb.Helper()
	set, err := Compile(CompileSpec{Generation: 7, Compiler: "test", Rules: rules})
	if err != nil {
		tb.Fatalf("Compile: %v", err)
	}
	return set
}

// TestCompareRulesMatchesGoldenOrder ties the exported comparator to the
// precedence table: for every golden case with more than one match, sorting the
// matched rules with SortRules must reproduce the order the table asserts.
// This is what lets the loader use CompareRules instead of re-implementing it.
func TestCompareRulesMatchesGoldenOrder(t *testing.T) {
	checked := 0
	for _, tc := range goldenCases() {
		if len(tc.wantMatched) < 2 {
			continue
		}
		byID := make(map[string]Rule, len(tc.rules))
		for _, r := range tc.rules {
			byID[r.ID] = r
		}
		matched := make([]Rule, 0, len(tc.wantMatched))
		for _, id := range tc.wantMatched {
			r, ok := byID[id]
			if !ok {
				t.Fatalf("%s: golden case names rule %q that it does not define", tc.name, id)
			}
			matched = append(matched, r)
		}

		// Feed them in reverse: SortRules must recover the documented order, not
		// preserve the input order.
		for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
			matched[i], matched[j] = matched[j], matched[i]
		}
		SortRules(matched)

		if got := matchedIDs(matched); !reflect.DeepEqual(got, tc.wantMatched) {
			t.Errorf("%s: SortRules order = %v, want %v", tc.name, got, tc.wantMatched)
		}
		for i := 0; i+1 < len(matched); i++ {
			if c := CompareRules(matched[i], matched[i+1]); c > 0 {
				t.Errorf("%s: CompareRules(%s,%s) = %d, want <= 0", tc.name, matched[i].ID, matched[i+1].ID, c)
			}
		}
		checked++
	}
	if checked < 5 {
		t.Fatalf("only %d multi-match golden cases checked; the table should exercise the order", checked)
	}
}

func TestSortRulesIsTotalOrder(t *testing.T) {
	rules := []Rule{
		rule("r-z", "a.test", MatchExact, ActionNXDomain),
		rule("r-a", "a.test", MatchExact, ActionNXDomain),          // ties on 1-4, loses on ID
		rule("r-p", "a.test", MatchExact, ActionNXDomain, prio(9)), // wins on priority
		rule("r-s", "test", MatchSubdomains, ActionNXDomain),       // fewer labels
	}
	SortRules(rules)
	want := []string{"r-p", "r-a", "r-z", "r-s"}
	if got := matchedIDs(rules); !reflect.DeepEqual(got, want) {
		t.Fatalf("SortRules = %v, want %v", got, want)
	}
	if CompareRules(rules[0], rules[0]) != 0 {
		t.Fatal("CompareRules is not reflexively 0")
	}
	// Antisymmetry: every pair must compare to the opposite value reversed.
	for i := range rules {
		for j := range rules {
			if a, b := CompareRules(rules[i], rules[j]), CompareRules(rules[j], rules[i]); a != -b {
				t.Fatalf("asymmetric compare for %s/%s: %d vs %d", rules[i].ID, rules[j].ID, a, b)
			}
		}
	}
}

func TestCompileComputesContentHash(t *testing.T) {
	a := []Rule{
		rule("r-1", "a.test", MatchExact, ActionNXDomain),
		rule("r-2", "b.test", MatchSubdomains, ActionNoData),
	}
	reversed := []Rule{a[1], a[0]}

	setA, err := Compile(CompileSpec{Generation: 1, Compiler: "test", Rules: a})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	setB, err := Compile(CompileSpec{Generation: 1, Compiler: "test", Rules: reversed})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if !setA.ContentHash.Valid() {
		t.Fatalf("ContentHash %q is not a valid hash", setA.ContentHash)
	}
	if setA.ContentHash != setB.ContentHash {
		t.Fatalf("hash depends on input order: %s vs %s", setA.ContentHash, setB.ContentHash)
	}
	if !reflect.DeepEqual(matchedIDs(setA.Rules), matchedIDs(setB.Rules)) {
		t.Fatalf("compiled rule order differs: %v vs %v", matchedIDs(setA.Rules), matchedIDs(setB.Rules))
	}

	changed, err := Compile(CompileSpec{
		Generation: 1,
		Compiler:   "test",
		Rules:      []Rule{a[0], rule("r-2", "b.test", MatchSubdomains, ActionNXDomain)},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if changed.ContentHash == setA.ContentHash {
		t.Fatal("hash did not change when a rule action changed")
	}
}

func TestCompileNormalisesTimesToUTC(t *testing.T) {
	zone := time.FixedZone("EST", -5*3600)
	start := time.Date(2026, 12, 6, 9, 0, 0, 0, zone)
	set, err := Compile(CompileSpec{
		Generation: 1,
		Compiler:   "test",
		Rules:      []Rule{rule("r-1", "a.test", MatchExact, ActionNXDomain, starts(start))},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	got := set.Rules[0].NotBefore
	if got.Location() != time.UTC {
		t.Fatalf("NotBefore location = %v, want UTC", got.Location())
	}
	if !got.Equal(start) {
		t.Fatalf("NotBefore = %v, want the same instant as %v", got, start)
	}
}

func TestCompileDoesNotMutateInput(t *testing.T) {
	in := []Rule{
		rule("r-b", "b.test", MatchExact, ActionNXDomain),
		rule("r-a", "a.test", MatchExact, ActionNXDomain),
	}
	before := matchedIDs(in)
	if _, err := Compile(CompileSpec{Rules: in}); err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if after := matchedIDs(in); !reflect.DeepEqual(before, after) {
		t.Fatalf("Compile reordered the caller's slice: %v -> %v", before, after)
	}
}

func TestCompileRejectsInvalidRules(t *testing.T) {
	future := base.Add(time.Hour)
	cases := []struct {
		name string
		in   []Rule
	}{
		{"empty ID", []Rule{rule("", "a.test", MatchExact, ActionNXDomain)}},
		{"duplicate ID", []Rule{
			rule("r-dup", "a.test", MatchExact, ActionNXDomain),
			rule("r-dup", "b.test", MatchExact, ActionNXDomain),
		}},
		{"empty pattern", []Rule{rule("r-1", "", MatchExact, ActionNXDomain)}},
		{"uppercase pattern", []Rule{rule("r-1", "A.test", MatchExact, ActionNXDomain)}},
		{"trailing dot", []Rule{rule("r-1", "a.test.", MatchExact, ActionNXDomain)}},
		{"leading dot", []Rule{rule("r-1", ".a.test", MatchExact, ActionNXDomain)}},
		{"empty label", []Rule{rule("r-1", "a..test", MatchExact, ActionNXDomain)}},
		{"space in pattern", []Rule{rule("r-1", "a .test", MatchExact, ActionNXDomain)}},
		{"wildcard without prefix", []Rule{rule("r-1", "example.test", MatchWildcard, ActionNXDomain)}},
		{"prefix on a non-wildcard", []Rule{rule("r-1", "*.example.test", MatchSubdomains, ActionNXDomain)}},
		{"unknown match type", []Rule{{ID: "r-1", Pattern: "a.test", Match: 0, Action: ActionNXDomain, Source: SourceManual}}},
		{"unknown action", []Rule{{ID: "r-1", Pattern: "a.test", Match: MatchExact, Action: 0, Source: SourceManual}}},
		{"unknown source", []Rule{{ID: "r-1", Pattern: "a.test", Match: MatchExact, Action: ActionNXDomain, Source: 0}}},
		{"NotAfter not after NotBefore", []Rule{
			rule("r-1", "a.test", MatchExact, ActionNXDomain, starts(future), expires(future.Add(-time.Minute))),
		}},
		{"NotAfter equal to NotBefore", []Rule{
			rule("r-1", "a.test", MatchExact, ActionNXDomain, starts(base), expires(base)),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(CompileSpec{Rules: tc.in})
			if err == nil {
				t.Fatalf("Compile accepted %s", tc.name)
			}
			var ve *ValueError
			if !errors.As(err, &ve) {
				t.Fatalf("error %T is not a *ValueError: %v", err, err)
			}
		})
	}
}

func TestCompileAcceptsEmptySet(t *testing.T) {
	set, err := Compile(CompileSpec{Generation: 3, Rules: nil})
	if err != nil {
		t.Fatalf("Compile of an empty set: %v", err)
	}
	if len(set.Rules) != 0 || set.index == nil {
		t.Fatalf("empty set = %d rules, index %v; want 0 rules and a non-nil index", len(set.Rules), set.index != nil)
	}
	if !set.ContentHash.Valid() {
		t.Fatalf("empty set ContentHash %q is invalid", set.ContentHash)
	}
	if got := Evaluate(set, MatchInput{QName: "a.test", Now: base}); got.Action != ActionAllow || got.Reason != reasonNoMatch {
		t.Fatalf("empty compiled set = %+v, want allow/no_match", got)
	}
}

// BenchmarkCompile measures the load-time cost, which is deliberately off the
// query path: this is what a snapshot load pays, not what a query pays.
func BenchmarkCompile(b *testing.B) {
	for _, n := range []int{10_000, 250_000} {
		rules := syntheticRules(n)
		b.Run(fmt.Sprintf("rules=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := Compile(CompileSpec{Generation: 1, Compiler: "bench", Rules: rules}); err != nil {
					b.Fatalf("Compile: %v", err)
				}
			}
		})
	}
}
