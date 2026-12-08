package policy

import (
	"reflect"
	"testing"
	"time"
)

var base = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

// ruleOpt mutates a fixture rule.
type ruleOpt func(*Rule)

func prio(p int32) ruleOpt        { return func(r *Rule) { r.Priority = p } }
func expires(t time.Time) ruleOpt { return func(r *Rule) { r.NotAfter = t } }
func starts(t time.Time) ruleOpt  { return func(r *Rule) { r.NotBefore = t } }

func rule(id, pattern string, m MatchType, a Action, opts ...ruleOpt) Rule {
	r := Rule{ID: id, Pattern: pattern, Match: m, Action: a, Source: SourceManual}
	for _, o := range opts {
		o(&r)
	}
	return r
}

// golden is one row of the precedence/tie-break table required by M1 acceptance
// criterion 4, expanded by contract v1.0.0 to require the key-4 and key-5 cases.
type golden struct {
	name        string
	rules       []Rule
	qname       string
	wantAction  Action
	wantRule    string   // winner ID, empty when nothing matched
	wantReason  string   // no_match | exact | subdomains | wildcard
	wantMatched []string // matched IDs winner-first; nil means "no candidates"
}

func goldenCases() []golden {
	exactBlock := rule("r-exact", "exact.test", MatchExact, ActionNXDomain)
	subBlock := rule("r-sub", "sub.test", MatchSubdomains, ActionNXDomain)
	wildBlock := rule("r-wild", "*.wild.test", MatchWildcard, ActionNXDomain)

	return []golden{
		{
			name:        "exact matches the pattern itself",
			rules:       []Rule{exactBlock},
			qname:       "exact.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-exact",
			wantReason:  reasonExact,
			wantMatched: []string{"r-exact"},
		},
		{
			name:       "exact does not match a name beneath it",
			rules:      []Rule{exactBlock},
			qname:      "a.exact.test",
			wantAction: ActionAllow,
			wantReason: reasonNoMatch,
		},
		{
			name:       "exact does not match a longer name that ends with the pattern",
			rules:      []Rule{rule("r-e", "x.test", MatchExact, ActionNXDomain)},
			qname:      "ax.test",
			wantAction: ActionAllow,
			wantReason: reasonNoMatch,
		},
		{
			name:        "subdomains matches its apex",
			rules:       []Rule{subBlock},
			qname:       "sub.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-sub",
			wantReason:  reasonSubdomains,
			wantMatched: []string{"r-sub"},
		},
		{
			name:        "subdomains matches one label below",
			rules:       []Rule{subBlock},
			qname:       "a.sub.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-sub",
			wantReason:  reasonSubdomains,
			wantMatched: []string{"r-sub"},
		},
		{
			name:        "subdomains matches many labels below",
			rules:       []Rule{subBlock},
			qname:       "a.b.c.sub.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-sub",
			wantReason:  reasonSubdomains,
			wantMatched: []string{"r-sub"},
		},
		{
			// Dot-boundary check: a suffix match without the dot is not a match.
			name:       "subdomains does not match a non-boundary suffix",
			rules:      []Rule{subBlock},
			qname:      "notsub.test",
			wantAction: ActionAllow,
			wantReason: reasonNoMatch,
		},
		{
			name:       "subdomains does not match a prefix",
			rules:      []Rule{subBlock},
			qname:      "sub.test.evil",
			wantAction: ActionAllow,
			wantReason: reasonNoMatch,
		},
		{
			// RFC 4592: a wildcard never matches its own apex.
			name:       "wildcard never matches the apex",
			rules:      []Rule{wildBlock},
			qname:      "wild.test",
			wantAction: ActionAllow,
			wantReason: reasonNoMatch,
		},
		{
			name:        "wildcard matches one label beneath",
			rules:       []Rule{wildBlock},
			qname:       "a.wild.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-wild",
			wantReason:  reasonWildcard,
			wantMatched: []string{"r-wild"},
		},
		{
			name:        "wildcard matches many labels beneath",
			rules:       []Rule{wildBlock},
			qname:       "a.b.wild.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-wild",
			wantReason:  reasonWildcard,
			wantMatched: []string{"r-wild"},
		},
		{
			name:       "wildcard does not match a non-boundary suffix",
			rules:      []Rule{wildBlock},
			qname:      "notwild.test",
			wantAction: ActionAllow,
			wantReason: reasonNoMatch,
		},
		{
			// Key 1 ties at 3 labels for exact and wildcard; key 2 breaks it.
			name: "specificity: exact beats wildcard beats subdomains",
			rules: []Rule{
				rule("r-sub", "zone.test", MatchSubdomains, ActionNXDomain),
				rule("r-wild", "*.zone.test", MatchWildcard, ActionNXDomain),
				rule("r-exact", "a.zone.test", MatchExact, ActionNXDomain),
			},
			qname:       "a.zone.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-exact",
			wantReason:  reasonExact,
			wantMatched: []string{"r-exact", "r-wild", "r-sub"},
		},
		{
			// Allow-overrides-block is not a special pass: it wins on key 1.
			name: "allow on a more specific name beats a broader block",
			rules: []Rule{
				rule("r-block", "example.test", MatchSubdomains, ActionNXDomain),
				rule("r-allow", "ok.example.test", MatchExact, ActionAllow),
			},
			qname:       "ok.example.test",
			wantAction:  ActionAllow,
			wantRule:    "r-allow",
			wantReason:  reasonExact,
			wantMatched: []string{"r-allow", "r-block"},
		},
		{
			// The same rule read the other way: specificity is not "allow wins".
			name: "a more specific block still beats a broader allow",
			rules: []Rule{
				rule("r-allow", "example.test", MatchSubdomains, ActionAllow),
				rule("r-block", "evil.example.test", MatchExact, ActionNXDomain),
			},
			qname:       "evil.example.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-block",
			wantReason:  reasonExact,
			wantMatched: []string{"r-block", "r-allow"},
		},
		{
			name: "key 3: higher priority wins at equal specificity",
			rules: []Rule{
				rule("r-low", "p.test", MatchExact, ActionNoData, prio(5)),
				rule("r-high", "p.test", MatchExact, ActionNXDomain, prio(10)),
			},
			qname:       "p.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-high",
			wantReason:  reasonExact,
			wantMatched: []string{"r-high", "r-low"},
		},
		{
			name: "key 3: a negative priority loses to zero",
			rules: []Rule{
				rule("r-neg", "p.test", MatchExact, ActionNXDomain, prio(-1)),
				rule("r-zero", "p.test", MatchExact, ActionAllow),
			},
			qname:       "p.test",
			wantAction:  ActionAllow,
			wantRule:    "r-zero",
			wantReason:  reasonExact,
			wantMatched: []string{"r-zero", "r-neg"},
		},
		{
			// Key 4: keys 1-3 all tie, so blocking wins - the tie fails closed.
			name: "key 4: block wins a true tie across all three actions",
			rules: []Rule{
				rule("r-allow", "a.test", MatchExact, ActionAllow),
				rule("r-nodata", "a.test", MatchExact, ActionNoData),
				rule("r-nx", "a.test", MatchExact, ActionNXDomain),
			},
			qname:       "a.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-nx",
			wantReason:  reasonExact,
			wantMatched: []string{"r-nx", "r-nodata", "r-allow"},
		},
		{
			name: "key 4: nodata beats allow at a true tie",
			rules: []Rule{
				rule("r-allow", "a.test", MatchExact, ActionAllow),
				rule("r-nodata", "a.test", MatchExact, ActionNoData),
			},
			qname:       "a.test",
			wantAction:  ActionNoData,
			wantRule:    "r-nodata",
			wantReason:  reasonExact,
			wantMatched: []string{"r-nodata", "r-allow"},
		},
		{
			// Key 5: everything ties except the ID, which is ascending lexical.
			name: "key 5: rule ID breaks a total tie",
			rules: []Rule{
				rule("r-bbb", "a.test", MatchExact, ActionNXDomain),
				rule("r-aaa", "a.test", MatchExact, ActionNXDomain),
			},
			qname:       "a.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-aaa",
			wantReason:  reasonExact,
			wantMatched: []string{"r-aaa", "r-bbb"},
		},
		{
			name:       "not_after is exclusive: expired rule is not a candidate",
			rules:      []Rule{rule("r-gone", "gone.test", MatchExact, ActionNXDomain, expires(base))},
			qname:      "gone.test",
			wantAction: ActionAllow,
			wantReason: reasonNoMatch,
		},
		{
			name:        "not_after one second out is still in force",
			rules:       []Rule{rule("r-live", "live.test", MatchExact, ActionNXDomain, expires(base.Add(time.Second)))},
			qname:       "live.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-live",
			wantReason:  reasonExact,
			wantMatched: []string{"r-live"},
		},
		{
			name:        "a zero not_after never expires",
			rules:       []Rule{rule("r-forever", "forever.test", MatchExact, ActionNXDomain)},
			qname:       "forever.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-forever",
			wantReason:  reasonExact,
			wantMatched: []string{"r-forever"},
		},
		{
			name:       "not_before in the future is not a candidate",
			rules:      []Rule{rule("r-future", "future.test", MatchExact, ActionNXDomain, starts(base.Add(time.Hour)))},
			qname:      "future.test",
			wantAction: ActionAllow,
			wantReason: reasonNoMatch,
		},
		{
			name:        "not_before is inclusive",
			rules:       []Rule{rule("r-now", "now.test", MatchExact, ActionNXDomain, starts(base))},
			qname:       "now.test",
			wantAction:  ActionNXDomain,
			wantRule:    "r-now",
			wantReason:  reasonExact,
			wantMatched: []string{"r-now"},
		},
		{
			name:       "no rules at all",
			rules:      nil,
			qname:      "anything.test",
			wantAction: ActionAllow,
			wantReason: reasonNoMatch,
		},
		{
			name:       "qname is compared as given: normalisation is the caller's contract",
			rules:      []Rule{rule("r-exact", "exact.test", MatchExact, ActionNXDomain)},
			qname:      "Exact.Test",
			wantAction: ActionAllow,
			wantReason: reasonNoMatch,
		},
	}
}

func TestEvaluateGolden(t *testing.T) {
	in := MatchInput{QName: "", QType: 1, QClass: 1, Now: base}
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			q := in
			q.QName = tc.qname
			set := mustCompile(t, tc.rules)

			got := Evaluate(set, q)

			if got.Action != tc.wantAction {
				t.Fatalf("action = %s, want %s", got.Action, tc.wantAction)
			}
			if got.RuleID != tc.wantRule {
				t.Fatalf("rule_id = %q, want %q", got.RuleID, tc.wantRule)
			}
			if got.Reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q", got.Reason, tc.wantReason)
			}
			if got.Generation != 7 {
				t.Fatalf("generation = %d, want 7", got.Generation)
			}

			if tc.wantMatched == nil {
				if got.Matched != nil {
					t.Fatalf("matched = %v, want nil", matchedIDs(got.Matched))
				}
				return
			}
			if ids := matchedIDs(got.Matched); !reflect.DeepEqual(ids, tc.wantMatched) {
				t.Fatalf("matched order = %v, want %v", ids, tc.wantMatched)
			}
		})
	}
}

// TestEvaluateIgnoresSliceOrder is the contract's "the evaluator must not rely on
// slice order" requirement, exercised through the only construction path there is:
// the same rules supplied in four orders must compile and evaluate identically.
func TestEvaluateIgnoresSliceOrder(t *testing.T) {
	rules := []Rule{
		rule("r-allow", "a.test", MatchExact, ActionAllow),
		rule("r-nodata", "a.test", MatchExact, ActionNoData),
		rule("r-nx", "a.test", MatchExact, ActionNXDomain),
		rule("r-broader", "test", MatchSubdomains, ActionNXDomain),
	}
	in := MatchInput{QName: "a.test", Now: base}
	want := Evaluate(mustCompile(t, rules), in)

	permutations := [][]int{
		{0, 1, 2, 3},
		{3, 2, 1, 0},
		{2, 0, 3, 1},
		{1, 3, 0, 2},
	}
	for _, p := range permutations {
		permuted := make([]Rule, len(p))
		for i, src := range p {
			permuted[i] = rules[src]
		}
		got := Evaluate(mustCompile(t, permuted), in)
		if got.Action != want.Action || got.RuleID != want.RuleID || got.Reason != want.Reason {
			t.Fatalf("permutation %v: got %s/%s/%s, want %s/%s/%s",
				p, got.Action, got.RuleID, got.Reason, want.Action, want.RuleID, want.Reason)
		}
		if ids, wantIDs := matchedIDs(got.Matched), matchedIDs(want.Matched); !reflect.DeepEqual(ids, wantIDs) {
			t.Fatalf("permutation %v: matched order = %v, want %v", p, ids, wantIDs)
		}
	}
}

// TestEvaluateNilSet covers the cold-start path: before the first snapshot loads
// the engine holds no set and must still answer.
func TestEvaluateNilSet(t *testing.T) {
	got := Evaluate(nil, MatchInput{QName: "example.test", Now: base})
	if got.Action != ActionAllow || got.RuleID != "" || got.Reason != reasonNoMatch || got.Matched != nil {
		t.Fatalf("nil set = %+v, want allow/no_match", got)
	}
}

// TestEvaluateIgnoresQTypeQClassDO pins the contract statement that those three
// inputs do not narrow matching in M1-M6.
func TestEvaluateIgnoresQTypeQClassDO(t *testing.T) {
	set := mustCompile(t, []Rule{rule("r-1", "a.test", MatchExact, ActionNXDomain)})
	for _, in := range []MatchInput{
		{QName: "a.test", QType: 1, QClass: 1, DO: false, Now: base},
		{QName: "a.test", QType: 15, QClass: 1, DO: false, Now: base},
		{QName: "a.test", QType: 1, QClass: 3, DO: true, Now: base},
		{QName: "a.test", QType: 65535, QClass: 255, DO: true, ClientTag: "client-1", Now: base},
	} {
		if got := Evaluate(set, in); got.Action != ActionNXDomain {
			t.Fatalf("qtype=%d qclass=%d do=%v: action = %s, want nxdomain", in.QType, in.QClass, in.DO, got.Action)
		}
	}
}

// TestEvaluateRejectsUncompiledSet pins the v1.0.2 rule that a CompiledSet decoded
// from a SnapshotFile is data, not a live set: it carries no index, and passing it
// to Evaluate is a programming error that fails loudly rather than silently
// reverting to a linear scan (and, worse, to a resolver that still answers).
func TestEvaluateRejectsUncompiledSet(t *testing.T) {
	decoded := &CompiledSet{Generation: 4, Rules: []Rule{rule("r-1", "a.test", MatchExact, ActionNXDomain)}}
	defer func() {
		if recover() == nil {
			t.Fatal("Evaluate on an uncompiled set did not panic")
		}
	}()
	_ = Evaluate(decoded, MatchInput{QName: "a.test", Now: base})
}

func TestLabelCountCountsWildcardStarAsALabel(t *testing.T) {
	cases := map[string]int{
		"":               0,
		"test":           1,
		"example.test":   2,
		"*.example.test": 3,
		"a.b.c.test":     4,
	}
	for pattern, want := range cases {
		if got := labelCount(pattern); got != want {
			t.Errorf("labelCount(%q) = %d, want %d", pattern, got, want)
		}
	}
}

func matchedIDs(rules []Rule) []string {
	if rules == nil {
		return nil
	}
	ids := make([]string, len(rules))
	for i, r := range rules {
		ids[i] = r.ID
	}
	return ids
}
