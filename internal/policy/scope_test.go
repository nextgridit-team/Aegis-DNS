package policy

import (
	"errors"
	"strings"
	"testing"
)

// scoped builds a subdomain NXDOMAIN rule optionally scoped to tags.
func scoped(id, pattern string, tags ...string) Rule {
	return Rule{
		ID:      id,
		Pattern: pattern,
		Match:   MatchSubdomains,
		Action:  ActionNXDomain,
		Source:  SourceManual,
		Clients: tags,
	}
}

func compileScoped(t *testing.T, tags []string, rules ...Rule) *CompiledSet {
	t.Helper()
	set, err := Compile(CompileSpec{Generation: 1, Compiler: "0.1.0", Rules: rules, Tags: tags})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return set
}

// TestScopedRulesFireOnlyForTheirTag is M1.5 criterion 2: an empty Clients means every
// client, and a scoped rule fires only for a question whose tag it names.
//
// Every row would fail if Evaluate used one index for all tags: the guest rows are the
// ones that catch a scoped rule leaking into another tag's view.
func TestScopedRulesFireOnlyForTheirTag(t *testing.T) {
	set := compileScoped(t, []string{"staff", "guest"},
		scoped("block-everyone", "everyone.test"),
		scoped("block-staff", "staffonly.test", "staff"),
		scoped("block-guest", "guestonly.test", "guest"),
	)

	cases := []struct {
		tag     string
		qname   string
		want    Action
		wantID  string
		comment string
	}{
		{"", "everyone.test", ActionNXDomain, "block-everyone", "unscoped rule applies to an unbound source"},
		{"staff", "everyone.test", ActionNXDomain, "block-everyone", "unscoped rule applies to staff"},
		{"guest", "everyone.test", ActionNXDomain, "block-everyone", "unscoped rule applies to guest"},
		{"staff", "staffonly.test", ActionNXDomain, "block-staff", "staff's own rule fires for staff"},
		{"guest", "staffonly.test", ActionAllow, "", "staff's rule must not fire for guest"},
		{"", "staffonly.test", ActionAllow, "", "staff's rule must not fire for an unbound source"},
		{"guest", "guestonly.test", ActionNXDomain, "block-guest", "guest's own rule fires for guest"},
		{"staff", "guestonly.test", ActionAllow, "", "guest's rule must not fire for staff"},
		{"vip", "staffonly.test", ActionAllow, "", "a tag the set was not compiled for gets unscoped rules only"},
		{"vip", "everyone.test", ActionNXDomain, "block-everyone", "…and those still apply"},
	}

	for _, tc := range cases {
		got := Evaluate(set, MatchInput{QName: tc.qname, ClientTag: tc.tag, Now: base})
		if got.Action != tc.want {
			t.Errorf("tag %q qname %q: action = %s, want %s (%s)", tc.tag, tc.qname, got.Action, tc.want, tc.comment)
		}
		if tc.wantID != "" && got.RuleID != tc.wantID {
			t.Errorf("tag %q qname %q: rule = %q, want %q", tc.tag, tc.qname, got.RuleID, tc.wantID)
		}
		if tc.wantID == "" && got.RuleID != "" {
			t.Errorf("tag %q qname %q: rule = %q, want no match (%s)", tc.tag, tc.qname, got.RuleID, tc.comment)
		}
	}
}

// TestCompileBuildsEveryTagIndexInOneCall is M1.5 criterion 4's shape: the base index
// holds the unscoped rules, and there is an index for EVERY tag the compile was given —
// including a tag no rule names, which is exactly the entry a lazily built index would
// be missing.
func TestCompileBuildsEveryTagIndexInOneCall(t *testing.T) {
	set := compileScoped(t, []string{"staff", "guest", "vip"},
		scoped("block-everyone", "everyone.test"),
		scoped("block-staff", "staffonly.test", "staff"),
	)

	if set.index == nil {
		t.Fatal("base index is nil after Compile")
	}
	for _, tag := range []string{"staff", "guest", "vip"} {
		if set.tagIndexes[tag] == nil {
			t.Fatalf("no index was built for tag %q: Compile must build one per tag in one call, "+
				"or a rule can be live for one tag and absent for another within a generation", tag)
		}
	}
	// A tag with no scoped rules still gets an index over the unscoped rules, and it
	// must answer exactly like the base index.
	vip := Evaluate(set, MatchInput{QName: "everyone.test", ClientTag: "vip", Now: base})
	none := Evaluate(set, MatchInput{QName: "everyone.test", ClientTag: "", Now: base})
	if vip.Action != none.Action || vip.RuleID != none.RuleID {
		t.Fatalf("tag without scoped rules decided %s/%q, want the unscoped verdict %s/%q",
			vip.Action, vip.RuleID, none.Action, none.RuleID)
	}
	// The scope is per index, not per rule: the base index must not contain the
	// scoped rule at all, which is what stops an unbound source seeing it.
	if _, visible := set.index.buckets["staffonly.test"]; visible {
		t.Fatal("a rule scoped to staff is registered in the unscoped index")
	}
	if _, visible := set.tagIndexes["guest"].buckets["staffonly.test"]; visible {
		t.Fatal("a rule scoped to staff is registered in guest's index")
	}
}

// TestScopedRuleMustNameAProducedTag is M1.5 criterion 2's refusal (D38(c)) and its
// injected failing mode: the same rule set is accepted the moment the tag universe
// contains the tag, so the refusal is attributable to the tag check and nothing else.
func TestScopedRuleMustNameAProducedTag(t *testing.T) {
	rules := []Rule{scoped("block-typo", "gambling.test", "gests")} // "gests": a typo for "guests"

	_, err := Compile(CompileSpec{Generation: 1, Compiler: "0.1.0", Rules: rules, Tags: []string{"staff", "guest"}})
	if err == nil {
		t.Fatal("a rule scoped to a tag no binding produces was accepted")
	}
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error %T is not a *policy.ValueError: %v", err, err)
	}
	if ve.Field != "rules[0].clients" {
		t.Errorf("Field = %q, want rules[0].clients", ve.Field)
	}
	if !strings.Contains(ve.Value, "gests") {
		t.Errorf("Value = %q, want the offending tag", ve.Value)
	}

	// The failing mode the criterion asks for: relax the check (here by putting the
	// tag in the universe, as a "warning" compile would) and the same rules compile.
	// What that buys is visible in the second half of this test: a rule that fires for
	// nobody, while reading exactly like a working one.
	relaxed := compileScoped(t, []string{"staff", "guest", "gests"}, rules...)
	for _, tag := range []string{"", "staff", "guest"} {
		if got := Evaluate(relaxed, MatchInput{QName: "gambling.test", ClientTag: tag, Now: base}); got.Action != ActionAllow {
			t.Fatalf("tag %q: the accepted dead rule decided %s, want allow (no source carries \"gests\")", tag, got.Action)
		}
	}

	// An empty tag is refused as well: it names no client and can never be resolved.
	if _, err := Compile(CompileSpec{Generation: 1, Compiler: "0.1.0",
		Rules: []Rule{scoped("empty-tag", "x.test", "")}, Tags: []string{"staff"}}); err == nil {
		t.Fatal("a rule with an empty client tag was accepted")
	}
}

// TestUnscopedRulesOnlyWithoutABinding is the D41 half of the scope contract: with no
// tags compiled at all, every question is answered from the unscoped index and a
// scoped rule cannot even be expressed (Compile refuses it).
func TestUnscopedRulesOnlyWithoutABinding(t *testing.T) {
	set := compileScoped(t, nil, scoped("block-everyone", "everyone.test"))
	if got := Evaluate(set, MatchInput{QName: "everyone.test", Now: base}); got.Action != ActionNXDomain {
		t.Fatalf("unscoped rule decided %s with no bindings configured, want nxdomain", got.Action)
	}
	if len(set.tagIndexes) != 0 {
		t.Fatalf("built %d tag indexes with no tags configured, want 0", len(set.tagIndexes))
	}
}

// TestScopedRulesSortUnderTheSameOrder keeps the total order independent of scope: a
// scoped rule and an unscoped rule on the same pattern must rank by the five keys, so
// the index change cannot have altered evaluation semantics.
func TestScopedRulesSortUnderTheSameOrder(t *testing.T) {
	set := compileScoped(t, []string{"staff"},
		Rule{ID: "allow-wide", Pattern: "shop.test", Match: MatchSubdomains, Action: ActionAllow, Source: SourceManual},
		Rule{ID: "block-scoped", Pattern: "shop.test", Match: MatchSubdomains, Action: ActionNXDomain, Source: SourceManual, Clients: []string{"staff"}},
	)
	// Same pattern, same match type, same priority: key 4 (action rank) decides, and a
	// scoped rule is not exempt from it.
	if got := Evaluate(set, MatchInput{QName: "shop.test", ClientTag: "staff", Now: base}); got.RuleID != "block-scoped" {
		t.Fatalf("staff winner = %q, want block-scoped (fail closed on the action rank)", got.RuleID)
	}
	if got := Evaluate(set, MatchInput{QName: "shop.test", ClientTag: "guest", Now: base}); got.RuleID != "allow-wide" {
		t.Fatalf("guest winner = %q, want allow-wide", got.RuleID)
	}
}
