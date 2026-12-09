package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// activeGroup inserts an active policy whose rules are exactly rules, the way the service
// layer's create-and-approve path leaves one behind.
func (h *compileHarness) activeGroup(t *testing.T, id, name string, rules []policy.Rule) {
	t.Helper()
	body, err := json.Marshal(rules)
	if err != nil {
		t.Fatalf("marshal rules: %v", err)
	}
	now := h.clock.Now()
	if _, err := h.store.CreatePolicy(context.Background(), storage.PolicyRow{
		ID: id, Name: name, Mode: "enforce", Priority: 10, State: "active", Version: 1,
		RulesJSON: string(body), CreatedAt: now, UpdatedAt: now,
		Enforcement: "accepted", CreatedBy: "agent-1",
	}); err != nil {
		t.Fatalf("create policy %s: %v", id, err)
	}
}

// TestRevertRefusesFeedHeldRuleAndPublishCannotResurrect is the guard's second source: a rule a
// feed's stored entries hold is as real as a policy's rule. The revert is refused and names the
// feed; once the feed is unregistered the retry succeeds and the next publish is a no-op, so the
// hint's promise that a publish cannot restore the removed rule is tested, not asserted.
func TestRevertRefusesFeedHeldRuleAndPublishCannotResurrect(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	c := h.compiler()

	target, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("baseline compile: %v", err)
	}
	if target.Rules != 0 {
		t.Fatalf("baseline has %d rules, want none", target.Rules)
	}

	feed := h.syncedFeed(t, "fixture", "0.0.0.0 feed.example.com\n")
	if _, err := c.Compile(ctx); err != nil {
		t.Fatalf("compile with feed: %v", err)
	}

	_, err = c.RevertRuleset(ctx, target.Generation)
	var blocked *RevertBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("revert to a generation without the feed rule = %v, want a refusal", err)
	}
	if len(blocked.Sources) != 1 {
		t.Fatalf("blockers = %+v, want one feed", blocked.Sources)
	}
	b := blocked.Sources[0]
	if b.Kind != BlockerFeed || b.ID != strconv.FormatInt(feed.ID, 10) || b.Name != feed.Name {
		t.Fatalf("blocker = %+v, want feed %d (%s)", b, feed.ID, feed.Name)
	}
	if len(b.Rules) != 1 || b.Rules[0].Pattern != "feed.example.com" {
		t.Fatalf("blocker rules = %+v, want feed.example.com", b.Rules)
	}

	if err := h.store.DeleteFeed(ctx, feed.ID); err != nil {
		t.Fatalf("unregister feed: %v", err)
	}
	if _, err := c.RevertRuleset(ctx, target.Generation); err != nil {
		t.Fatalf("revert after unregistering the feed: %v", err)
	}
	after, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("publish after revert: %v", err)
	}
	if !after.Unchanged {
		t.Fatalf("the publish after the revert moved the generation to %d; the feed rule came back", after.Generation)
	}
	if after.Rules != 0 {
		t.Fatalf("publish after revert carries %d rules, want none", after.Rules)
	}
}

// TestRevertNamesEveryShadowedPolicy proves a refusal can be acted on in one round: two active
// policies contribute the same (pattern, match), so the compile keeps one and shadows the other.
// Revoking only the named winner would make the retry name the loser, so both are named now.
func TestRevertNamesEveryShadowedPolicy(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	c := h.compiler()

	target, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("baseline compile: %v", err)
	}
	rule := policy.Rule{Pattern: "shadow.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual}
	h.activeGroup(t, "pol-first", "first", []policy.Rule{rule})
	h.activeGroup(t, "pol-second", "second", []policy.Rule{rule})
	published, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("compile with both policies: %v", err)
	}
	if published.Rules != 1 {
		t.Fatalf("published %d rules, want the pair collapsed to one", published.Rules)
	}

	_, err = c.RevertRuleset(ctx, target.Generation)
	var blocked *RevertBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("revert = %v, want a refusal", err)
	}
	if len(blocked.Sources) != 2 {
		t.Fatalf("blockers = %+v, want both policies named at once", blocked.Sources)
	}
	got := map[string]bool{}
	for _, b := range blocked.Sources {
		got[b.ID] = true
	}
	if !got["pol-first"] || !got["pol-second"] {
		t.Fatalf("blockers = %+v, want pol-first and pol-second", blocked.Sources)
	}
}

// TestRevertRefusesRuleWhoseScopeChanged is the identity hole: the target carries the same
// pattern, match and action the candidate compiles, but the candidate scopes it to a client tag.
// That is a different rule, and a publish would apply it, so the revert must be refused.
func TestRevertRefusesRuleWhoseScopeChanged(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	c := h.compiler("kids")

	rule := policy.Rule{Pattern: "scope.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual}
	h.activeGroup(t, "pol-scope", "scope-filter", []policy.Rule{rule})
	target, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("baseline compile: %v", err)
	}

	row, err := h.store.GetPolicy(ctx, "pol-scope")
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	scoped := rule
	scoped.Clients = []string{"kids"}
	body, err := json.Marshal([]policy.Rule{scoped})
	if err != nil {
		t.Fatalf("marshal scoped rule: %v", err)
	}
	row.RulesJSON = string(body)
	row.Version++
	if _, err := h.store.UpdatePolicy(ctx, row); err != nil {
		t.Fatalf("scope the policy: %v", err)
	}
	published, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("compile scoped rule: %v", err)
	}
	if published.Rules != 1 || published.ContentHash == target.ContentHash {
		t.Fatalf("scoped publish did not change the set: %+v", published)
	}

	_, err = c.RevertRuleset(ctx, target.Generation)
	var blocked *RevertBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("revert to the unscoped generation = %v, want a refusal", err)
	}
	if len(blocked.Sources) != 1 || len(blocked.Sources[0].Rules) != 1 {
		t.Fatalf("blockers = %+v, want one policy with one rule", blocked.Sources)
	}
	if clients := blocked.Sources[0].Rules[0].Clients; len(clients) != 1 || clients[0] != "kids" {
		t.Fatalf("blocker rule clients = %v, want [kids]", clients)
	}
}

// TestRevertAcceptedWhenShadowedPolicyCannotSurviveCompile is the measured counterexample the
// per-source guard got wrong: a second policy holds a rule for a (pattern, match) an earlier
// policy already wins, so the compile drops that row and a publish cannot re-apply it. The
// target generation therefore carries the compiled set exactly — a publish after the rollback
// returns unchanged — and the rollback must be accepted. Judging the stored row on its own
// refused it and told the operator to delete a policy that cannot affect the outcome.
func TestRevertAcceptedWhenShadowedPolicyCannotSurviveCompile(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	c := h.compiler()

	// Active policies are read in name order and the compile keeps the first source for a
	// contested (pattern, match), so the winner is the one whose name sorts first.
	winner := policy.Rule{
		Pattern: "shadowed.example.com", Match: policy.MatchSubdomains,
		Action: policy.ActionNXDomain, Source: policy.SourceManual, Priority: 7,
	}
	h.activeGroup(t, "pol-winner", "alpha-winner", []policy.Rule{winner})
	target, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("baseline compile: %v", err)
	}
	if target.Rules != 1 {
		t.Fatalf("baseline has %d rules, want one", target.Rules)
	}

	// The same (pattern, match) from a later policy, at the policy row's priority. The compile
	// keeps the winner's rule, so this row never reaches a generation.
	shadowed := winner
	shadowed.Priority = 0
	h.activeGroup(t, "pol-shadowed", "zulu-shadowed", []policy.Rule{shadowed})

	pub, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("compile with the shadowed policy: %v", err)
	}
	if !pub.Unchanged || pub.ContentHash != target.ContentHash {
		t.Fatalf("a publish would change the set (%+v); the fixture does not show a rollback a publish cannot undo", pub)
	}

	if _, err := c.RevertRuleset(ctx, target.Generation); err != nil {
		t.Fatalf("revert refused over a policy the compile shadows: %v", err)
	}

	// And the rollback holds: the ordinary publish after it still compiles the target's content,
	// so the shadowed policy's row cannot come back by itself.
	after, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("publish after the revert: %v", err)
	}
	if !after.Unchanged || after.ContentHash != target.ContentHash {
		t.Fatalf("publish after the revert moved the content to %+v", after)
	}
}

// TestRevertRefusesCategoryOnlyDifferenceAndPrintsIt is the guard whose message did not carry
// its evidence: category is part of a rule's canonical encoding, so a category-only difference is
// a real difference and the revert must refuse. The refusal must also show the difference: a
// printed rule that is byte-identical to the rule the operator is looking at leaves no visible
// reason for the refusal.
func TestRevertRefusesCategoryOnlyDifferenceAndPrintsIt(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	c := h.compiler()

	rule := policy.Rule{Pattern: "cat.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain,
		Source: policy.SourceManual, Priority: 10, Category: "ads"}
	h.activeGroup(t, "pol-cat", "category-filter", []policy.Rule{rule})
	target, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("baseline compile: %v", err)
	}

	row, err := h.store.GetPolicy(ctx, "pol-cat")
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	recategorised := rule
	recategorised.Category = "malware"
	body, err := json.Marshal([]policy.Rule{recategorised})
	if err != nil {
		t.Fatalf("marshal recategorised rule: %v", err)
	}
	row.RulesJSON = string(body)
	row.Version++
	if _, err := h.store.UpdatePolicy(ctx, row); err != nil {
		t.Fatalf("recategorise the policy: %v", err)
	}
	published, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("compile recategorised rule: %v", err)
	}
	if published.ContentHash == target.ContentHash {
		t.Fatal("a category change did not change the compiled content; the fixture proves nothing")
	}

	_, err = c.RevertRuleset(ctx, target.Generation)
	var blocked *RevertBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("revert to the generation with the other category = %v, want a refusal", err)
	}
	if len(blocked.Sources) != 1 || len(blocked.Sources[0].Rules) != 1 {
		t.Fatalf("blockers = %+v, want one policy with one rule", blocked.Sources)
	}

	// The operator's view: the rule the target generation holds, and the rule the refusal
	// printed. Both sides go through the refusal's own projection, so the comparison is over the
	// fields a refusal reports; they must differ, and in exactly one field: category.
	targetRules, err := c.RulesAt(ctx, target.Generation)
	if err != nil {
		t.Fatalf("read the target's rules: %v", err)
	}
	if len(targetRules) != 1 {
		t.Fatalf("target carries %d rules, want one", len(targetRules))
	}
	if got := targetRules[0].Category; got != "ads" {
		t.Fatalf("target category = %q, want ads", got)
	}
	theirs := behaviourJSON(t, policy.BlockedRuleOf(targetRules[0]))
	printedBlock := blocked.Sources[0].Rules[0]
	printed := behaviourJSON(t, printedBlock)
	if got := printed["category"]; got != "malware" {
		rawPrinted, _ := json.Marshal(printedBlock)
		t.Fatalf("printed rule %s names no category change; the refusal gives no visible reason", rawPrinted)
	}
	var differ []string
	// Values include lists, so they are compared by their canonical JSON spelling rather than
	// with ==, which panics on a slice and would hide the very field this test is about.
	for key, value := range printed {
		if theirsValue, ok := theirs[key]; !ok || canonJSON(t, theirsValue) != canonJSON(t, value) {
			differ = append(differ, fmt.Sprintf("%s: %s -> %s", key, canonJSON(t, theirsValue), canonJSON(t, value)))
		}
	}
	for key, value := range theirs {
		if _, ok := printed[key]; !ok {
			differ = append(differ, fmt.Sprintf("%s: %s -> (absent)", key, canonJSON(t, value)))
		}
	}
	sort.Strings(differ)
	if len(differ) != 1 || !strings.HasPrefix(differ[0], "category:") {
		rawPrinted, _ := json.Marshal(printedBlock)
		rawTheirs, _ := json.Marshal(targetRules[0])
		t.Fatalf("printed rule %s differs from the target's rule %s in %v, want exactly the category",
			rawPrinted, rawTheirs, differ)
	}
}

// canonJSON renders one decoded JSON value canonically, so two values compare by content even
// when one is a list.
func canonJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal value: %v", err)
	}
	return string(raw)
}

// behaviourJSON is a rule's reported fields as a map, keyed the way the wire names them, so a
// printed refusal and the rule it refused over can be compared field by field. Provenance is
// dropped: it names where a rule came from, not what it does, and a refusal never prints it.
func behaviourJSON(t *testing.T, rule any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(rule)
	if err != nil {
		t.Fatalf("marshal rule: %v", err)
	}
	var all map[string]any
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatalf("decode rule: %v", err)
	}
	out := map[string]any{}
	for _, key := range []string{"pattern", "match", "action", "category", "clients", "priority", "not_before", "not_after"} {
		if v, ok := all[key]; ok {
			out[key] = v
		}
	}
	return out
}

// TestRuleContentKeyCoversBehaviourFields pins the identity a refusal compares by. Each variant
// changes something the compiled rule does; a key that shrank back to pattern, match and action
// would report every variant as the base rule and let the revert through. The same walk checks the
// other direction: a variant the refusal compares must also be a variant the refusal prints, or
// the guard refuses for a reason its own message withholds.
func TestRuleContentKeyCoversBehaviourFields(t *testing.T) {
	base := policy.Rule{
		Pattern: "x.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain,
		Source: policy.SourceManual, Category: "ads", Priority: 10,
		NotBefore: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		NotAfter:  time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC),
	}
	key := ruleContentKey(base)
	variants := map[string]policy.Rule{
		"pattern":   func() policy.Rule { r := base; r.Pattern = "y.example.com"; return r }(),
		"match":     func() policy.Rule { r := base; r.Match = policy.MatchExact; return r }(),
		"action":    func() policy.Rule { r := base; r.Action = policy.ActionAllow; return r }(),
		"category":  func() policy.Rule { r := base; r.Category = "malware"; return r }(),
		"priority":  func() policy.Rule { r := base; r.Priority = 11; return r }(),
		"clients":   func() policy.Rule { r := base; r.Clients = []string{"kids"}; return r }(),
		"notbefore": func() policy.Rule { r := base; r.NotBefore = base.NotBefore.Add(time.Second); return r }(),
		"notafter":  func() policy.Rule { r := base; r.NotAfter = base.NotAfter.Add(time.Second); return r }(),
	}
	for name, variant := range variants {
		if ruleContentKey(variant) == key {
			t.Errorf("%s does not change the rule identity: %q", name, key)
		}
		// The other half: what is compared must be printed. A field that refuses a revert
		// without appearing in the printed rule is a refusal with no visible reason.
		if policy.BlockedRuleOf(variant).BehaviourKey() == policy.BlockedRuleOf(base).BehaviourKey() {
			t.Errorf("%s decides the refusal but the printed rule cannot show it", name)
		}
	}
	reordered := base
	reordered.Clients = []string{"kids", "office"}
	sameSet := base
	sameSet.Clients = []string{"office", "kids"}
	if ruleContentKey(reordered) != ruleContentKey(sameSet) {
		t.Error("client order changed the identity, but the same tag set scopes the same clients")
	}
}
