package ingest

// Monitor mode exists to observe without enforcing. These tests hold the compiler to that
// promise at the seam that matters: a monitor policy's rules never reach the rule table, so
// they cannot block a name, cannot win a (pattern, match) contest against an enforce policy
// or a feed entry, and cannot stand in the way of a rollback to a generation that never
// carried them. Before the fix, ruleGroups read every active policy's rules without reading
// mode, so a monitor policy enforced exactly like an enforce one.

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// monitorGroup stores an ACTIVE permanent monitor-mode policy carrying rules. Mode is the
// only difference from activeGroup: the row is otherwise a normal, well-formed policy the
// compiler accepts.
func (h *compileHarness) monitorGroup(t *testing.T, id, name string, rules []policy.Rule) {
	t.Helper()
	body, err := json.Marshal(rules)
	if err != nil {
		t.Fatalf("marshal rules: %v", err)
	}
	now := h.clock.Now()
	if _, err := h.store.CreatePolicy(context.Background(), storage.PolicyRow{
		ID: id, Name: name, Mode: "monitor", Priority: 10, State: "active", Version: 1,
		RulesJSON: string(body), CreatedAt: now, UpdatedAt: now,
		Enforcement: "accepted", CreatedBy: "agent-1",
	}); err != nil {
		t.Fatalf("create policy %s: %v", id, err)
	}
}

// tempMonitorGroup stores an ACTIVE temporary monitor-mode policy: the same row as
// monitorGroup with an expiry, the shape policies.create builds for a monitor policy with a
// ttl.
func (h *compileHarness) tempMonitorGroup(t *testing.T, id, name string, rules []policy.Rule, expires time.Time) {
	t.Helper()
	body, err := json.Marshal(rules)
	if err != nil {
		t.Fatalf("marshal rules: %v", err)
	}
	now := h.clock.Now()
	if _, err := h.store.CreatePolicy(context.Background(), storage.PolicyRow{
		ID: id, Name: name, Mode: "monitor", Priority: 10, State: "active", Version: 1,
		RulesJSON: string(body), CreatedAt: now, UpdatedAt: now,
		ExpiresAt: &expires, Enforcement: "accepted", CreatedBy: "agent-1",
	}); err != nil {
		t.Fatalf("create policy %s: %v", id, err)
	}
}

// askName loads the published generation the way the resolver does and evaluates one name.
func askName(t *testing.T, dir, name string) policy.Evaluation {
	t.Helper()
	loader, err := dns.NewLoader(dir, 8, 256<<20, compilerSemver)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	loader.PollOnce(context.Background())
	set := loader.Current()
	if set == nil {
		t.Fatal("no snapshot loaded")
	}
	return policy.Evaluate(set, policy.MatchInput{QName: name, QType: 1, QClass: 1})
}

// TestMonitorPoliciesContributeNoRules is the answer-level half of the fix: a permanent and
// a temporary monitor policy are both stored active, and the resolver that loads the
// published generation must answer allow for their patterns while the enforce policy beside
// them still blocks its own. Before the fix both monitor policies compiled into the rule
// table and blocked like enforce ones.
func TestMonitorPoliciesContributeNoRules(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	c := h.compiler()

	h.monitorGroup(t, "pol-watch", "watched", []policy.Rule{{
		Pattern: "mon.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}})
	expires := h.clock.Now().Add(time.Hour)
	h.tempMonitorGroup(t, "pol-temp-watch", "temp watched", []policy.Rule{{
		Pattern: "tempmon.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}}, expires)
	h.activeGroup(t, "pol-enforce", "enforced", []policy.Rule{{
		Pattern: "enf.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}})

	published, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if published.Rules != 1 {
		t.Fatalf("published %d rules, want 1 (the enforce policy's): a monitor policy, permanent or temporary, must contribute no rules",
			published.Rules)
	}
	for _, name := range []string{"mon.example.com", "tempmon.example.com"} {
		if d := askName(t, h.dir, name); d.Action != policy.ActionAllow {
			t.Fatalf("%s answers %s, want allow: a monitor policy never blocks", name, d.Action)
		}
	}
	if d := askName(t, h.dir, "enf.example.com"); d.Action != policy.ActionNXDomain {
		t.Fatalf("enf.example.com answers %s, want nxdomain: excluding monitor policies must not weaken enforcement", d.Action)
	}
}

// TestMonitorRulesNeverContestEnforceOrFeedRules holds the shadowing half. The compiler keeps
// one rule per (pattern, match) and reads policies in name order before feeds, so before the
// fix a monitor policy named early could win the contest and decide what the data plane
// serves - including neutralising an enforce block with an allow rule, or a feed's entry.
// After the fix a monitor rule never enters the contest, so the enforce policy's rule and the
// feed's entry keep their own actions.
func TestMonitorRulesNeverContestEnforceOrFeedRules(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	c := h.compiler()

	// Both monitor policies sort before the names they contest with, so today they are the
	// writers that win the (pattern, match) pair.
	h.monitorGroup(t, "pol-a-allow", "aaa allow watcher", []policy.Rule{{
		Pattern: "contested.example.com", Match: policy.MatchSubdomains, Action: policy.ActionAllow, Source: policy.SourceManual,
	}})
	h.activeGroup(t, "pol-z-enforce", "zzz enforced", []policy.Rule{{
		Pattern: "contested.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}})
	h.syncedFeed(t, "fixture", "0.0.0.0 feed.example.com\n")
	h.monitorGroup(t, "pol-a-feed", "aaa feed watcher", []policy.Rule{{
		Pattern: "feed.example.com", Match: policy.MatchSubdomains, Action: policy.ActionAllow, Source: policy.SourceManual,
	}})

	published, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if published.Rules != 2 {
		t.Fatalf("published %d rules, want 2 (the enforce policy's and the feed's)", published.Rules)
	}
	if d := askName(t, h.dir, "contested.example.com"); d.Action != policy.ActionNXDomain {
		t.Fatalf("contested.example.com answers %s, want the enforce policy's nxdomain: a monitor allow rule must not neutralise an enforce block", d.Action)
	}
	if d := askName(t, h.dir, "feed.example.com"); d.Action != policy.ActionNXDomain {
		t.Fatalf("feed.example.com answers %s, want the feed's nxdomain: a monitor allow rule must not neutralise a feed entry", d.Action)
	}
}

// TestRevertGuardIgnoresMonitorPolicies holds the rollback half. The revert guard refuses a
// rollback while a policy still contributes a rule the target generation lacks, so before the
// fix a monitor policy's rules - compiled as though they were enforced - pinned the live set
// and blocked the rollback. After the fix the guard sees no monitor rules, and the revert to
// the earlier generation succeeds.
func TestRevertGuardIgnoresMonitorPolicies(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	c := h.compiler()

	target, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("baseline compile: %v", err)
	}
	h.monitorGroup(t, "pol-watch", "watched", []policy.Rule{{
		Pattern: "gone.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual,
	}})
	if _, err := c.Compile(ctx); err != nil {
		t.Fatalf("compile with monitor policy: %v", err)
	}

	if _, err := c.RevertRuleset(ctx, target.Generation); err != nil {
		t.Fatalf("revert to generation %d = %v, want success: a monitor policy holds no rules the target generation lacks", target.Generation, err)
	}
	after, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("publish after revert: %v", err)
	}
	if after.Rules != 0 {
		t.Fatalf("rules after revert = %d, want none", after.Rules)
	}
}
