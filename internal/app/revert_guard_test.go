package app_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// TestRevertRefusedWhenActivePolicyWouldReapply is the fail-loud guard on a ruleset revert: a
// rollback whose target lacks a rule an active policy still compiles is refused, the refusal
// names that policy and the rule it would restore, the generation does not move, and the
// attempt is in the audit chain as a denial.
func TestRevertRefusedWhenActivePolicyWouldReapply(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/publish/revert")

	_ = h.activePolicy(t, specFor("baseline", "old.example.com"))
	g1, err := h.compiler.LatestGeneration(context.Background())
	if err != nil || g1.Generation == 0 {
		t.Fatalf("baseline generation: %+v err=%v", g1, err)
	}

	added := h.activePolicy(t, specFor("added-block", "new.example.com"))
	g2, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after second policy: %v", err)
	}
	if g2.Generation <= g1.Generation || g2.Rules != 2 {
		t.Fatalf("second policy did not publish: %+v", g2)
	}

	_, err = h.services.Policies.RevertRuleset(ctx, g1.Generation)
	if code := app.CodeOf(err); code != app.CodeRevertBlockedByPolicy {
		t.Fatalf("revert code = %q (%v), want %q", code, err, app.CodeRevertBlockedByPolicy)
	}
	var ae *app.Error
	if !errors.As(err, &ae) {
		t.Fatalf("refusal is not an app.Error: %T", err)
	}
	if len(ae.Blockers) != 1 || ae.Blockers[0].ID != added.ID || ae.Blockers[0].Kind != "policy" || ae.Blockers[0].Name != "added-block" {
		t.Fatalf("blockers = %+v, want policy %s (added-block)", ae.Blockers, added.ID)
	}
	if len(ae.Blockers[0].Rules) != 1 || ae.Blockers[0].Rules[0].Pattern != "new.example.com" {
		t.Fatalf("blocker rules = %+v, want new.example.com", ae.Blockers[0].Rules)
	}

	after, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after refused revert: %v", err)
	}
	if after.Generation != g2.Generation || after.ContentHash != g2.ContentHash {
		t.Fatalf("a refused revert moved the generation: %d/%s -> %d/%s",
			g2.Generation, g2.ContentHash, after.Generation, after.ContentHash)
	}

	page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{Action: "generation.revert"})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	denied := false
	for _, e := range page.Entries {
		if e.Outcome == audit.OutcomeDenied && e.ObjectType == "generation" && e.ObjectID == strconv.FormatUint(g1.Generation, 10) {
			denied = true
		}
	}
	if !denied {
		t.Fatalf("refused revert has no denied audit row: %+v", page.Entries)
	}
}

// TestRevertSucceedsAfterBlockingPolicyRevoked is the two-step remedy and the guard's control:
// once the named policy is revoked the same revert succeeds, and a revert whose content the
// remaining policies agree with is never refused.
func TestRevertSucceedsAfterBlockingPolicyRevoked(t *testing.T) {
	h := newHarness(t)
	admin := h.ctx(h.admin, "POST /api/v1/policies")

	_ = h.activePolicy(t, specFor("baseline", "old.example.com"))
	g1, err := h.compiler.LatestGeneration(context.Background())
	if err != nil || g1.Generation == 0 {
		t.Fatalf("baseline generation: %+v err=%v", g1, err)
	}
	added := h.activePolicy(t, specFor("added-block", "new.example.com"))

	if _, err := h.services.Policies.RevertRuleset(h.ctx(h.admin, "POST /api/v1/publish/revert"), g1.Generation); app.CodeOf(err) != app.CodeRevertBlockedByPolicy {
		t.Fatalf("revert before revoke = %v, want %s", err, app.CodeRevertBlockedByPolicy)
	}

	if err := h.services.Policies.DeletePolicy(admin, added.ID); err != nil {
		t.Fatalf("revoke blocking policy: %v", err)
	}

	report, err := h.services.Policies.RevertRuleset(h.ctx(h.admin, "POST /api/v1/publish/revert"), g1.Generation)
	if err != nil {
		t.Fatalf("revert after revoke: %v", err)
	}
	if report.RulesRestored != g1.Rules {
		t.Fatalf("rules_restored = %d, want %d", report.RulesRestored, g1.Rules)
	}
	if report.ToGeneration <= report.FromGeneration {
		t.Fatalf("revert did not publish forward: %d -> %d", report.FromGeneration, report.ToGeneration)
	}
}

// TestPublishAfterRevertDoesNotResurrectRules is the point of the change, proved on the wire:
// after the blocking policy is revoked and the revert succeeds, an ordinary publish leaves the
// removed rule out, and the previously blocked name is answered by the upstream over UDP and
// TCP rather than synthesized NXDOMAIN.
func TestPublishAfterRevertDoesNotResurrectRules(t *testing.T) {
	h := newHarness(t)
	admin := h.ctx(h.admin, "POST /api/v1/policies")

	_ = h.activePolicy(t, specFor("baseline", "old.example.com"))
	g1, err := h.compiler.LatestGeneration(context.Background())
	if err != nil || g1.Generation == 0 {
		t.Fatalf("baseline generation: %+v err=%v", g1, err)
	}
	added := h.activePolicy(t, specFor("added-block", "new.example.com"))
	g2, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after second policy: %v", err)
	}

	loader, err := dns.NewLoader(h.dir, 8, 1<<20, "0.1.0")
	if err != nil {
		t.Fatalf("loader: %v", err)
	}
	loader.PollOnce(context.Background())
	upstream := &staticAnswers{}
	_, addr := startAnsweringServer(t, loader, upstream)

	// Before the rollback the second policy is in force: the name is NXDOMAIN, so the later
	// answer is evidence the rule left the served set rather than never having been there.
	if rcode, answers := query(t, addr, "new.example.com."); rcode != mdns.RcodeNameError || answers != 0 {
		t.Fatalf("while policy active: rcode=%d answers=%d, want NXDOMAIN with no answer", rcode, answers)
	}

	if _, err := h.services.Policies.RevertRuleset(h.ctx(h.admin, "POST /api/v1/publish/revert"), g1.Generation); app.CodeOf(err) != app.CodeRevertBlockedByPolicy {
		t.Fatalf("revert before revoke = %v, want %s", err, app.CodeRevertBlockedByPolicy)
	}
	if err := h.services.Policies.DeletePolicy(admin, added.ID); err != nil {
		t.Fatalf("revoke blocking policy: %v", err)
	}
	if _, err := h.services.Policies.RevertRuleset(h.ctx(h.admin, "POST /api/v1/publish/revert"), g1.Generation); err != nil {
		t.Fatalf("revert after revoke: %v", err)
	}

	// The ordinary publish that used to silently undo the rollback. With the policy revoked it
	// compiles the baseline again, so it is a no-op and the generation does not move.
	pub, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish"))
	if err != nil {
		t.Fatalf("publish after revert: %v", err)
	}
	if !pub.Unchanged {
		t.Fatalf("publish after revert restated content: generation moved to %d", pub.Generation)
	}
	served, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("served generation: %v", err)
	}
	if served.Rules != g1.Rules || served.ContentHash != g1.ContentHash {
		t.Fatalf("served content = %d rules / %s, want the restored %d / %s",
			served.Rules, served.ContentHash, g1.Rules, g1.ContentHash)
	}
	_ = g2

	// Reload the data plane from the snapshot directory and ask the wire, not the rule count.
	loader.PollOnce(context.Background())
	if cur := loader.Current(); cur == nil || cur.Generation != served.Generation {
		t.Fatalf("loader serves generation %+v, want %d", cur, served.Generation)
	}
	for _, network := range []string{"udp", "tcp"} {
		rcode, answers := queryProto(t, network, addr, "new.example.com.")
		if rcode != mdns.RcodeSuccess || answers != 1 {
			t.Fatalf("%s after revert+publish: rcode=%d answers=%d, want the upstream answer", network, rcode, answers)
		}
	}
}

// staticAnswers is an Exchanger that answers every allowed query with a fixed A record, standing
// in for the upstream so a name that left the block set is visibly resolved rather than blocked.
type staticAnswers struct{}

func (s *staticAnswers) Exchange(_ context.Context, req *mdns.Msg, _ dns.Protocol, _ string) (*mdns.Msg, string, error) {
	m := new(mdns.Msg)
	m.SetReply(req)
	if len(req.Question) == 1 {
		rr, err := mdns.NewRR(req.Question[0].Name + " 60 IN A 93.184.216.34")
		if err != nil {
			return nil, "", err
		}
		m.Answer = append(m.Answer, rr)
	}
	return m, "127.0.0.1:53", nil
}

func startAnsweringServer(t *testing.T, loader *dns.Loader, ex dns.Exchanger) (*dns.Server, string) {
	t.Helper()
	srv, err := dns.NewServer(dns.ServerOptions{
		Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 64,
	}, func() *policy.CompiledSet { return loader.Current() }, ex, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, addrs[0].String()
}

func query(t *testing.T, addr, name string) (int, int) {
	t.Helper()
	return queryProto(t, "udp", addr, name)
}

func queryProto(t *testing.T, network, addr, name string) (int, int) {
	t.Helper()
	c := &mdns.Client{Net: network, Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion(name, mdns.TypeA)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("%s exchange %s: %v", network, name, err)
	}
	return resp.Rcode, len(resp.Answer)
}
