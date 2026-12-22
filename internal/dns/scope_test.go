package dns

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// compileTagged compiles rules against a tag universe, the way the loader does with
// the tags a config's bindings produce.
func compileTagged(tb testing.TB, gen uint64, tags []string, rules ...policy.Rule) *policy.CompiledSet {
	tb.Helper()
	set, err := policy.Compile(policy.CompileSpec{Generation: gen, Compiler: "0.1.0", Rules: rules, Tags: tags})
	if err != nil {
		tb.Fatalf("compile with tags %v: %v", tags, err)
	}
	return set
}

func blockRule(id, pattern string, tags ...string) policy.Rule {
	return policy.Rule{
		ID:      id,
		Pattern: pattern,
		Match:   policy.MatchSubdomains,
		Action:  policy.ActionNXDomain,
		Source:  policy.SourceManual,
		Clients: tags,
	}
}

// mustIndex builds a client index from a config document, so a fixture the validator
// refuses cannot become a test of unreachable behaviour.
func mustIndex(tb testing.TB, doc string) *ClientIndex {
	tb.Helper()
	cfg, err := config.Decode(strings.NewReader(doc))
	if err != nil {
		tb.Fatalf("client fixture refused by config.Decode: %v", err)
	}
	return NewClientIndex(cfg.Clients)
}

// writeScopedSnapshot writes a generation whose rules were compiled against a tag
// universe — the management-plane half of a scoped publish. compileFile cannot stand
// in for it: it compiles with no tags, which refuses every scoped rule.
func writeScopedSnapshot(t *testing.T, dir string, gen uint64, tags []string, rules ...policy.Rule) string {
	t.Helper()
	set := compileTagged(t, gen, tags, rules...)
	return writeFile(t, dir, gen, policy.SnapshotFile{
		FormatVersion: 2,
		Compiler:      testCompiler,
		WrittenAt:     testNow,
		Set:           *set,
	})
}

// queryFrom asks addr about qname over network, with the client socket bound to
// source so the listener sees that source address.
func queryFrom(t *testing.T, network, server, source, qname string) *mdns.Msg {
	t.Helper()
	c := &mdns.Client{
		Net:     network,
		Timeout: 2 * time.Second,
		Dialer:  &net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}},
	}
	if network == "udp" {
		c.Dialer.LocalAddr = &net.UDPAddr{IP: net.ParseIP(source)}
	}
	m := new(mdns.Msg)
	m.SetQuestion(qname, mdns.TypeA)
	resp, _, err := c.Exchange(m, server)
	if err != nil {
		t.Fatalf("%s query from %s: %v", network, source, err)
	}
	return resp
}

// TestScopedRuleFiresByResolvedTag is M1.5 criteria 2 and 5 in the packet path: the
// same name answers differently per tag on both transports, a staff-scoped rule does
// not fire for guest, and an unbound source gets the unscoped rules only.
func TestScopedRuleFiresByResolvedTag(t *testing.T) {
	idx := mustIndex(t, `{"clients":[
	  {"id":"a","tag":"staff","prefixes":["127.0.0.2"]},
	  {"id":"b","tag":"guest","prefixes":["127.0.0.3"]}
	]}`)
	set := compileTagged(t, 1, idx.Tags(),
		blockRule("block-everyone", "everyone.test"),
		blockRule("block-staff", "staffonly.test", "staff"),
	)
	up := startStubUpstream(t, answeringStub(t))

	srv, err := NewServer(ServerOptions{
		Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 8, ClientResolve: idx.Resolve,
	}, func() *policy.CompiledSet { return set }, &ClientExchanger{Address: up}, nil)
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
	addr := addrs[0].String()

	cases := []struct {
		source, qname string
		wantRcode     int
		why           string
	}{
		{"127.0.0.2", "everyone.test.", mdns.RcodeNameError, "staff is scoped, and the unscoped rule still applies"},
		{"127.0.0.2", "staffonly.test.", mdns.RcodeNameError, "the staff-scoped rule fires for staff"},
		{"127.0.0.3", "everyone.test.", mdns.RcodeNameError, "guest gets the unscoped rule"},
		{"127.0.0.3", "staffonly.test.", mdns.RcodeSuccess, "the staff-scoped rule must not fire for guest"},
		{"127.0.0.9", "everyone.test.", mdns.RcodeNameError, "an unbound source gets the unscoped rules"},
		{"127.0.0.9", "staffonly.test.", mdns.RcodeSuccess, "an unbound source is not staff"},
	}
	for _, network := range []string{"udp", "tcp"} {
		for _, tc := range cases {
			resp := queryFrom(t, network, addr, tc.source, tc.qname)
			if resp.Rcode != tc.wantRcode {
				t.Errorf("%s from %s for %s: rcode = %d, want %d (%s)",
					network, tc.source, tc.qname, resp.Rcode, tc.wantRcode, tc.why)
			}
		}
	}
}

// TestSwappingTheClientIndexChangesTheVerdict is the reload shape: the compiled set
// does not change, the index does, and the same query from the same address changes
// answer. It fails if the listener captured its resolver at Start instead of reading
// the swapped one per query.
func TestSwappingTheClientIndexChangesTheVerdict(t *testing.T) {
	guestFirst := mustIndex(t, `{"clients":[{"id":"a","tag":"guest","prefixes":["127.0.0.2"]}]}`)
	staffSecond := mustIndex(t, `{"clients":[{"id":"a","tag":"staff","prefixes":["127.0.0.2"]}]}`)

	// Both universes contain both tags, so nothing here depends on a compile refusal:
	// the only difference between the two states is which tag the source resolves to.
	set := compileTagged(t, 1, []string{"staff", "guest"}, blockRule("block-staff", "staffonly.test", "staff"))
	up := startStubUpstream(t, answeringStub(t))

	srv, err := NewServer(ServerOptions{
		Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 8, ClientResolve: guestFirst.Resolve,
	}, func() *policy.CompiledSet { return set }, &ClientExchanger{Address: up}, nil)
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
	addr := addrs[0].String()

	if resp := queryFrom(t, "udp", addr, "127.0.0.2", "staffonly.test."); resp.Rcode != mdns.RcodeSuccess {
		t.Fatalf("before the swap: rcode = %d, want success (the source is a guest)", resp.Rcode)
	}
	srv.SetClientResolve(staffSecond.Resolve)
	if resp := queryFrom(t, "udp", addr, "127.0.0.2", "staffonly.test."); resp.Rcode != mdns.RcodeNameError {
		t.Fatalf("after the swap: rcode = %d, want nxdomain (the source is staff now)", resp.Rcode)
	}
}

// TestLoaderRefusesScopedRuleForAnUnboundTag is D38(c) at the loader, with the
// criterion-2 failing mode: the same file is accepted as soon as the tag exists, and
// the accepted rule then fires for nobody — the dead rule the refusal exists to
// prevent.
func TestLoaderRefusesScopedRuleForAnUnboundTag(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 1, []policy.Rule{blockRule("r-1", "blocked.test")})
	l := newTestLoader(t, dir)
	l.SetClientTags([]string{"staff", "guest"})
	l.PollOnce(context.Background())

	// The file is written by a compiler that knew the typo'd tag — the shape a
	// management-plane bug produces — and this engine, whose config does not, must
	// refuse it.
	writeScopedSnapshot(t, dir, 2, []string{"staff", "guest", "gests"}, blockRule("r-2", "typo.test", "gests"))
	res := l.PollOnce(context.Background())
	if res.Err == nil {
		t.Fatal("a generation scoped to a tag no binding produces was accepted")
	}
	if !strings.Contains(res.Err.Error(), "gests") {
		t.Errorf("refusal does not name the tag: %v", res.Err)
	}
	if l.Current().Generation != 1 {
		t.Fatalf("live generation = %d, want 1 (the refusal must leave last-known-good serving)", l.Current().Generation)
	}

	// The failing mode: relax the check by putting the typo in the universe, and the
	// generation is accepted. Now the rule is in the set, and it fires for no tag any
	// source can carry.
	l.SetClientTags([]string{"staff", "guest", "gests"})
	if res := l.PollOnce(context.Background()); res.Err != nil || res.Generation != 2 {
		t.Fatalf("poll with the tag present = %+v, want generation 2 accepted", res)
	}
	for _, tag := range []string{"", "staff", "guest"} {
		dec := policy.Evaluate(l.Current(), policy.MatchInput{QName: "typo.test", ClientTag: tag, Now: testNow})
		if dec.Action != policy.ActionAllow {
			t.Fatalf("tag %q: the dead rule decided %s, want allow", tag, dec.Action)
		}
	}
}

// TestReloadReplacesScopedGenerationsWholesale is criterion 4's replacement half: each
// generation owns its own indexes, and publishing a new one neither mutates nor reuses
// the old one.
func TestReloadReplacesScopedGenerationsWholesale(t *testing.T) {
	dir := t.TempDir()
	writeScopedSnapshot(t, dir, 1, []string{"staff", "guest"}, blockRule("staff-only", "scoped.test", "staff"))
	l := newTestLoader(t, dir)
	l.SetClientTags([]string{"staff", "guest"})
	l.PollOnce(context.Background())

	first := l.Current()
	if first == nil {
		t.Fatal("generation 1 was not published")
	}
	// Generation 1: staff is blocked, guest is not.
	if dec := policy.Evaluate(first, policy.MatchInput{QName: "scoped.test", ClientTag: "staff", Now: testNow}); dec.Action != policy.ActionNXDomain {
		t.Fatalf("generation 1 staff verdict = %s, want nxdomain", dec.Action)
	}
	if dec := policy.Evaluate(first, policy.MatchInput{QName: "scoped.test", ClientTag: "guest", Now: testNow}); dec.Action != policy.ActionAllow {
		t.Fatalf("generation 1 guest verdict = %s, want allow", dec.Action)
	}

	writeSnapshot(t, dir, 2, []policy.Rule{blockRule("everyone", "scoped.test")})
	if res := l.PollOnce(context.Background()); res.Err != nil || res.Generation != 2 {
		t.Fatalf("poll = %+v, want generation 2", res)
	}
	second := l.Current()
	if second == first {
		t.Fatal("the served pointer still holds generation 1")
	}
	// Generation 2 is unscoped: both tags are blocked, from its own indexes.
	for _, tag := range []string{"", "staff", "guest"} {
		dec := policy.Evaluate(second, policy.MatchInput{QName: "scoped.test", ClientTag: tag, Now: testNow})
		if dec.Action != policy.ActionNXDomain {
			t.Fatalf("generation 2 tag %q verdict = %s, want nxdomain", tag, dec.Action)
		}
	}
	// And generation 1 is unchanged by the publication: a reload replaces the whole
	// set, it does not edit the one it replaced.
	if dec := policy.Evaluate(first, policy.MatchInput{QName: "scoped.test", ClientTag: "guest", Now: testNow}); dec.Action != policy.ActionAllow {
		t.Fatalf("generation 1 changed after publication: guest verdict = %s, want allow", dec.Action)
	}
}

// TestEngineEvaluateResolvesTheTag is D25(b)'s parity for the new input: the
// management path must resolve the source address the same way the listener does, or
// TestResolve reports allow while the wire blocks.
func TestEngineEvaluateResolvesTheTag(t *testing.T) {
	dir := t.TempDir()
	writeScopedSnapshot(t, dir, 1, []string{"staff", "guest"}, blockRule("staff-only", "scoped.test", "staff"))
	l := newTestLoader(t, dir)
	idx := mustIndex(t, `{"clients":[{"id":"a","tag":"staff","prefixes":["192.0.2.0/24"]}]}`)
	l.SetClientTags(idx.Tags())
	l.PollOnce(context.Background())

	eng, err := NewEngine("node-test", l)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	// Without the resolver the management path has no tag, so it sees unscoped rules
	// only — the state the listener was in before this slice, and the one that would
	// disagree with the wire if it were left in place.
	if dec := mustEvaluate(t, eng, "192.0.2.10"); dec.Action != policy.ActionAllow {
		t.Fatalf("without the resolver a staff source evaluated to %s, want allow", dec.Action)
	}
	eng.SetClientTagSource(idx.TagFor)
	if dec := mustEvaluate(t, eng, "192.0.2.10"); dec.Action != policy.ActionNXDomain {
		t.Fatalf("a staff source evaluated to %s, want nxdomain", dec.Action)
	}
	if dec := mustEvaluate(t, eng, "198.51.100.7"); dec.Action != policy.ActionAllow {
		t.Fatalf("an unbound source evaluated to %s, want allow", dec.Action)
	}
}

func mustEvaluate(t *testing.T, eng *Engine, source string) policy.Evaluation {
	t.Helper()
	res, err := eng.Evaluate(context.Background(), Question{
		Name: "scoped.test", QType: 1, QClass: 1, ClientIP: netip.MustParseAddr(source),
	})
	if err != nil {
		t.Fatalf("Engine.Evaluate: %v", err)
	}
	return policy.Evaluation{Action: res.Action, RuleID: res.RuleID}
}
