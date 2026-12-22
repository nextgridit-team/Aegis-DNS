package dns

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// mustEngine wraps a loader in an engine, for the checks that live on the management
// handle.
func mustEngine(tb testing.TB, l *Loader) *Engine {
	tb.Helper()
	eng, err := NewEngine("node-test", l)
	if err != nil {
		tb.Fatalf("NewEngine: %v", err)
	}
	return eng
}

// TestCoverageLossDetectsReassignment is D46's case: both tags are still produced, but
// the addresses swapped, so the host that was staff loses the staff-scoped rules. D43's
// tag-based rule accepted this edit; coverage refuses it.
func TestCoverageLossDetectsReassignment(t *testing.T) {
	eng := scopedEngine(t, []string{"staff", "guest"}, "staff")

	prev := []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
		{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}},
	}
	next := []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.3"}},
		{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.2"}},
	}
	assertLoss(t, eng.CoverageLoss(cfgOf(prev), cfgOf(next)), map[string][]string{
		"staff": {"127.0.0.2/32"},
	})
}

// TestCoverageLossDetectsDeletion is D43's case, which must not regress: the tag stops
// existing, so the tag loses every address it had.
func TestCoverageLossDetectsDeletion(t *testing.T) {
	eng := scopedEngine(t, []string{"staff", "guest"}, "staff")

	prev := []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
		{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}},
	}
	next := []config.ClientBinding{{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}}}
	assertLoss(t, eng.CoverageLoss(cfgOf(prev), cfgOf(next)), map[string][]string{
		"staff": {"127.0.0.2/32"},
	})
}

// TestCoverageLossIgnoresAdditionsAndNarrowing: an edit that only gives a tag more
// addresses cannot loosen anything, whether the new addresses were unbound or belonged to
// a tag no rule scopes.
func TestCoverageLossIgnoresAdditionsAndNarrowing(t *testing.T) {
	eng := scopedEngine(t, []string{"staff", "guest"}, "staff")

	prev := []config.ClientBinding{{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}}}
	next := []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2", "198.51.100.0/24"}},
		{ID: "c", Tag: "guest", Prefixes: []string{"127.0.0.9"}},
	}
	if losses := eng.CoverageLoss(cfgOf(prev), cfgOf(next)); len(losses) != 0 {
		t.Fatalf("a narrowing edit reported losses %v, want none", losses)
	}
}

// TestCoverageLossRespectsMostSpecificWins: staff holds a /8 with a guest /32 nested
// inside it, so the single host is the guest. Deleting the guest binding returns that
// one address to staff and loses it for guest — the loss is the /32, not the /8, and it
// is reported for the tag that lost it.
func TestCoverageLossRespectsMostSpecificWins(t *testing.T) {
	eng := scopedEngine(t, []string{"staff", "guest"}, "guest")
	prev := []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"10.0.0.0/8"}},
		{ID: "b", Tag: "guest", Prefixes: []string{"10.1.2.3"}},
	}
	next := []config.ClientBinding{{ID: "a", Tag: "staff", Prefixes: []string{"10.0.0.0/8"}}}

	losses := eng.CoverageLoss(cfgOf(prev), cfgOf(next))
	assertLoss(t, losses, map[string][]string{"guest": {"10.1.2.3/32"}})

	// The other direction, with the same fixtures: the more specific guest binding
	// appearing inside staff's /8 takes that host away from staff.
	engStaff := scopedEngine(t, []string{"staff", "guest"}, "staff")
	assertLoss(t, engStaff.CoverageLoss(cfgOf(next), cfgOf(prev)), map[string][]string{
		"staff": {"10.1.2.3/32"},
	})
}

// TestCoverageLossOnlyProtectsScopedTags: a tag no rule scopes has no coverage to lose,
// so moving its addresses is a routing question, not a widening.
func TestCoverageLossOnlyProtectsScopedTags(t *testing.T) {
	eng := scopedEngine(t, []string{"staff", "guest"}, "staff")
	prev := []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
		{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}},
	}
	// guest loses its only address; staff is untouched.
	next := []config.ClientBinding{{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}}}
	if losses := eng.CoverageLoss(cfgOf(prev), cfgOf(next)); len(losses) != 0 {
		t.Fatalf("moving an unscoped tag's own addresses reported losses %v, want none", losses)
	}
}

// TestCoverageLossIPv6 is the boundary arithmetic: coverage subtraction splits prefixes
// by halving, so the last two bits of a v6 address are where a byte-indexed split goes
// wrong. Every case here is IPv6 only, and none of them is expected to behave differently
// from IPv4 — that is what the test is for.
func TestCoverageLossIPv6(t *testing.T) {
	cases := []struct {
		name  string
		prev  []config.ClientBinding
		next  []config.ClientBinding
		scope string
		want  []string
	}{
		{
			// A /128 carved out of a /64: the guest loses the single host, and it is
			// reported as a /128 and not as the /64 around it.
			name: "a /128 host is carved out of a scoped /64",
			prev: []config.ClientBinding{
				{ID: "a", Tag: "staff", Prefixes: []string{"2001:db8::/64"}},
				{ID: "b", Tag: "guest", Prefixes: []string{"2001:db8::1"}},
			},
			next:  []config.ClientBinding{{ID: "a", Tag: "staff", Prefixes: []string{"2001:db8::/64"}}},
			scope: "guest",
			want:  []string{"2001:db8::1/128"},
		},
		{
			// A /64 shrunk to its upper half: the residual is the other /65, which is
			// one bit of one byte away from the prefix that was kept.
			name:  "a /64 shrunk to a /65",
			prev:  []config.ClientBinding{{ID: "a", Tag: "staff", Prefixes: []string{"2001:db8::/64"}}},
			next:  []config.ClientBinding{{ID: "a", Tag: "staff", Prefixes: []string{"2001:db8::/65"}}},
			scope: "staff",
			want:  []string{"2001:db8:0:0:8000::/65"},
		},
		{
			// A /127 cut out of a /126: four addresses become two, and the /127 that is
			// left is the sibling of the one that was cut.
			name: "a /127 is cut out of a /126",
			prev: []config.ClientBinding{
				{ID: "a", Tag: "staff", Prefixes: []string{"2001:db8::/126"}},
				{ID: "b", Tag: "guest", Prefixes: []string{"2001:db8::2/127"}},
			},
			next:  []config.ClientBinding{{ID: "a", Tag: "staff", Prefixes: []string{"2001:db8::/126"}}},
			scope: "guest",
			want:  []string{"2001:db8::2/127"},
		},
		{
			// Two tags trading networks: the same case as the IPv4 reassignment, with
			// the addresses one bit apart.
			name: "tags trade networks",
			prev: []config.ClientBinding{
				{ID: "a", Tag: "staff", Prefixes: []string{"2001:db8::/64"}},
				{ID: "b", Tag: "guest", Prefixes: []string{"2001:db8:1::/64"}},
			},
			next: []config.ClientBinding{
				{ID: "a", Tag: "staff", Prefixes: []string{"2001:db8:1::/64"}},
				{ID: "b", Tag: "guest", Prefixes: []string{"2001:db8::/64"}},
			},
			scope: "staff",
			want:  []string{"2001:db8::/64"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng := scopedEngine(t, []string{"staff", "guest"}, tc.scope)
			assertLoss(t, eng.CoverageLoss(cfgOf(tc.prev), cfgOf(tc.next)), map[string][]string{tc.scope: tc.want})
		})
	}
}

// TestCoverageFractionalSplitIsExact pins the split itself rather than a loss: one prefix
// cut out of another leaves one sibling per bit of difference — a /32 cut out of a /8 is
// 24 prefixes, not 32 — which is only true if every halving lands on the right bit. IPv4
// and IPv6, same shape, so the byte-index arithmetic is exercised at both widths.
func TestCoverageFractionalSplitIsExact(t *testing.T) {
	for _, tc := range []struct {
		name   string
		base   string
		cut    string
		pieces int
	}{
		{"v4 /8 minus a /32", "10.0.0.0/8", "10.1.2.3/32", 32 - 8},
		{"v6 /64 minus a /128", "2001:db8::/64", "2001:db8::abcd/128", 128 - 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := parsePrefix(tc.base)
			if err != nil {
				t.Fatalf("base: %v", err)
			}
			cut, err := parsePrefix(tc.cut)
			if err != nil {
				t.Fatalf("cut: %v", err)
			}
			rest := subtractPrefixes([]netip.Prefix{base}, []netip.Prefix{cut}, false)
			if len(rest) != tc.pieces {
				t.Fatalf("split into %d pieces, want %d", len(rest), tc.pieces)
			}
			// The pieces must be disjoint, cover the base minus the cut exactly, and
			// never include the cut itself.
			for _, p := range rest {
				if p.Overlaps(cut) {
					t.Fatalf("piece %s still overlaps the cut %s", p, cut)
				}
				if !base.Contains(p.Addr()) {
					t.Fatalf("piece %s is outside the base %s", p, base)
				}
			}
			for _, p := range rest {
				for _, q := range rest {
					if p != q && p.Overlaps(q) {
						t.Fatalf("pieces %s and %s overlap", p, q)
					}
				}
			}
		})
	}
}

// TestCoverageLossDoesNotMixAddressFamilies: a v4 binding and a v6 binding in one config
// never overlap, so neither can take coverage from the other.
func TestCoverageLossDoesNotMixAddressFamilies(t *testing.T) {
	eng := scopedEngine(t, []string{"staff", "guest"}, "staff")
	prev := []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"10.0.0.0/8"}},
		{ID: "b", Tag: "guest", Prefixes: []string{"2001:db8::/32"}},
	}
	next := []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"10.0.0.0/8"}},
		{ID: "c", Tag: "guest", Prefixes: []string{"2001:db8:ffff::/48"}},
	}
	if losses := eng.CoverageLoss(cfgOf(prev), cfgOf(next)); len(losses) != 0 {
		t.Fatalf("cross-family bindings reported losses %v, want none (guest is not scoped)", losses)
	}
}

// cfgOf is the config fragment these tests vary: the client bindings, and optionally the
// routes, which are the second thing the reload guard protects.
func cfgOf(bindings []config.ClientBinding, routes ...config.Route) config.Config {
	return config.Config{Clients: bindings, Routes: routes}
}

// scopedEngine returns an engine whose live generation scopes a rule to the named tags.
func scopedEngine(t *testing.T, universe []string, scoped ...string) *Engine {
	t.Helper()
	dir := t.TempDir()
	writeScopedSnapshot(t, dir, 1, universe, blockRule("scoped", "scoped.test", scoped...))
	l := newTestLoader(t, dir)
	l.SetClientTags(universe)
	if res := l.PollOnce(context.Background()); res.Err != nil {
		t.Fatalf("publish generation: %v", res.Err)
	}
	return mustEngine(t, l)
}

// assertLoss compares a coverage-loss result to {tag: [prefixes]}.
func assertLoss(t *testing.T, got []TagCoverage, want map[string][]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("losses = %+v, want %d tag(s): %v", got, len(want), want)
	}
	for _, l := range got {
		wantPrefixes, ok := want[l.Tag]
		if !ok {
			t.Fatalf("unexpected loss for tag %q: %+v", l.Tag, got)
		}
		if len(l.Prefixes) != len(wantPrefixes) {
			t.Fatalf("tag %q lost %v, want %v", l.Tag, l.Prefixes, wantPrefixes)
		}
		for i := range l.Prefixes {
			if l.Prefixes[i].String() != wantPrefixes[i] {
				t.Fatalf("tag %q lost %v, want %v", l.Tag, l.Prefixes, wantPrefixes)
			}
		}
	}
}

// TestUnboundQueriesCountsOnlyUnboundSources is D44: one increment per query whose
// source matched no binding, and none for a source that carries a tag.
func TestUnboundQueriesCountsOnlyUnboundSources(t *testing.T) {
	idx := mustIndex(t, `{"clients":[{"id":"a","tag":"staff","prefixes":["192.0.2.0/24"]}]}`)
	set := compileTagged(t, 1, idx.Tags(), blockRule("staff-only", "scoped.test", "staff"))

	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8, ClientResolve: idx.Resolve},
		func() *policy.CompiledSet { return set },
		&ClientExchanger{Address: "127.0.0.1:1"},
		nil,
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	msg := new(mdns.Msg)
	msg.SetQuestion("scoped.test.", mdns.TypeA)
	// Two bound sources, two unbound: only the unbound pair may count.
	for _, src := range []string{"192.0.2.10", "198.51.100.7", "198.51.100.8", "192.0.2.11"} {
		srv.resolve(context.Background(), msg, ProtoUDP, netip.MustParseAddr(src))
	}
	if got := srv.Unbound(); got != 2 {
		t.Fatalf("Unbound() = %d, want exactly 2 (the two sources with no binding)", got)
	}
	// One more unbound query moves it by exactly one: it is a count, not a boolean.
	srv.resolve(context.Background(), msg, ProtoUDP, netip.MustParseAddr("198.51.100.9"))
	if got := srv.Unbound(); got != 3 {
		t.Fatalf("Unbound() = %d after a third unbound query, want 3", got)
	}
}

// TestEngineStatusRendersUnboundQueries is the D44 half that makes the counter an
// observable: the listener tallies it and EngineStatus renders that tally, with no
// second copy anywhere.
func TestEngineStatusRendersUnboundQueries(t *testing.T) {
	idx := mustIndex(t, `{"clients":[{"id":"a","tag":"staff","prefixes":["192.0.2.0/24"]}]}`)
	set := compileTagged(t, 1, idx.Tags())
	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8, ClientResolve: idx.Resolve},
		func() *policy.CompiledSet { return set },
		&ClientExchanger{Address: "127.0.0.1:1"},
		nil,
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	msg := new(mdns.Msg)
	msg.SetQuestion("anything.test.", mdns.TypeA)
	srv.resolve(context.Background(), msg, ProtoUDP, netip.MustParseAddr("203.0.113.9"))

	l := newTestLoader(t, t.TempDir())
	eng := mustEngine(t, l)
	eng.SetPacketCounters(func() PacketCounters {
		return PacketCounters{Shed: srv.Shed(), TCPRetries: srv.TCPRetries(), Unbound: srv.Unbound()}
	})
	st, err := eng.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.UnboundQueries != 1 {
		t.Fatalf("EngineStatus.UnboundQueries = %d, want 1", st.UnboundQueries)
	}
}

// TestCoverageLossProtectsRouteScopedTags is D46 extended to routing (M1.5 criterion 3):
// a route decides which upstream a host's questions reach, so a reload that leaves a
// route's tag with no coverage reassigns that host's path and is refused exactly like a
// rule-scoped loss. The live generation here scopes no rules at all, so the only thing
// protecting `staff` is the route — remove the route half of CoverageTags and this test
// passes a widening.
func TestCoverageLossProtectsRouteScopedTags(t *testing.T) {
	eng := scopedEngine(t, []string{"staff"}) // an unscoped rule: only the route protects staff

	prev := cfgOf(
		[]config.ClientBinding{
			{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
			{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}},
		},
		config.Route{ID: "staff-route", Clients: []string{"staff"}, Upstreams: []string{"u"}},
	)
	next := cfgOf(
		[]config.ClientBinding{{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}}},
		config.Route{ID: "staff-route", Clients: []string{"staff"}, Upstreams: []string{"u"}},
	)
	assertLoss(t, eng.CoverageLoss(prev, next), map[string][]string{"staff": {"127.0.0.2/32"}})

	// Dropping the route scope the same way is also a loss while the tag is rule-scoped:
	// the route is what protected it, so the tag leaves the protected set — and a
	// protected tag that loses all its coverage is the loss. Here staff keeps its
	// binding, so nothing is lost either way.
	if losses := eng.CoverageLoss(prev, prev); len(losses) != 0 {
		t.Fatalf("an unchanged config reported losses %v", losses)
	}
}

// TestScopedCoverageIncludesRouteTags: the start-up line reports what the guard protects,
// which includes route-scoped tags, so an operator can see the scope a route depends on.
func TestScopedCoverageIncludesRouteTags(t *testing.T) {
	eng := scopedEngine(t, []string{"staff", "guest"}, "staff")
	cfg := cfgOf(
		[]config.ClientBinding{
			{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
			{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.0/24"}},
		},
		config.Route{ID: "guest-route", Clients: []string{"guest"}, Upstreams: []string{"u"}},
	)
	got := map[string]int{}
	for _, c := range eng.ScopedCoverage(cfg) {
		got[c.Tag] = len(c.Prefixes)
	}
	// staff from the live rule is one host; guest from the route is a /24 with staff's
	// more-specific binding carved out of it, which is eight prefixes — the count is
	// coverage, so it is the split and not the binding list.
	if got["staff"] != 1 || got["guest"] != 8 {
		t.Fatalf("scoped coverage = %v, want staff=1 and guest=8", got)
	}
}

// probeExchanger answers, fails, or refuses on demand, so one server can be walked
// through every shape a tagged query can end in.
type probeExchanger struct {
	fail  bool
	rcode int
}

func (p *probeExchanger) Exchange(_ context.Context, req *mdns.Msg, _ Protocol, _ string) (*mdns.Msg, string, error) {
	if p.fail {
		return nil, "", errors.New("dns: no upstream answered")
	}
	m := new(mdns.Msg)
	m.SetReply(req)
	m.Rcode = p.rcode
	return m, "127.0.0.1:5399", nil
}

// TestRouteMissesCountsTaggedQueriesAnsweredNowhere is D50: the counter is for a tagged
// query that ends SERVFAIL with no upstream reached — the case where a scoped route
// cannot answer, which is otherwise indistinguishable from one that never matched.
func TestRouteMissesCountsTaggedQueriesAnsweredNowhere(t *testing.T) {
	idx := mustIndex(t, `{"clients":[{"id":"a","tag":"staff","prefixes":["192.0.2.0/24"]}]}`)
	set := compileTagged(t, 1, idx.Tags())
	ex := &probeExchanger{fail: true}
	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8, ClientResolve: idx.Resolve},
		func() *policy.CompiledSet { return set }, ex, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	msg := new(mdns.Msg)
	msg.SetQuestion("www.example.com.", mdns.TypeA)

	// tagged + nothing answered -> counted
	if resp := srv.resolve(context.Background(), msg, ProtoUDP, netip.MustParseAddr("192.0.2.10")); resp.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("tagged failure rcode = %d, want SERVFAIL", resp.Rcode)
	}
	if got := srv.RouteMisses(); got != 1 {
		t.Fatalf("RouteMisses = %d after one tagged SERVFAIL with no upstream, want 1", got)
	}

	// the same failure for an unbound source is not a routing miss
	srv.resolve(context.Background(), msg, ProtoUDP, netip.MustParseAddr("198.51.100.7"))
	if got := srv.RouteMisses(); got != 1 {
		t.Fatalf("RouteMisses = %d after an unbound failure, want it unchanged at 1", got)
	}

	// an upstream that answers SERVFAIL *did* answer: not a miss
	ex.fail, ex.rcode = false, mdns.RcodeServerFailure
	srv.resolve(context.Background(), msg, ProtoUDP, netip.MustParseAddr("192.0.2.11"))
	if got := srv.RouteMisses(); got != 1 {
		t.Fatalf("RouteMisses = %d after an upstream answered SERVFAIL, want it unchanged at 1", got)
	}

	// a normal answer is not a miss either
	ex.rcode = mdns.RcodeSuccess
	srv.resolve(context.Background(), msg, ProtoUDP, netip.MustParseAddr("192.0.2.12"))
	if got := srv.RouteMisses(); got != 1 {
		t.Fatalf("RouteMisses = %d after a successful answer, want it unchanged at 1", got)
	}
}
