package dns

import (
	"context"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// netBlock builds an NXDOMAIN rule scoped to CIDR prefixes. Network scope needs no
// client binding and no tag universe: the listener knows the source address of every
// query it answers.
func netBlock(id, pattern string, networks ...string) policy.Rule {
	return policy.Rule{
		ID:       id,
		Pattern:  pattern,
		Match:    policy.MatchSubdomains,
		Action:   policy.ActionNXDomain,
		Source:   policy.SourceManual,
		Networks: networks,
	}
}

// TestNetworkScopedRuleFiresBySource is the network-scope packet criterion: the same
// name answers differently per source address on both transports, an address inside
// the rule's prefix sees the block, and an address outside it does not — no client
// binding exists in this fixture, so nothing but the address can be carrying the
// difference.
func TestNetworkScopedRuleFiresBySource(t *testing.T) {
	// 127.0.0.0/29 covers .0-.7: .2 is inside the scope, .9 outside it, and both can
	// reach a loopback-bound listener.
	set := compileTagged(t, 1, nil,
		netBlock("block-everyone", "everyone.test"),
		netBlock("block-lab", "labonly.test", "127.0.0.0/29"),
	)
	up := startStubUpstream(t, answeringStub(t))

	srv, err := NewServer(ServerOptions{
		Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 8,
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
		if err := srv.Shutdown(ctx); err != nil {
			t.Logf("shutdown: %v", err)
		}
	})
	addr := addrs[0].String()

	cases := []struct {
		source, qname string
		wantRcode     int
		why           string
	}{
		{"127.0.0.2", "everyone.test.", mdns.RcodeNameError, "the unscoped rule applies to any source"},
		{"127.0.0.2", "labonly.test.", mdns.RcodeNameError, "a source inside 127.0.0.0/29 sees the scoped rule"},
		{"127.0.0.9", "everyone.test.", mdns.RcodeNameError, "the unscoped rule applies outside the scope too"},
		{"127.0.0.9", "labonly.test.", mdns.RcodeSuccess, "a source outside 127.0.0.0/29 must not see the scoped rule"},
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

// TestEngineEvaluateSeesTheNetworkScope covers the two families the loopback packet
// test cannot: a v6 source, and the 4-in-6 spelling a dual-stack listener reports for
// an IPv4 peer. Both go through Engine.Evaluate, the management path's view of what
// the wire does.
func TestEngineEvaluateSeesTheNetworkScope(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 1, []policy.Rule{
		netBlock("block-v6", "v6only.test", "2001:db8:1::/64"),
		netBlock("block-lab", "labonly.test", "203.0.113.0/24"),
	})
	l := newTestLoader(t, dir)
	l.PollOnce(context.Background())

	eng, err := NewEngine("node-test", l)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	cases := []struct {
		source, qname string
		want          policy.Action
		why           string
	}{
		{"2001:db8:1::7", "v6only.test.", policy.ActionNXDomain, "a v6 source inside the rule's prefix sees the block"},
		{"2001:db8:2::7", "v6only.test.", policy.ActionAllow, "a v6 source in the neighbouring /64 does not"},
		{"203.0.113.7", "labonly.test.", policy.ActionNXDomain, "a v4 source inside the rule's prefix sees the block"},
		{"::ffff:203.0.113.7", "labonly.test.", policy.ActionNXDomain, "the 4-in-6 spelling of the same v4 source sees it too"},
		{"198.51.100.7", "labonly.test.", policy.ActionAllow, "a v4 source outside the prefix does not"},
	}
	for _, tc := range cases {
		res, err := eng.Evaluate(context.Background(), Question{
			Name: tc.qname, QType: 1, QClass: 1, ClientIP: netip.MustParseAddr(tc.source),
		})
		if err != nil {
			t.Fatalf("Evaluate from %s: %v", tc.source, err)
		}
		if res.Action != tc.want {
			t.Errorf("%s from %s: action = %s, want %s (%s)", tc.qname, tc.source, res.Action, tc.want, tc.why)
		}
	}
}

// TestLoaderReadsFormatVersion2 is the older-snapshot half of the format gate: a
// version-2 envelope — what every release before network scope wrote — still loads and
// still answers, because refusing it would cold-start a rule table that had been
// serving fine. The newer release's refusal runs the other way: it rejects version 3
// (see TestLoaderRejectsMalformed), so a scoped snapshot never silently applies to
// every source.
func TestLoaderReadsFormatVersion2(t *testing.T) {
	dir := t.TempDir()
	writeScopedSnapshot(t, dir, 1, []string{"staff", "guest"}, blockRule("staff-only", "scoped.test", "staff"))
	l := newTestLoader(t, dir)
	l.SetClientTags([]string{"staff", "guest"})
	res := l.PollOnce(context.Background())
	if res.Err != nil || res.Generation != 1 {
		t.Fatalf("a format-2 snapshot was refused: %+v", res)
	}
	if dec := policy.Evaluate(l.Current(), policy.MatchInput{QName: "scoped.test", ClientTag: "staff", Now: testNow}); dec.Action != policy.ActionNXDomain {
		t.Fatalf("staff verdict = %s, want nxdomain (the v2 scope must survive the read)", dec.Action)
	}
	if dec := policy.Evaluate(l.Current(), policy.MatchInput{QName: "scoped.test", ClientTag: "guest", Now: testNow}); dec.Action != policy.ActionAllow {
		t.Fatalf("guest verdict = %s, want allow", dec.Action)
	}
}
