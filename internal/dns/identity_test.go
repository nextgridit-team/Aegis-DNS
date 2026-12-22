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

// TestLongestPrefixWins is M1.5 criterion 1's resolution shape.
//
// The fixture is built through config.Load on purpose (D42): nesting is
// legal, so the resolver's ordering must hold for configurations a load can produce.
func TestLongestPrefixWins(t *testing.T) {
	// Built through config.Load so the fixture cannot pass while being refused by the
	// validator. D42 makes nesting legal, so this config is reachable.
	cfg, err := config.Decode(strings.NewReader(`{"clients":[
	  {"id":"a","tag":"lab","prefixes":["10.0.0.0/16"]},
	  {"id":"b","tag":"vpn","prefixes":["10.0.1.0/24"]}
	]}`))
	if err != nil {
		t.Fatalf("fixture refused by config.Load: %v", err)
	}
	idx := NewClientIndex(cfg.Clients)
	if got := idx.TagFor(netip.MustParseAddr("10.0.1.9")); got != "vpn" {
		t.Fatalf("tag = %q, want vpn (the /24)", got)
	}
	if got := idx.TagFor(netip.MustParseAddr("10.0.9.9")); got != "lab" {
		t.Fatalf("tag = %q, want lab (only the /16 contains it)", got)
	}
	// An unbound source has no identity: no tag and no id, because a row that stored
	// one without the other would claim an owner the resolver never resolved.
	if res := idx.Resolve(netip.MustParseAddr("192.0.2.44")); res.Tag != "" || res.ID != "" {
		t.Fatalf("resolve = %+v, want both fields empty for an unbound source", res)
	}
	// A bare address is a /32 and beats any containing prefix.
	cfg2, err := config.Decode(strings.NewReader(`{"clients":[
	  {"id":"a","tag":"lab","prefixes":["10.0.0.0/16"]},
	  {"id":"c","tag":"host","prefixes":["10.0.0.7"]}
	]}`))
	if err != nil {
		t.Fatalf("fixture refused: %v", err)
	}
	idx = NewClientIndex(cfg2.Clients)
	if got := idx.TagFor(netip.MustParseAddr("10.0.0.7")); got != "host" {
		t.Fatalf("tag = %q, want host (a /32 beats a /16)", got)
	}
	// The binding's id travels with its tag on the same longest-prefix walk.
	if res := idx.Resolve(netip.MustParseAddr("10.0.0.7")); res.Tag != "host" || res.ID != "c" {
		t.Fatalf("resolve = %+v, want {host c}: the id the query log records is the binding's own", res)
	}
	if res := idx.Resolve(netip.MustParseAddr("10.0.5.5")); res.Tag != "lab" || res.ID != "a" {
		t.Fatalf("resolve = %+v, want {lab a}: the containing /16's binding", res)
	}
}

// tagSink is a minimal EventSink that records the tag the packet path attached.
type tagSink func(QueryEvent)

func (f tagSink) Emit(ev QueryEvent) { f(ev) }
func (tagSink) Dropped() uint64      { return 0 }

// TestQueryCarriesTheResolvedTag: the listener resolves once and the tag and the binding
// id reach both the evaluator and the event, while no address crosses that boundary.
func TestQueryCarriesTheResolvedTag(t *testing.T) {
	// The sink runs on the server's goroutine, so the resolution is handed over on a
	// channel rather than through a shared variable.
	events := make(chan QueryEvent, 1)
	up := startStubUpstream(t, answeringStub(t))

	srv, err := NewServer(
		ServerOptions{
			Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8,
			ClientResolve: NewClientIndex([]config.ClientBinding{
				{ID: "a", Tag: "loopback", Prefixes: []string{"127.0.0.0/8"}},
			}).Resolve,
		},
		func() *policy.CompiledSet {
			set := compileSet(t)
			return set
		},
		&ClientExchanger{Address: up},
		tagSink(func(ev QueryEvent) { events <- ev }),
	)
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

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("tag.test.", mdns.TypeA)
	if _, _, err := c.Exchange(m, addrs[0].String()); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	select {
	case got := <-events:
		if got.ClientTag != "loopback" {
			t.Fatalf("event tag = %q, want loopback", got.ClientTag)
		}
		if got.ClientID != "a" {
			t.Fatalf("event client id = %q, want a: the binding's id rides beside the tag so the query log can filter by client", got.ClientID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no query event reached the sink")
	}
}

// TestWildcardListenerResolvesMappedPeerToItsTag is the identity contract applied to the
// address form the shipped listener actually sees.
//
// The deployment binds a wildcard address (":53"), so a wildcard UDP/TCP socket reports
// an IPv4 peer as ::ffff:a.b.c.d. netip.Prefix.Contains is family-strict: a 4-in-6
// address matches no IPv4 binding, so the tag came back empty for every IPv4 client and
// a rule scoped to a tag could never fire on a dual-stack resolver. The flag-through
// fixture of scope_test.go binds 127.0.0.1 explicitly and so cannot catch it.
func TestWildcardListenerResolvesMappedPeerToItsTag(t *testing.T) {
	const doc = `{"clients":[{"id":"a","tag":"staff","prefixes":["127.0.0.2"]}]}`
	idx := mustIndex(t, doc)

	// The unit guard: the same peer address in the form the socket hands us.
	if got := idx.TagFor(netip.MustParseAddr("::ffff:127.0.0.2")); got != "staff" {
		t.Errorf("TagFor(::ffff:127.0.0.2) = %q, want staff: a wildcard listener reports IPv4 peers in 4-in-6 form", got)
	}
	// A 4-in-6 address no binding contains is still unbound, not accidentally bound.
	if got := idx.TagFor(netip.MustParseAddr("::ffff:127.0.0.9")); got != "" {
		t.Errorf("TagFor(::ffff:127.0.0.9) = %q, want empty", got)
	}

	// The packet path guard: a wildcard listener, a scoped rule, and an IPv4 client the
	// rule should hit. Both transports, because both sockets are wildcard.
	set := compileTagged(t, 1, idx.Tags(), blockRule("block-staff", "staffonly.test", "staff"))
	up := startStubUpstream(t, answeringStub(t))
	srv, err := NewServer(ServerOptions{
		Addr: ":0", UDPSize: 4096, MaxInflight: 8, ClientResolve: idx.Resolve,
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
	for _, a := range addrs {
		var ip net.IP
		switch ap := a.(type) {
		case *net.UDPAddr:
			ip = ap.IP
		case *net.TCPAddr:
			ip = ap.IP
		}
		if !ip.IsUnspecified() {
			t.Fatalf("bind produced a concrete address %v; the fixture did not exercise a wildcard socket", a)
		}
	}
	_, port, err := net.SplitHostPort(addrs[0].String())
	if err != nil {
		t.Fatalf("listener address %v: %v", addrs[0], err)
	}
	addr := net.JoinHostPort("127.0.0.1", port)
	for _, network := range []string{"udp", "tcp"} {
		if resp := queryFrom(t, network, addr, "127.0.0.2", "staffonly.test."); resp.Rcode != mdns.RcodeNameError {
			t.Errorf("%s from 127.0.0.2 for a staff-scoped name: rcode = %d, want NXDOMAIN", network, resp.Rcode)
		}
		if resp := queryFrom(t, network, addr, "127.0.0.9", "staffonly.test."); resp.Rcode != mdns.RcodeSuccess {
			t.Errorf("%s from an unbound 127.0.0.9: rcode = %d, want success", network, resp.Rcode)
		}
	}
}
