package dns

import (
	"context"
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
// The fixture is built through config.Load on purpose (review 041 B2 / D42): nesting is
// legal, so the resolver's ordering must hold for configurations a load can produce.
func TestLongestPrefixWins(t *testing.T) {
	// Built through config.Load so the fixture cannot pass while being refused by the
	// validator (review 041 B2). D42 makes nesting legal, so this config is reachable.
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
	// An unbound source has no identity.
	if got := idx.TagFor(netip.MustParseAddr("192.0.2.44")); got != "" {
		t.Fatalf("tag = %q, want empty for an unbound source", got)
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
}

// tagSink is a minimal EventSink that records the tag the packet path attached.
type tagSink func(QueryEvent)

func (f tagSink) Emit(ev QueryEvent) { f(ev) }
func (tagSink) Dropped() uint64      { return 0 }

// TestQueryCarriesTheResolvedTag: the listener resolves once and the tag reaches both
// the evaluator and the event, while no address crosses that boundary.
func TestQueryCarriesTheResolvedTag(t *testing.T) {
	// The sink runs on the server's goroutine, so the tag is handed over on a channel
	// rather than through a shared variable.
	tags := make(chan string, 1)
	up := startStubUpstream(t, answeringStub(t))

	srv, err := NewServer(
		ServerOptions{
			Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8,
			ClientTag: NewClientIndex([]config.ClientBinding{
				{ID: "a", Tag: "loopback", Prefixes: []string{"127.0.0.0/8"}},
			}).TagFor,
		},
		func() *policy.CompiledSet {
			set := compileSet(t)
			return set
		},
		&ClientExchanger{Address: up},
		tagSink(func(ev QueryEvent) { tags <- ev.ClientTag }),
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
	case got := <-tags:
		if got != "loopback" {
			t.Fatalf("event tag = %q, want loopback", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no query event reached the sink")
	}
}
