package dns

// A split-horizon configuration answers one name differently per client view: the
// internal server for the office subnet, the public resolver for guests. The routes are
// per client tag, and the answer cache is one map for the whole process, so the cache key
// has to carry the view. Without it the first client's answer is served to the second
// until the TTL expires — measured on the shipped image before this test existed, in both
// directions, with the two views reporting different upstream addresses.

import (
	"context"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// viewExchanger answers from a per-tag address and records which view each exchange
// went to, so a cache hit is visible as a missing exchange.
type viewExchanger struct {
	answers map[string]string
	hits    map[string]int
}

func (v *viewExchanger) Exchange(_ context.Context, req *mdns.Msg, _ Protocol, tag string) (*mdns.Msg, string, error) {
	v.hits[tag]++
	m := new(mdns.Msg)
	m.SetReply(req)
	rr, err := mdns.NewRR(req.Question[0].Name + " 60 IN A " + v.answers[tag])
	if err != nil {
		return nil, "", err
	}
	m.Answer = append(m.Answer, rr)
	return m, "upstream-" + tag, nil
}

func (v *viewExchanger) CacheView(_ *mdns.Msg, tag string) string { return "view:" + tag }

// TestCacheDoesNotCrossClientViews is the regression: the same name, two client tags, two
// upstream answers. The second view must not be answered from the first view's entry.
func TestCacheDoesNotCrossClientViews(t *testing.T) {
	ex := &viewExchanger{
		answers: map[string]string{"lan": "192.0.2.10", "guest": "192.0.2.20"},
		hits:    map[string]int{},
	}
	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 1232, MaxInflight: 8},
		func() *policy.CompiledSet { return compileSet(t) },
		ex, nil,
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.SetCache(NewCache(100, 5*time.Minute, time.Hour, time.Minute))
	srv.SetClientResolve(func(a netip.Addr) ClientResolution {
		if a == netip.MustParseAddr("127.0.0.1") {
			return ClientResolution{Tag: "lan", ID: "lan-box"}
		}
		return ClientResolution{Tag: "guest", ID: "guest-box"}
	})

	lan, guest := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	q := new(mdns.Msg)
	q.SetQuestion("split.corp.internal.", mdns.TypeA)

	first := srv.resolve(context.Background(), q, ProtoUDP, lan)
	if got := answerAddr(t, first); got != "192.0.2.10" {
		t.Fatalf("lan answer = %s, want 192.0.2.10", got)
	}
	second := srv.resolve(context.Background(), q, ProtoUDP, guest)
	if got := answerAddr(t, second); got != "192.0.2.20" {
		t.Fatalf("guest answer = %s, want 192.0.2.20; the guest view was served the lan view's cached answer", got)
	}
	third := srv.resolve(context.Background(), q, ProtoUDP, lan)
	if got := answerAddr(t, third); got != "192.0.2.10" {
		t.Fatalf("lan answer after the guest query = %s, want 192.0.2.10", got)
	}
	// The cache still works inside one view: three answers came from two exchanges.
	if ex.hits["lan"] != 1 || ex.hits["guest"] != 1 {
		t.Fatalf("exchanges lan=%d guest=%d, want one per view", ex.hits["lan"], ex.hits["guest"])
	}
}

func answerAddr(t *testing.T, m *mdns.Msg) string {
	t.Helper()
	if m == nil || len(m.Answer) == 0 {
		t.Fatalf("no answer in %v", m)
	}
	a, ok := m.Answer[0].(*mdns.A)
	if !ok {
		t.Fatalf("answer is %T, want *mdns.A", m.Answer[0])
	}
	return a.A.String()
}
