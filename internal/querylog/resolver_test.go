package querylog_test

// The proof obligation for the ingest path, part (a): with the buffer full the
// resolver keeps answering and Dropped increments. It runs a real dns.Server over loopback with
// the real sink attached and a buffer that is already saturated, so nothing here is a stand-in
// for the answer path.

import (
	"context"
	"errors"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/querylog"
)

// refuser stands in for "no upstream answered": the query must still get a response, and it must
// still be recorded.
type refuser struct{}

func (refuser) Exchange(ctx context.Context, req *mdns.Msg, _ dns.Protocol, _ string) (*mdns.Msg, string, error) {
	return nil, "", errors.New("no upstream in this test")
}

func TestResolverKeepsAnsweringWithAFullQueryLog(t *testing.T) {
	sink := querylog.New(1)
	sink.Emit(event("queued.example")) // one slot, already taken: every later record drops

	srv, err := dns.NewServer(
		dns.ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 8},
		func() *policy.CompiledSet { return nil },
		refuser{},
		sink,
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

	for i := 0; i < 5; i++ {
		c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
		m := new(mdns.Msg)
		m.SetQuestion("blocked.example.", mdns.TypeA)
		if _, _, err := c.Exchange(m, addrs[0].String()); err != nil {
			t.Fatalf("query %d: %v (a full query log must not stop the resolver)", i, err)
		}
	}
	if got := sink.Dropped(); got != 5 {
		t.Fatalf("dropped = %d after five answered queries into a full buffer, want 5", got)
	}
}
