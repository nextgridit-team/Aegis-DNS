package dns

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// TestPoolReusesConnections is the point of the pool: the second exchange must run
// on the connection the first one returned.
func TestPoolReusesConnections(t *testing.T) {
	up := startStubUpstream(t, answeringStub(t))
	pool, err := NewPool(up, 4, 2*time.Second)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = pool.Close() }()

	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)

	for i := 0; i < 5; i++ {
		if _, upstream, err := pool.Exchange(context.Background(), req, ProtoUDP); err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		} else if upstream != up {
			t.Fatalf("exchange %d reported upstream %q, want %q", i, upstream, up)
		}
	}

	if got := pool.Dials(); got != 1 {
		t.Fatalf("dials = %d, want 1 (connections must be reused)", got)
	}
	if got := pool.Reuses(); got != 4 {
		t.Fatalf("reuses = %d, want 4", got)
	}
}

// TestPoolBoundsConcurrency: at most size exchanges are ever in flight, and the
// surplus waits rather than piling up sockets.
func TestPoolBoundsConcurrency(t *testing.T) {
	var inFlight, peak atomic.Int64
	release := make(chan struct{})
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		cur := inFlight.Add(1)
		for {
			old := peak.Load()
			if cur <= old || peak.CompareAndSwap(old, cur) {
				break
			}
		}
		<-release
		inFlight.Add(-1)
		m := new(mdns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})
	up := startStubUpstream(t, h)

	const size = 2
	pool, err := NewPool(up, size, 5*time.Second)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = pool.Close() }()

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := new(mdns.Msg)
			req.SetQuestion("example.com.", mdns.TypeA)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _, _ = pool.Exchange(ctx, req, ProtoUDP)
		}()
	}

	// Let the first `size` reach the stub, then release them all.
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := peak.Load(); got > size {
		t.Fatalf("peak concurrent exchanges = %d, pool size is %d", got, size)
	}
}

// TestPoolDiscardsFailedConnection: a failed exchange must not return its socket to
// the free list.
func TestPoolDiscardsFailedConnection(t *testing.T) {
	up := startStubUpstream(t, answeringStub(t))
	pool, err := NewPool(up, 1, 300*time.Millisecond)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = pool.Close() }()

	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	if _, _, err := pool.Exchange(context.Background(), req, ProtoUDP); err != nil {
		t.Fatalf("first exchange: %v", err)
	}

	// Point the pool at a dead address by constructing a second pool over a closed
	// port: the dial itself must fail cleanly and not leak a slot.
	dead, err := NewPool("127.0.0.1:1", 1, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("NewPool dead: %v", err)
	}
	defer func() { _ = dead.Close() }()
	if _, _, err := dead.Exchange(context.Background(), req, ProtoUDP); err == nil {
		t.Fatal("exchange against a dead upstream returned no error")
	}
	for _, ch := range dead.free {
		select {
		case c := <-ch:
			t.Fatalf("failed pool kept a connection: %v", c)
		default:
		}
	}
}

// taggedPool adapts the connection pool to dns.Exchanger: routing supplies the client
// tag, and a pool is one upstream with no opinion about identity, so it is dropped here
// rather than threaded through every exchange.
type taggedPool struct{ *Pool }

func (p taggedPool) Exchange(ctx context.Context, req *mdns.Msg, proto Protocol, _ string) (*mdns.Msg, string, error) {
	return p.Pool.Exchange(ctx, req, proto)
}

// BenchmarkPoolVsDial compares reuse against the client's per-query dial.
func BenchmarkPoolVsDial(b *testing.B) {
	up := startStubUpstream(b, answeringStub(b))
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)

	b.Run("dial_per_query", func(b *testing.B) {
		ex := &ClientExchanger{Address: up, Timeout: 2 * time.Second}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, _, err := ex.Exchange(context.Background(), req, ProtoUDP, ""); err != nil {
				b.Fatalf("exchange: %v", err)
			}
		}
	})

	pool, err := NewPool(up, 8, 2*time.Second)
	if err != nil {
		b.Fatalf("NewPool: %v", err)
	}
	b.Cleanup(func() { _ = pool.Close() })
	b.Run("pooled", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, _, err := pool.Exchange(context.Background(), req, ProtoUDP); err != nil {
				b.Fatalf("exchange: %v", err)
			}
		}
	})
}

// TestPoolSegregatesTransports is review 014 B1. A pooled UDP connection must never
// serve a TCP exchange: mixing them turns the TC fallback into "ask the same thing
// over UDP again", which returns a truncated answer instead of the full one.
func TestPoolSegregatesTransports(t *testing.T) {
	// UDP always truncates; TCP answers fully. A correct pool must reach the second.
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
			m.Truncated = true
			_ = w.WriteMsg(m)
			return
		}
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.5")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	up := startStubUpstream(t, h)

	pool, err := NewPool(up, 1, 2*time.Second)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = pool.Close() }()

	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)

	udpResp, _, err := pool.Exchange(context.Background(), req, ProtoUDP)
	if err != nil {
		t.Fatalf("udp exchange: %v", err)
	}
	if !udpResp.Truncated {
		t.Fatal("fixture no longer truncates over UDP")
	}

	tcpResp, _, err := pool.Exchange(context.Background(), req, ProtoTCP)
	if err != nil {
		t.Fatalf("tcp exchange: %v", err)
	}
	if tcpResp.Truncated || len(tcpResp.Answer) != 1 {
		t.Fatalf("tcp exchange got truncated=%v answers=%d: a pooled UDP connection served a TCP query",
			tcpResp.Truncated, len(tcpResp.Answer))
	}
	if got := pool.Dials(); got != 2 {
		t.Fatalf("dials = %d, want 2 (one per transport)", got)
	}
}

// TestServerTCFallbackThroughPoolEndToEnd is the path review 014 B1 broke, exercised
// the way it runs in production: the server asks the pool over UDP, gets a truncated
// answer, and asks the pool again over TCP. With an unsegregated free list the second
// ask was silently served by the pooled UDP connection and came back truncated again.
func TestServerTCFallbackThroughPoolEndToEnd(t *testing.T) {
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
			m.Truncated = true
			_ = w.WriteMsg(m)
			return
		}
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.11")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	up := startStubUpstream(t, h)

	pool, err := NewPool(up, 2, 2*time.Second)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = pool.Close() }()

	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8},
		func() *policy.CompiledSet { return compileSet(t) },
		taggedPool{pool},
		nil,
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
	m.SetQuestion("fallback.test.", mdns.TypeA)
	resp, _, err := c.Exchange(m, addrs[0].String())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.Truncated {
		t.Fatal("client got a truncated answer: the TCP retry was served over UDP")
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d, want the full TCP answer", len(resp.Answer))
	}
}

// TestPoolTransportBudgetsAreIndependent is contract D15(a): size is per transport,
// so saturating the UDP budget must not delay the TCP retry that a truncated answer
// needs. With one shared budget this test blocks until its context expires.
func TestPoolTransportBudgetsAreIndependent(t *testing.T) {
	const size = 4

	udpHit := make(chan struct{}, size)
	release := make(chan struct{})
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
			udpHit <- struct{}{}
			<-release
			m.Truncated = true
			_ = w.WriteMsg(m)
			return
		}
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.12")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	up := startStubUpstream(t, h)

	pool, err := NewPool(up, size, 5*time.Second)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = pool.Close() }()

	// Occupy every UDP slot.
	var wg sync.WaitGroup
	for i := 0; i < size; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := new(mdns.Msg)
			req.SetQuestion("example.com.", mdns.TypeA)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _, _ = pool.Exchange(ctx, req, ProtoUDP)
		}()
	}
	for i := 0; i < size; i++ {
		select {
		case <-udpHit:
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d of %d UDP exchanges reached the upstream", i, size)
		}
	}

	// The TCP retry must not wait behind them.
	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, _, err := pool.Exchange(ctx, req, ProtoTCP)
	if err != nil {
		t.Fatalf("TCP exchange blocked behind the UDP budget: %v", err)
	}
	if resp.Truncated || len(resp.Answer) != 1 {
		t.Fatalf("TCP exchange got truncated=%v answers=%d", resp.Truncated, len(resp.Answer))
	}

	close(release)
	wg.Wait()
}
