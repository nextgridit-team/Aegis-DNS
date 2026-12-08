package dns

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

func testCache() *Cache {
	return NewCache(4, 5*time.Second, time.Hour, 30*time.Second)
}

func record(t *testing.T, s string) mdns.RR {
	t.Helper()
	rr, err := mdns.NewRR(s)
	if err != nil {
		t.Fatalf("rr %q: %v", s, err)
	}
	return rr
}

func TestCacheClampsAndRewritesTTL(t *testing.T) {
	c := testCache()
	now := time.Now()
	k := cacheKey{name: "a.test", qtype: mdns.TypeA, qclass: mdns.ClassINET}

	// A 1s record is raised to the 5s floor; a 48h record is cut to the 1h ceiling.
	c.Put(k, mdns.RcodeSuccess, []mdns.RR{record(t, "a.test. 1 IN A 192.0.2.1")}, now)
	got, rcode, ok := c.Get(k, now)
	if !ok || rcode != mdns.RcodeSuccess {
		t.Fatal("fresh entry missed")
	}
	if ttl := got[0].Header().Ttl; ttl != 5 {
		t.Fatalf("minutes-clamped ttl = %d, want 5", ttl)
	}

	k2 := cacheKey{name: "b.test", qtype: mdns.TypeA, qclass: mdns.ClassINET}
	c.Put(k2, mdns.RcodeSuccess, []mdns.RR{record(t, "b.test. 172800 IN A 192.0.2.2")}, now)
	got, _, _ = c.Get(k2, now)
	if ttl := got[0].Header().Ttl; ttl != 3600 {
		t.Fatalf("clamped ttl = %d, want 3600", ttl)
	}

	// Half the window later the remaining TTL is lower but the record is still served.
	got, _, ok = c.Get(k, now.Add(2*time.Second))
	if !ok {
		t.Fatal("entry expired early")
	}
	if ttl := got[0].Header().Ttl; ttl != 3 {
		t.Fatalf("remaining ttl = %d, want 3", ttl)
	}

	// Past expiry it is gone.
	if _, _, ok := c.Get(k, now.Add(10*time.Second)); ok {
		t.Fatal("expired entry was served")
	}
}

func TestCacheKeyIncludesDOAndQType(t *testing.T) {
	c := testCache()
	now := time.Now()
	base := cacheKey{name: "a.test", qtype: mdns.TypeA, qclass: mdns.ClassINET}
	c.Put(base, mdns.RcodeSuccess, []mdns.RR{record(t, "a.test. 60 IN A 192.0.2.1")}, now)

	do := base
	do.do = true
	if _, _, ok := c.Get(do, now); ok {
		t.Fatal("DO=1 was served from a DO=0 entry")
	}
	other := base
	other.qtype = mdns.TypeAAAA
	if _, _, ok := c.Get(other, now); ok {
		t.Fatal("AAAA was served from an A entry")
	}
}

func TestCacheNegativeEntries(t *testing.T) {
	c := testCache()
	now := time.Now()
	k := cacheKey{name: "nx.test", qtype: mdns.TypeA, qclass: mdns.ClassINET}
	c.Put(k, mdns.RcodeNameError, nil, now)

	_, rcode, ok := c.Get(k, now)
	if !ok || rcode != mdns.RcodeNameError {
		t.Fatalf("negative entry: ok=%v rcode=%d", ok, rcode)
	}
	if _, _, ok := c.Get(k, now.Add(31*time.Second)); ok {
		t.Fatal("negative entry outlived negative_ttl")
	}
}

func TestCacheIsBounded(t *testing.T) {
	c := NewCache(4, time.Second, time.Hour, time.Minute)
	now := time.Now()
	for i := 0; i < 50; i++ {
		k := cacheKey{name: string(rune('a'+i%26)) + ".test", qtype: mdns.TypeA, qclass: mdns.ClassINET}
		c.Put(k, mdns.RcodeSuccess, []mdns.RR{record(t, "x.test. 60 IN A 192.0.2.1")}, now)
	}
	c.mu.RLock()
	n := len(c.entries)
	c.mu.RUnlock()
	if n > 4 {
		t.Fatalf("cache holds %d entries, max is 4", n)
	}
}

func TestCacheDisabledWhenMaxEntriesZero(t *testing.T) {
	c := NewCache(0, time.Second, time.Hour, time.Minute)
	now := time.Now()
	k := cacheKey{name: "a.test", qtype: mdns.TypeA, qclass: mdns.ClassINET}
	c.Put(k, mdns.RcodeSuccess, []mdns.RR{record(t, "a.test. 60 IN A 192.0.2.1")}, now)
	if _, _, ok := c.Get(k, now); ok {
		t.Fatal("disabled cache served a hit")
	}
}

// TestServerServesSecondQueryFromCache is the integration half: the second identical
// query is answered without contacting the upstream, and the event says so.
func TestServerServesSecondQueryFromCache(t *testing.T) {
	var upstreamHits atomic.Int64
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		upstreamHits.Add(1)
		m := new(mdns.Msg)
		m.SetReply(r)
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.7")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	up := startStubUpstream(t, h)
	sink := &recordingSink{}

	cache := NewCache(100, time.Second, time.Hour, time.Minute)
	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 8, Cache: cache},
		func() *policy.CompiledSet { return compileSet(t) },
		&ClientExchanger{Address: up},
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

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	ask := func() *mdns.Msg {
		m := new(mdns.Msg)
		m.SetQuestion("cached.test.", mdns.TypeA)
		resp, _, err := c.Exchange(m, addrs[0].String())
		if err != nil {
			t.Fatalf("exchange: %v", err)
		}
		return resp
	}

	first := ask()
	second := ask()

	if got := upstreamHits.Load(); got != 1 {
		t.Fatalf("upstream contacted %d times, want 1 (second answer from cache)", got)
	}
	if len(first.Answer) != 1 || len(second.Answer) != 1 {
		t.Fatalf("answers: first=%d second=%d", len(first.Answer), len(second.Answer))
	}
	if cache.Hits() != 1 || cache.Misses() != 1 {
		t.Fatalf("cache hits=%d misses=%d, want 1/1", cache.Hits(), cache.Misses())
	}
	ev := sink.last(t)
	if !ev.FromCache {
		t.Fatal("second query's event does not report FromCache")
	}
	if ev.Upstream != "" {
		t.Fatalf("cache hit reported upstream %q; that field is reserved for forwarded answers", ev.Upstream)
	}
}

// TestServerDoesNotCacheTruncatedResponses pins that a truncated upstream
// answer is partial, so caching it would serve the same partial records to the next
// client with TC cleared — a partial answer wearing a complete answer's flag.
func TestServerDoesNotCacheTruncatedResponses(t *testing.T) {
	// Truncates on both transports, so the server's one TCP retry also comes back
	// truncated and the response it forwards is genuinely partial.
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		m.Truncated = true
		m.Answer = append(m.Answer, record(t, r.Question[0].Name+" 60 IN A 192.0.2.9"))
		_ = w.WriteMsg(m)
	})
	up := startStubUpstream(t, h)

	cache := NewCache(100, time.Second, time.Hour, time.Minute)
	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8, Cache: cache},
		func() *policy.CompiledSet { return compileSet(t) },
		&ClientExchanger{Address: up},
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
	ask := func() *mdns.Msg {
		m := new(mdns.Msg)
		m.SetQuestion("partial.test.", mdns.TypeA)
		resp, _, err := c.Exchange(m, addrs[0].String())
		if err != nil {
			t.Fatalf("exchange: %v", err)
		}
		return resp
	}

	first := ask()
	second := ask()

	if !first.Truncated {
		t.Fatal("first response is not truncated; the fixture no longer produces a truncated first answer, so this test can no longer tell the two paths apart")
	}
	if !second.Truncated {
		t.Fatal("second response lost the TC bit: a partial answer was served from cache as complete")
	}
	if cache.Hits() != 0 {
		t.Fatalf("cache hits = %d, want 0 (truncated answers must not be stored)", cache.Hits())
	}
}

// TestCacheSwapUnderLoadIsRaceFree is D27(c): a cache rebuild must not tear an exchange
// that is already running. The pointer is read once per query, so an exchange finishes
// against the instance it started with; this test makes the race detector say so.
func TestCacheSwapUnderLoadIsRaceFree(t *testing.T) {
	up := startStubUpstream(t, answeringStub(t))
	first := NewCache(100, time.Second, time.Hour, time.Minute)
	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 64, Cache: first},
		func() *policy.CompiledSet { return compileSet(t) },
		&ClientExchanger{Address: up},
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

	stop := make(chan struct{})
	swapDone := make(chan struct{})
	go func() {
		defer close(swapDone)
		for {
			select {
			case <-stop:
				return
			default:
				srv.SetCache(NewCache(100, time.Second, time.Hour, time.Minute))
			}
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
			for j := 0; j < 20; j++ {
				m := new(mdns.Msg)
				m.SetQuestion("example.com.", mdns.TypeA)
				resp, _, err := c.Exchange(m, addrs[0].String())
				if err != nil {
					t.Errorf("exchange: %v", err)
					return
				}
				if resp.Rcode != mdns.RcodeSuccess {
					t.Errorf("rcode = %d during a cache swap", resp.Rcode)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(stop)
	<-swapDone
}
