package dns

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// bigAnswerCount is the answer-set size the truncation tests use. Forty records is
// what a name with many addresses looks like on the wire, and it is well past a
// 512-byte datagram: the send path must cut it, not hand the client 2.5 KB it cannot
// receive.
const bigAnswerCount = 40

// manyAnswersStub answers every question with bigAnswerCount A records on distinct
// names, so compression cannot shrink the set below the datagrams under test. It
// behaves like a real upstream: over UDP it cuts the reply to the buffer the request
// advertised (512 when it has no OPT record) and sets TC, so a forwarding resolver
// retries over TCP and receives the whole answer — which is the form the send path
// under test then has to fit to its own client.
func manyAnswersStub() mdns.Handler {
	return mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		limit := mdns.MinMsgSize
		if opt := r.IsEdns0(); opt != nil {
			m.SetEdns0(4096, opt.Do())
			if int(opt.UDPSize()) > limit {
				limit = int(opt.UDPSize())
			}
		}
		for i := 0; i < bigAnswerCount; i++ {
			name := fmt.Sprintf("host-%032d.answers.big.test.", i)
			rr, err := mdns.NewRR(fmt.Sprintf("%s 60 IN A 192.0.2.%d", name, i%256))
			if err != nil {
				return
			}
			m.Answer = append(m.Answer, rr)
		}
		if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
			m.Truncate(limit)
		}
		_ = w.WriteMsg(m)
	})
}

// askUDP sends one question over UDP with the given EDNS buffer (0 = no OPT record,
// which is the implied 512-byte buffer of RFC 1035 §4.2.1).
func askUDP(t *testing.T, addr, name string, edns uint16) *mdns.Msg {
	t.Helper()
	m := new(mdns.Msg)
	m.SetQuestion(name, mdns.TypeA)
	if edns != 0 {
		m.SetEdns0(edns, false)
	}
	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("udp exchange (edns %d): %v", edns, err)
	}
	return resp
}

// packedLen is the compressed wire length of a response, which is what the client has
// to receive in one datagram.
func packedLen(t *testing.T, m *mdns.Msg) int {
	t.Helper()
	m.Compress = true
	b, err := m.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	return len(b)
}

// TestUDPResponseTruncatedToClientBuffer is the defect in its plainest form: a client
// with no OPT record may receive 512 bytes. A larger answer must come back with TC
// set and records dropped, never as an oversized datagram — and the same question
// over TCP, where no such limit applies, must still carry the whole answer.
func TestUDPResponseTruncatedToClientBuffer(t *testing.T) {
	up := startStubUpstream(t, manyAnswersStub())
	_, addr := startServer(t, ServerOptions{Addr: "127.0.0.1:0", UDPSize: 1232, MaxInflight: 64}, compileSet(t), up)

	resp := askUDP(t, addr, "big.big.test.", 0)
	if !resp.Truncated {
		t.Fatalf("512-byte client got %d answers with TC clear; an oversized datagram is discarded, so the client never retries over TCP", len(resp.Answer))
	}
	if len(resp.Answer) >= bigAnswerCount {
		t.Fatalf("truncated response still carries %d of %d answers", len(resp.Answer), bigAnswerCount)
	}
	if got := packedLen(t, resp); got > 512 {
		t.Fatalf("response is %d bytes, above the client's implied 512-byte buffer", got)
	}
	if resp.Rcode != mdns.RcodeSuccess {
		t.Fatalf("rcode = %d, want NOERROR preserved through truncation", resp.Rcode)
	}
	if len(resp.Question) != 1 || resp.Question[0].Name != "big.big.test." {
		t.Fatalf("question not echoed: %v", resp.Question)
	}

	tcp := &mdns.Client{Net: "tcp", Timeout: 2 * time.Second}
	q := new(mdns.Msg)
	q.SetQuestion("big.big.test.", mdns.TypeA)
	full, _, err := tcp.Exchange(q, addr)
	if err != nil {
		t.Fatalf("tcp exchange: %v", err)
	}
	if full.Truncated || len(full.Answer) != bigAnswerCount {
		t.Fatalf("tcp: truncated=%v answers=%d, want the full %d", full.Truncated, len(full.Answer), bigAnswerCount)
	}
}

// TestTruncatedResponseKeepsRcode pins the header half of the rule on the helper
// itself: an NXDOMAIN answer with a large authority section keeps its rcode and
// question, loses records, and leaves the message it was cut from untouched.
func TestTruncatedResponseKeepsRcode(t *testing.T) {
	m := new(mdns.Msg)
	m.SetQuestion("big.big.test.", mdns.TypeA)
	m.Response = true
	m.Rcode = mdns.RcodeNameError
	for i := 0; i < bigAnswerCount; i++ {
		m.Ns = append(m.Ns, record(t, fmt.Sprintf("host-%032d.big.test. 60 IN A 192.0.2.%d", i, i%256)))
	}

	out := truncateForClient(m, 512)
	if !out.Truncated {
		t.Fatal("truncateForClient left TC clear on an oversized message")
	}
	if out.Rcode != mdns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN preserved", out.Rcode)
	}
	if len(out.Ns) >= bigAnswerCount {
		t.Fatalf("authority section not cut: %d records", len(out.Ns))
	}
	if len(m.Ns) != bigAnswerCount {
		t.Fatalf("the source message lost records (%d of %d): truncation must not mutate what the cache holds", len(m.Ns), bigAnswerCount)
	}
}

// TestLargeBufferClientGetsFullAnswerOverUDP is the other side of the ceiling: an
// EDNS client that advertised room for the whole answer receives it, untruncated.
func TestLargeBufferClientGetsFullAnswerOverUDP(t *testing.T) {
	up := startStubUpstream(t, manyAnswersStub())
	_, addr := startServer(t, ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 64}, compileSet(t), up)

	resp := askUDP(t, addr, "big.big.test.", 4096)
	if resp.Truncated {
		t.Fatalf("client advertising 4096 got a truncated answer (%d of %d records)", len(resp.Answer), bigAnswerCount)
	}
	if len(resp.Answer) != bigAnswerCount {
		t.Fatalf("answers = %d, want %d", len(resp.Answer), bigAnswerCount)
	}
	if opt := resp.IsEdns0(); opt == nil {
		t.Fatal("response has no OPT record")
	} else if opt.UDPSize() > 4096 {
		t.Fatalf("response advertised %d, above the client's 4096", opt.UDPSize())
	}
}

// TestListenerCeilingBoundsLargerClientBuffer pins that the listener's udp_size is a
// ceiling toward the client as well: an EDNS client advertising more than the
// configured size cannot pull a datagram bigger than the listener will send.
func TestListenerCeilingBoundsLargerClientBuffer(t *testing.T) {
	up := startStubUpstream(t, manyAnswersStub())
	_, addr := startServer(t, ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 64}, compileSet(t), up)

	resp := askUDP(t, addr, "big.big.test.", 4096)
	if !resp.Truncated {
		t.Fatalf("client advertising 4096 against a 512-byte listener got %d answers with TC clear", len(resp.Answer))
	}
	if len(resp.Answer) >= bigAnswerCount {
		t.Fatalf("truncated response still carries %d of %d answers", len(resp.Answer), bigAnswerCount)
	}
	if got := packedLen(t, resp); got > 512 {
		t.Fatalf("response is %d bytes, above the listener's udp_size of 512", got)
	}
}

// TestTruncationIsNotCached is the second half of the defect: truncation is an edge
// decision for one datagram, not a property of the answer. The cache must hold the
// complete response, so the next client with a larger buffer gets every record
// without asking the upstream again.
func TestTruncationIsNotCached(t *testing.T) {
	var upstreamHits atomic.Int64
	h := manyAnswersStub()
	counting := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		upstreamHits.Add(1)
		h.ServeDNS(w, r)
	})
	up := startStubUpstream(t, counting)

	cache := NewCache(100, time.Second, time.Hour, time.Minute)
	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 64, Cache: cache},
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

	small := askUDP(t, addrs[0].String(), "big.big.test.", 0)
	if !small.Truncated {
		t.Fatal("the 512-byte client's answer was not truncated; the fixture no longer separates the two cases")
	}
	afterFirst := upstreamHits.Load()

	large := askUDP(t, addrs[0].String(), "big.big.test.", 4096)
	if large.Truncated || len(large.Answer) != bigAnswerCount {
		t.Fatalf("second client (4096): truncated=%v answers=%d, want %d — the truncated form leaked into the cache",
			large.Truncated, len(large.Answer), bigAnswerCount)
	}
	if got := upstreamHits.Load(); got != afterFirst {
		t.Fatalf("upstream contacted %d times for the second query, want 0 (the full answer must be cached)", got-afterFirst)
	}
	if cache.Hits() != 1 {
		t.Fatalf("cache hits = %d, want 1", cache.Hits())
	}
}
