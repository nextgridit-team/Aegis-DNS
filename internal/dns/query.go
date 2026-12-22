package dns

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// QueryEvent is the engine's fact about one answered query (ADR-0007 §2). It is
// deliberately not a wire type: it carries no json tags, and the sink maps it onto
// events.Event, the only shape that reaches SSE, retrieval or MCP.
type QueryEvent struct {
	At        time.Time
	ClientTag string
	// ClientID is the binding id the source address resolved to, empty when no binding
	// matched. It is what the query log's client filters and the detection pillar's
	// findings key on; it is recorded beside the tag, never instead of it, and it is
	// the only id the event carries — the address itself does not cross into storage.
	ClientID   string
	ClientIP   netip.Addr
	Name       string
	QType      uint16
	QClass     uint16
	Protocol   Protocol
	Rcode      int
	Action     policy.Action
	RuleID     string
	Generation uint64
	FromCache  bool
	Upstream   string
	Truncated  bool
	Elapsed    time.Duration
	// Detail mirrors Resolution.Detail: "not_published" or "load_failed" when the answer
	// did not come from a live generation (D24(a)).
	Detail string
}

// EventSink publishes facts without the data plane depending on the management
// plane. Emit is non-blocking, drops the newest event when full, never panics and is
// safe for concurrent use; it is called after the response is written.
type EventSink interface {
	Emit(ev QueryEvent)
	Dropped() uint64
}

// resolve runs one query end to end and returns the message to send back.
func (s *Server) resolve(ctx context.Context, r *mdns.Msg, proto Protocol, client netip.Addr) *mdns.Msg {
	start := time.Now()
	resp := new(mdns.Msg)
	resp.SetReply(r)
	resp.RecursionAvailable = true

	if len(r.Question) != 1 {
		resp.Rcode = mdns.RcodeFormatError
		return resp
	}
	q := r.Question[0]

	// Resolve identity once, before any other decision (D38(b)): the same tag then
	// reaches the policy evaluation, the route selection that follows in a later
	// slice, the event and the log line, so two resolutions cannot disagree. The id
	// comes from the same resolution as the tag — one table, one walk — so a reload
	// can never hand the event a tag from one index and an id from another.
	resolved := ClientResolution{}
	if resolve := s.clientResolve.Load(); resolve != nil {
		resolved = (*resolve)(client)
	}
	tag := resolved.Tag
	if tag == "" {
		// D44: an unbound source is visible as a count. This is the one place a query's
		// identity is decided, so it is the only place the counter can be incremented
		// without a second definition of "unbound".
		s.unbound.Add(1)
	}

	// Two pre-publication states, not one (D24(a)). An empty directory has no policy to
	// enforce, so allow-on-nil stands (D13). A refused candidate means policy exists and
	// is not in force: answering NOERROR there claims a name is clean when it was never
	// checked, which a security product may not do — SERVFAIL, and say so.
	set := s.sets()
	if set == nil && s.loadState != nil {
		if rcode, detail := prePublication(s.loadState()); rcode != 0 {
			resp.Rcode = rcode
			if s.sink != nil {
				s.sink.Emit(QueryEvent{
					At: start, Name: strings.TrimSuffix(strings.ToLower(q.Name), "."),
					QType: q.Qtype, QClass: q.Qclass, Protocol: proto, ClientIP: client,
					ClientTag: tag,
					ClientID:  resolved.ID,
					Rcode:     rcode, Elapsed: time.Since(start),
					Detail: detail,
				})
			}
			return resp
		}
	}

	do := false
	if opt := r.IsEdns0(); opt != nil {
		do = opt.Do()
	}
	in := policy.MatchInput{
		ClientTag: tag,
		// The source address the listener answered, unmapped: the shipped
		// listener binds a wildcard address, which reports an IPv4 peer as the
		// 4-in-6 form, and Prefix.Contains is family-strict — the same reason
		// TagFor unmaps before matching a binding (identity.go). Network scope
		// is decided by this address, not by the tag: the two may agree or
		// disagree, and each scope stands on its own.
		SourceAddr: client.Unmap(),
		QName:      strings.TrimSuffix(strings.ToLower(q.Name), "."),
		QType:      q.Qtype,
		QClass:     q.Qclass,
		DO:         do,
		Now:        start,
	}
	ev := QueryEvent{
		At:        start,
		Name:      in.QName,
		QType:     q.Qtype,
		QClass:    q.Qclass,
		Protocol:  proto,
		ClientTag: tag,
		ClientID:  resolved.ID,
		ClientIP:  client,
	}

	ev.Elapsed = time.Since(start)

	var dec policy.Evaluation
	if s.bypassPolicy {
		// Criterion 9(i) baseline: measure the forwarding path with no policy work.
		dec = policy.Evaluation{Action: policy.ActionAllow}
	} else {
		dec = policy.Evaluate(set, in)
	}
	ev.Action = dec.Action
	ev.RuleID = dec.RuleID
	ev.Generation = dec.Generation

	switch dec.Action {
	case policy.ActionNXDomain:
		resp.Rcode = mdns.RcodeNameError
	case policy.ActionNoData:
		resp.Rcode = mdns.RcodeSuccess
	default:
		s.answer(ctx, r, resp, &ev, in)
	}

	// D50: a tagged query that ends SERVFAIL with no upstream reached is a routing miss —
	// either no route covered it or the route's upstreams all failed. Both are invisible
	// without the count, and an upstream that answered SERVFAIL is not a miss (it set
	// ev.Upstream).
	if tag != "" && resp.Rcode == mdns.RcodeServerFailure && ev.Upstream == "" {
		s.routeMisses.Add(1)
	}

	// EDNS0 is applied last, and any OPT inherited from the upstream is removed
	// first: RFC 6891 allows exactly one OPT per message, and forwarding copies the
	// upstream's Extra section verbatim.
	if opt := r.IsEdns0(); opt != nil {
		resp.Extra = stripOPT(resp.Extra)
		size := opt.UDPSize()
		if size > s.opts.UDPSize {
			size = s.opts.UDPSize
		}
		if size < 512 {
			size = 512
		}
		resp.SetEdns0(size, opt.Do())
	}

	// A datagram larger than the client's receive buffer is not an answer: the stub
	// either drops it or the IP layer fragments it, and no retry follows. RFC 1035
	// §4.2.1 says such a response must come back truncated instead, so the client
	// asks again over TCP. The cut happens here, on a copy — the answer the cache
	// stored above is the complete one, so TCP and larger-buffer clients still get
	// every record.
	if proto == ProtoUDP {
		resp = truncateForClient(resp, s.udpPayloadCeiling(r))
	}

	ev.Rcode = resp.Rcode
	ev.Truncated = resp.Truncated
	ev.Elapsed = time.Since(start)
	if s.sink != nil {
		s.sink.Emit(ev)
	}
	return resp
}

// stripOPT returns extra without any OPT record, so the negotiated one is the only
// one in the message.
func stripOPT(extra []mdns.RR) []mdns.RR {
	out := extra[:0]
	for _, rr := range extra {
		if rr.Header().Rrtype == mdns.TypeOPT {
			continue
		}
		out = append(out, rr)
	}
	return out
}

// answer serves an allowed question from the cache, or forwards it and caches the
// result. A cache hit is not an upstream answer, so Upstream stays empty.
func (s *Server) answer(ctx context.Context, req, resp *mdns.Msg, ev *QueryEvent, in policy.MatchInput) {
	key := cacheKey{name: in.QName, qtype: in.QType, qclass: in.QClass, do: in.DO}
	// The view is part of the key: a name routed to the internal server for one client
	// and to the public resolver for another has two correct answers, and an entry
	// stored under the name alone would hand whichever arrived first to both.
	if vs, ok := s.ex.(ViewSelector); ok {
		key.view = vs.CacheView(req, in.ClientTag)
	}

	// The cache pointer is swapped on reload (D25(a)), so it is read once per query.
	cache := s.cache.Load()
	if cache != nil {
		if ans, rcode, ok := cache.Get(key, in.Now); ok {
			resp.Rcode = rcode
			resp.Answer = ans
			ev.FromCache = true
			return
		}
	}

	s.forward(ctx, req, resp, ev)
	// A truncated response is a partial answer: caching it would serve the same
	// partial record set to the next client with TC cleared, which reads as a
	// complete answer. Only complete responses are stored.
	if !resp.Truncated && (resp.Rcode == mdns.RcodeSuccess || resp.Rcode == mdns.RcodeNameError) {
		if cache != nil {
			cache.Put(key, resp.Rcode, resp.Answer, in.Now)
		}
	}
}

// forward proxies an allowed query upstream, retrying once over TCP when the UDP
// answer came back truncated (miekg/dns does not do this itself — ADR-0001 gap 2).
func (s *Server) forward(ctx context.Context, req, resp *mdns.Msg, ev *QueryEvent) {
	env, upstream, err := s.ex.Exchange(ctx, req, ev.Protocol, ev.ClientTag)
	if err != nil {
		resp.Rcode = mdns.RcodeServerFailure
		return
	}
	ev.Upstream = upstream
	if env.Truncated && ev.Protocol == ProtoUDP {
		// Exactly one retry. A stub that truncates on both transports returns the
		// truncated answer, not a loop.
		s.tcpRetries.Add(1)
		if tcp, tcpUpstream, terr := s.ex.Exchange(ctx, req, ProtoTCP, ev.ClientTag); terr == nil {
			env, ev.Upstream = tcp, tcpUpstream
		}
	}
	resp.Rcode = env.Rcode
	resp.Answer = env.Answer
	resp.Ns = env.Ns
	resp.Extra = append(resp.Extra[:0], env.Extra...)
	resp.Truncated = env.Truncated
}

// handle is the ServeMux entry point: it applies the in-flight bound, resolves, and
// writes exactly one response.
func (s *Server) handle(w mdns.ResponseWriter, r *mdns.Msg) {
	// mdns hands UDP peers over as *net.UDPAddr; anything else is a stream.
	proto := ProtoTCP
	if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
		proto = ProtoUDP
	}

	// Non-blocking acquire: a full server sheds, it never queues.
	if !s.acquire() {
		s.shed.Add(1)
		msg := new(mdns.Msg)
		msg.SetRcode(r, mdns.RcodeServerFailure)
		_ = w.WriteMsg(msg)
		return
	}
	defer s.release()

	ctx, cancel := context.WithTimeout(context.Background(), s.opts.ReadTimeout+s.opts.WriteTimeout)
	defer cancel()

	var client netip.Addr
	if ap, ok := w.RemoteAddr().(*net.UDPAddr); ok {
		client, _ = netip.AddrFromSlice(ap.IP)
	} else if ap, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		client, _ = netip.AddrFromSlice(ap.IP)
	}

	resp := s.resolve(ctx, r, proto, client)
	_ = w.WriteMsg(resp)
}

func (s *Server) acquire() bool {
	limit := int64(s.opts.MaxInflight)
	for {
		cur := s.inflight.Load()
		if cur >= limit {
			return false
		}
		if s.inflight.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (s *Server) release() {
	for {
		cur := s.inflight.Load()
		if cur == 0 {
			return
		}
		if s.inflight.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}
