package dns

import (
	"context"
	"fmt"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

// Pool is the upstream connection pool. miekg/dns dials a fresh socket per query
// and `Exchange` never reuses it (ADR-0001 gap 3), so a forwarding proxy pays a
// connect, an ARP/socket setup and a teardown on every allowed name. The pool keeps
// up to `size` connections PER TRANSPORT to one upstream address and reuses them
// through `ExchangeWithConnContext`.
//
// size is per transport (contract D15(a)): size=4 allows up to 4 UDP AND up to 4 TCP
// connections, so a busy UDP path cannot eat the headroom a truncation retry needs.
// The worst case is 2*size sockets per upstream, and only while retries are in
// flight — a normal run opens no TCP connections at all.
//
// Bounds: at most `size` exchanges in flight per transport; the (size+1)th waits for
// a free slot or its context deadline. Nothing here is unbounded, and a failed
// exchange drops the connection rather than returning it, so one broken socket
// cannot poison the pool.
type Pool struct {
	addr    string
	timeout time.Duration

	slots map[string]chan struct{}
	// free is one list per network: a connection is bound to the transport it was
	// dialled on, so a pooled UDP socket must never serve a TCP exchange. Mixing
	// them silently degrades the TC fallback into "ask again over UDP".
	free map[string]chan *mdns.Conn

	mu        sync.Mutex
	dial      int
	reuse     int
	discarded int
}

// NewPool builds a pool of at most size connections to addr. size < 1 is an error.
func NewPool(addr string, size int, timeout time.Duration) (*Pool, error) {
	if addr == "" {
		return nil, fmt.Errorf("dns: pool needs an upstream address")
	}
	if size < 1 {
		return nil, fmt.Errorf("dns: pool size must be >= 1, got %d", size)
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &Pool{
		addr:    addr,
		timeout: timeout,
		slots: map[string]chan struct{}{
			"udp": make(chan struct{}, size),
			"tcp": make(chan struct{}, size),
		},
		free: map[string]chan *mdns.Conn{
			"udp": make(chan *mdns.Conn, size),
			"tcp": make(chan *mdns.Conn, size),
		},
	}, nil
}

// Dials, Reuses and Discarded report pool behaviour: how many connections were
// created, how many exchanges ran on a reused connection, and how many were thrown
// away after a failure. They are the counters that make reuse visible.
func (p *Pool) Dials() int     { p.mu.Lock(); defer p.mu.Unlock(); return p.dial }
func (p *Pool) Reuses() int    { p.mu.Lock(); defer p.mu.Unlock(); return p.reuse }
func (p *Pool) Discarded() int { p.mu.Lock(); defer p.mu.Unlock(); return p.discarded }

// Exchange implements Exchanger over the pool.
func (p *Pool) Exchange(ctx context.Context, req *mdns.Msg, proto Protocol) (*mdns.Msg, string, error) {
	network, err := networkFor(proto)
	if err != nil {
		return nil, "", err
	}

	select {
	case p.slots[network] <- struct{}{}:
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
	defer func() { <-p.slots[network] }()

	conn, reused, err := p.take(network)
	if err != nil {
		return nil, "", err
	}

	deadline := time.Now().Add(p.timeout)
	_ = conn.SetDeadline(deadline)

	resp, _, err := p.client().ExchangeWithConnContext(ctx, req, conn)
	if err != nil {
		// A failed exchange may have left the socket unusable; drop it rather than
		// handing a poisoned connection to the next query.
		_ = conn.Close()
		p.mu.Lock()
		p.discarded++
		p.mu.Unlock()
		return nil, "", err
	}

	if reused {
		p.mu.Lock()
		p.reuse++
		p.mu.Unlock()
	}
	p.give(network, conn)
	return resp, p.addr, nil
}

// networkFor maps a Protocol to the transport it must run on. An unknown protocol is
// an error, never a silent downgrade to UDP: a connection's transport is part of its
// identity, and guessing is how a DoT request ends up resolved in plaintext (D14's
// class).
func networkFor(proto Protocol) (string, error) {
	switch proto {
	case ProtoUDP:
		return "udp", nil
	case ProtoTCP:
		return "tcp", nil
	default:
		return "", fmt.Errorf("dns: unsupported transport %d for the upstream pool", proto)
	}
}

// client is the miekg client used for every exchange. Net is empty because the
// connection is already dialled by the pool.
func (p *Pool) client() *mdns.Client {
	return &mdns.Client{Timeout: p.timeout}
}

// take returns a pooled connection, dialling one when the free list is empty.
func (p *Pool) take(network string) (*mdns.Conn, bool, error) {
	select {
	case conn := <-p.free[network]:
		return conn, true, nil
	default:
	}

	conn, err := mdns.DialTimeout(network, p.addr, p.timeout)
	if err != nil {
		return nil, false, fmt.Errorf("dns: dialing upstream %s: %w", p.addr, err)
	}
	p.mu.Lock()
	p.dial++
	p.mu.Unlock()
	return conn, false, nil
}

// give returns a healthy connection to the free list, or closes it when the pool is
// already full (which can happen if this one was out while another was returned).
func (p *Pool) give(network string, conn *mdns.Conn) {
	select {
	case p.free[network] <- conn:
	default:
		_ = conn.Close()
	}
}

// Close releases every idle connection.
func (p *Pool) Close() error {
	for _, ch := range p.free {
		for drained := false; !drained; {
			select {
			case conn := <-ch:
				_ = conn.Close()
			default:
				// `break` inside a select leaves the select, not the loop; this is
				// the exit condition.
				drained = true
			}
		}
	}
	return nil
}
