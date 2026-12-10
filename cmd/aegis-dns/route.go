package main

// Route selection (D24(c), tag-scoped by D38(b) and M1.5 criterion 3).
//
// A question is routed in two passes over the configured routes, in config order:
//
//	1. routes whose Clients name the question's client tag;
//	2. routes with no Clients (the unscoped routes, which apply to every client).
//
// Within a pass the first route whose Zones (suffix) and QTypes match wins, and its
// Upstreams are tried in the listed order. There is no fall-through: a route that
// matches but whose upstreams all fail is SERVFAIL, never "try the next route".
//
// A question that carries a tag and matches neither pass is SERVFAIL, because the
// operator has said where tagged clients' queries go and none of it covers this one;
// answering from a default would be the silent widening the reload guard refuses. A
// question with no tag — an unbound source — that matches no unscoped route keeps M1's
// behaviour: every enabled upstream, in configured order. A config with no routes at all
// has no routing table to disobey, so both cases use that default.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
)

// errNoRoute is the SERVFAIL reason for a tagged question the route table does not
// cover. It is an error rather than an empty upstream list so the answer path cannot
// mistake it for "nothing matched, use the default".
var errNoRoute = errors.New("dns: no route covers this client tag and name")

type router struct {
	mu     sync.RWMutex
	pools  map[string]*dns.Pool
	addrs  map[string]string // upstream name -> host:port, for the cache view key
	order  []string          // every enabled upstream, in configured order
	routes []config.Route    // first match wins, tag scope first
}

func newRouter(cfg config.Config) (*router, error) {
	r := &router{pools: map[string]*dns.Pool{}, addrs: map[string]string{}, routes: cfg.Routes}
	for _, u := range cfg.Upstreams {
		if !u.Enabled {
			continue
		}
		pool, err := dns.NewPool(u.Address, u.PoolSize, u.Timeout)
		if err != nil {
			return nil, fmt.Errorf("upstream %q: %w", u.Name, err)
		}
		r.pools[u.Name] = pool
		r.addrs[u.Name] = u.Address
		r.order = append(r.order, u.Name)
	}
	if len(r.order) == 0 {
		return nil, fmt.Errorf("config: no enabled upstream")
	}
	return r, nil
}

// Exchange implements dns.Exchanger over the selected upstreams.
// Rebuild swaps in a new config's upstreams and routes. The old pools are closed, so a
// connection is never reused across a config the operator has replaced.
func (r *router) Rebuild(cfg config.Config) error {
	next, err := newRouter(cfg)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.pools, r.addrs, r.order, r.routes = next.pools, next.addrs, next.order, next.routes
	r.mu.Unlock()
	return nil
}

// CacheView implements dns.ViewSelector: it names the upstream set this question and
// client tag would reach, so the answer cache can keep one entry per view rather than
// one per name. It answers from the same route table Exchange uses, so the two cannot
// disagree about which view a cached answer belongs to.
//
// The addresses, not the upstream names, are in the key: a reload that repoints a name
// at a different server is a different view, and an entry cached against the old
// address must not be served under it.
func (r *router) CacheView(req *mdns.Msg, tag string) string {
	r.mu.RLock()
	order, routes, addrs := r.order, r.routes, r.addrs
	r.mu.RUnlock()
	upstreams, covered := candidates(routes, order, req, tag)
	if !covered {
		return "no-route"
	}
	var b strings.Builder
	for i, name := range upstreams {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(addrs[name])
	}
	return b.String()
}

func (r *router) Exchange(ctx context.Context, req *mdns.Msg, proto dns.Protocol, tag string) (*mdns.Msg, string, error) {
	r.mu.RLock()
	pools, order, routes := r.pools, r.order, r.routes
	r.mu.RUnlock()
	upstreams, covered := candidates(routes, order, req, tag)
	if !covered {
		return nil, "", errNoRoute
	}
	for _, name := range upstreams {
		pool, ok := pools[name]
		if !ok {
			continue
		}
		resp, upstream, err := pool.Exchange(ctx, req, proto)
		if err == nil && resp != nil {
			return resp, upstream, nil
		}
		// Try the next upstream in this route; never fall through to another route.
	}
	return nil, "", fmt.Errorf("dns: no upstream answered")
}

// candidates returns the upstream names to try, in order, for this question and client
// tag, and whether the route table covers the question at all.
func candidates(routes []config.Route, order []string, req *mdns.Msg, tag string) ([]string, bool) {
	if len(routes) == 0 {
		// No routing table: nothing to scope, so M1's default stands for every client.
		return order, true
	}
	if len(req.Question) != 1 {
		return order, true
	}
	name := strings.TrimSuffix(strings.ToLower(req.Question[0].Name), ".")
	qtype := req.Question[0].Qtype

	if tag != "" {
		for _, route := range routes {
			if routesTag(route, tag) && routeMatches(route, name, qtype) {
				return route.Upstreams, true
			}
		}
	}
	for _, route := range routes {
		if len(route.Clients) == 0 && routeMatches(route, name, qtype) {
			return route.Upstreams, true
		}
	}
	if tag != "" {
		return nil, false
	}
	return order, true
}

// routesTag reports whether the route's scope names tag. An unscoped route names no tag
// and applies to every client — but only in the second pass, so a tag-specific route is
// always preferred over it.
func routesTag(route config.Route, tag string) bool {
	for _, t := range route.Clients {
		if t == tag {
			return true
		}
	}
	return false
}

func routeMatches(route config.Route, name string, qtype uint16) bool {
	if len(route.QTypes) > 0 {
		found := false
		for _, t := range route.QTypes {
			if t == qtype {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(route.Zones) == 0 {
		return true
	}
	for _, zone := range route.Zones {
		z := strings.TrimSuffix(strings.ToLower(zone), ".")
		if name == z || strings.HasSuffix(name, "."+z) {
			return true
		}
	}
	return false
}

// Close releases every pool.
func (r *router) Close() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, pool := range r.pools {
		_ = pool.Close()
	}
	return nil
}
