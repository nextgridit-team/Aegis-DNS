package main

// Route selection by client tag (D38(b) and D24(c)). These test the selection itself; a
// drill run of the built binary shows the same thing on the wire with two upstreams.

import (
	"testing"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/config"
)

// question builds a QUERY for name/qtype.
func question(name string, qtype uint16) *mdns.Msg {
	m := new(mdns.Msg)
	m.SetQuestion(name, qtype)
	return m
}

func TestRouteSelectionByTag(t *testing.T) {
	staffRoute := config.Route{ID: "staff", Clients: []string{"staff"}, Zones: []string{"corp.test"}, Upstreams: []string{"A"}}
	guestRoute := config.Route{ID: "guest", Clients: []string{"guest"}, Zones: []string{"corp.test"}, Upstreams: []string{"B"}}
	unscoped := config.Route{ID: "default", Zones: []string{"corp.test"}, Upstreams: []string{"C"}}
	order := []string{"A", "B", "C"}
	routes := []config.Route{staffRoute, guestRoute, unscoped}

	cases := []struct {
		name    string
		tag     string
		qname   string
		qtype   uint16
		want    []string
		covered bool
		explain string
	}{
		{"staff gets its own route", "staff", "www.corp.test.", mdns.TypeA, []string{"A"}, true,
			"the tag pass wins over the unscoped route for the same zone"},
		{"guest gets its own route", "guest", "www.corp.test.", mdns.TypeA, []string{"B"}, true, ""},
		{"unbound ignores tag routes", "", "www.corp.test.", mdns.TypeA, []string{"C"}, true,
			"an unbound source is subject to unscoped routes only"},
		{"a tag with no route falls to the unscoped one", "vip", "www.corp.test.", mdns.TypeA, []string{"C"}, true, ""},
		{"a name no route covers, tagged", "staff", "elsewhere.test.", mdns.TypeA, nil, false,
			"a tagged question the table does not cover is SERVFAIL, not a default upstream"},
		{"a name no route covers, unbound", "", "elsewhere.test.", mdns.TypeA, order, true,
			"D24(c): with no match, an unbound question uses every enabled upstream"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, covered := candidates(routes, order, question(tc.qname, tc.qtype), tc.tag)
			if covered != tc.covered {
				t.Fatalf("covered = %v, want %v (%s)", covered, tc.covered, tc.explain)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("upstreams = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("upstreams = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

// TestRouteSelectionKeepsZoneAndQTypeOrder: within a pass the first matching route wins
// and the zone/qtype rules are unchanged — a more specific route listed first beats a
// later broad one, and a tag route that does not match the zone does not win by tag alone.
func TestRouteSelectionKeepsZoneAndQTypeOrder(t *testing.T) {
	routes := []config.Route{
		{ID: "staff-interal", Clients: []string{"staff"}, Zones: []string{"intranet.corp.test"}, Upstreams: []string{"INTRA"}},
		{ID: "staff-any", Clients: []string{"staff"}, Upstreams: []string{"STAFF"}},
		{ID: "default", Upstreams: []string{"DEFAULT"}},
	}
	order := []string{"INTRA", "STAFF", "DEFAULT"}

	if got, ok := candidates(routes, order, question("intranet.corp.test.", mdns.TypeA), "staff"); !ok || got[0] != "INTRA" {
		t.Fatalf("staff intranet = %v/%v, want INTRA", got, ok)
	}
	if got, ok := candidates(routes, order, question("other.test.", mdns.TypeA), "staff"); !ok || got[0] != "STAFF" {
		t.Fatalf("staff elsewhere = %v/%v, want STAFF (the tag's zone-less route)", got, ok)
	}
	if got, ok := candidates(routes, order, question("intranet.corp.test.", mdns.TypeA), "guest"); !ok || got[0] != "DEFAULT" {
		t.Fatalf("guest intranet = %v/%v, want DEFAULT", got, ok)
	}
}

// TestRouteSelectionWithoutARouteTable: a config that routes nothing keeps M1's default
// for every client, tagged or not. Otherwise adding clients[] would break resolution for
// an operator who never configured routing.
func TestRouteSelectionWithoutARouteTable(t *testing.T) {
	order := []string{"A", "B"}
	for _, tag := range []string{"", "staff"} {
		got, covered := candidates(nil, order, question("www.example.com.", mdns.TypeA), tag)
		if !covered || len(got) != 2 || got[0] != "A" {
			t.Fatalf("tag %q with no routes = %v/%v, want every enabled upstream", tag, got, covered)
		}
	}
}

// TestRouteSelectionQTypes: a route scoped by qtype within a tag still applies only to
// that qtype, so the tag pass and the qtype filter compose rather than one overriding the
// other.
func TestRouteSelectionQTypes(t *testing.T) {
	routes := []config.Route{
		{ID: "staff-txt", Clients: []string{"staff"}, QTypes: []uint16{mdns.TypeTXT}, Upstreams: []string{"TXT"}},
		{ID: "default", Upstreams: []string{"DEFAULT"}},
	}
	order := []string{"TXT", "DEFAULT"}

	if got, _ := candidates(routes, order, question("www.example.com.", mdns.TypeTXT), "staff"); got[0] != "TXT" {
		t.Fatalf("TXT from staff = %v, want TXT", got)
	}
	if got, _ := candidates(routes, order, question("www.example.com.", mdns.TypeA), "staff"); got[0] != "DEFAULT" {
		t.Fatalf("A from staff = %v, want DEFAULT (the qtype filter did not match)", got)
	}
}

// TestRouteScopesString is D49's sentence: who is held to a scoped route, and what every
// other tag falls back to. The case that explains a support call is `unscoped=none`
// beside a tag — that tag has no default, so a name its routes do not cover is SERVFAIL.
func TestRouteScopesString(t *testing.T) {
	cases := []struct {
		name   string
		routes []config.Route
		want   string
	}{
		{"no routes at all", nil, "none"},
		{"one unscoped default", []config.Route{{ID: "default", Upstreams: []string{"u"}}}, "unscoped=default"},
		{
			"two tags and a default",
			[]config.Route{
				{ID: "staff-scope", Clients: []string{"staff"}, Upstreams: []string{"u"}},
				{ID: "guest-scope", Clients: []string{"guest"}, Upstreams: []string{"u"}},
				{ID: "default", Upstreams: []string{"u"}},
			},
			"guest=guest-scope,staff=staff-scope,unscoped=default",
		},
		{
			"a tag with no default to fall to",
			[]config.Route{{ID: "staff-scope", Clients: []string{"staff"}, Upstreams: []string{"u"}}},
			"staff=staff-scope,unscoped=none",
		},
		{
			"a tag with two routes",
			[]config.Route{
				{ID: "corp", Clients: []string{"staff"}, Zones: []string{"corp.test"}, Upstreams: []string{"u"}},
				{ID: "rest", Clients: []string{"staff"}, Upstreams: []string{"u"}},
				{ID: "default", Upstreams: []string{"u"}},
			},
			"staff=corp+rest,unscoped=default",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := routeScopesString(config.Config{Routes: tc.routes}); got != tc.want {
				t.Fatalf("route_scopes = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestCacheViewNamesTheSelectedUpstreams is the other half of the split-horizon cache
// test in internal/dns: the key the server partitions on must be the upstream set the
// route table actually selects, addresses included. Two tags on the same zone are two
// views; one tag asking twice is one view; a reload that repoints an upstream is a
// third, because the cached answer belongs to the old server.
func TestCacheViewNamesTheSelectedUpstreams(t *testing.T) {
	cfg := config.Config{
		Upstreams: []config.Upstream{
			{Name: "A", Address: "127.0.0.1:5301", PoolSize: 1, Enabled: true},
			{Name: "B", Address: "127.0.0.1:5302", PoolSize: 1, Enabled: true},
		},
		Routes: []config.Route{
			{ID: "staff", Clients: []string{"staff"}, Zones: []string{"corp.test"}, Upstreams: []string{"A"}},
			{ID: "guest", Clients: []string{"guest"}, Zones: []string{"corp.test"}, Upstreams: []string{"B"}},
			{ID: "default", Upstreams: []string{"B"}},
		},
	}
	r, err := newRouter(cfg)
	if err != nil {
		t.Fatalf("newRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	q := question("www.corp.test.", mdns.TypeA)
	staff, guest := r.CacheView(q, "staff"), r.CacheView(q, "guest")
	if staff == guest {
		t.Fatalf("both views cache under %q; a split-horizon answer would cross", staff)
	}
	if staff != "A=127.0.0.1:5301" {
		t.Fatalf("staff view = %q", staff)
	}
	if again := r.CacheView(q, "staff"); again != staff {
		t.Fatalf("the same view named two keys: %q then %q", staff, again)
	}

	// A reload that points A at another server is a new view, even though route and tag
	// are unchanged: the old entry answers from a server the operator has replaced.
	cfg.Upstreams[0].Address = "127.0.0.1:5303"
	if err := r.Rebuild(cfg); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	if moved := r.CacheView(q, "staff"); moved == staff {
		t.Fatalf("the repointed upstream kept the old view key %q", moved)
	}

	// A tagged question the table does not cover has no upstream view at all; it must
	// not fall back to the unscoped view and let its SERVFAIL be cached for everyone.
	scoped := config.Config{
		Upstreams: cfg.Upstreams,
		Routes: []config.Route{
			{ID: "staff", Clients: []string{"staff"}, Zones: []string{"corp.test"}, Upstreams: []string{"A"}},
		},
	}
	sr, err := newRouter(scoped)
	if err != nil {
		t.Fatalf("newRouter(scoped): %v", err)
	}
	defer func() { _ = sr.Close() }()
	uncovered := sr.CacheView(question("elsewhere.test.", mdns.TypeA), "staff")
	if uncovered != "no-route" {
		t.Fatalf("an uncovered tagged question named view %q, want no-route", uncovered)
	}
}
