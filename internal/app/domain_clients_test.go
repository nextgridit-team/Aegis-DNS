package app_test

// DomainClients is the per-client answer to an incident (issue #59: "Show which clients
// contacted a domain"), so the tests hold it to the properties that make that answer
// trustworthy: the boundary rules of the match (label edges, not substring), the window the
// answer states, the cap that says when it cut the list, and the normalization that lets a
// caller spell a domain the way the data plane stored it. Nothing here fabricates counts:
// every row goes through the management store, the same path the ingest drainer uses.

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

func TestDomainClientsAnswersWhoContactedIt(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	recordClient(t, h, "tv", now.Add(-10*time.Minute), "ads.example.test", "nxdomain", "")
	recordClient(t, h, "tv", now.Add(-2*time.Minute), "ads.example.test", "allow", "1.1.1.1")
	recordClient(t, h, "laptop", now.Add(-5*time.Minute), "ads.example.test", "nxdomain", "")
	// Different domain: present in the store, absent from the answer.
	recordClient(t, h, "tv", now.Add(-1*time.Minute), "tracker.other.test", "nxdomain", "")

	got, err := h.services.Queries.DomainClients(h.ctx(h.admin, "GET /api/v1/domains/ads.example.test/clients"),
		app.DomainClientsFilter{Domain: "ads.example.test"})
	if err != nil {
		t.Fatalf("domain clients: %v", err)
	}
	if got.Domain != "ads.example.test" || got.WindowSeconds != 900 || got.IncludeSubdomains {
		t.Fatalf("answer header = %+v, want ads.example.test over 900s exact", got)
	}
	if len(got.Clients) != 2 {
		t.Fatalf("clients = %+v, want tv and laptop", got.Clients)
	}
	// Most recent activity first: tv asked 2m ago, laptop 5m ago.
	if got.Clients[0].ClientID != "tv" || got.Clients[1].ClientID != "laptop" {
		t.Fatalf("order = %s, %s; want most recent activity first", got.Clients[0].ClientID, got.Clients[1].ClientID)
	}
	tv := got.Clients[0]
	if tv.Queries != 2 || tv.Allowed != 1 || tv.Blocked != 1 {
		t.Fatalf("tv counts = queries %d, allowed %d, blocked %d; want 2/1/1", tv.Queries, tv.Allowed, tv.Blocked)
	}
	if !tv.FirstSeen.Equal(now.Add(-10*time.Minute)) || !tv.LastSeen.Equal(now.Add(-2*time.Minute)) {
		t.Fatalf("tv window = %s..%s, want first -10m last -2m", tv.FirstSeen, tv.LastSeen)
	}
	if tv.ClientTag != "lab" {
		t.Fatalf("tv tag = %q, want the recorded tag", tv.ClientTag)
	}
}

// TestDomainClientsMatchesAtLabelBoundaries is the rule the issue's example stands on:
// a.example.test counts for example.test, notexample.test does not. A substring match would
// pass the first and fail the second only by accident of spelling.
func TestDomainClientsMatchesAtLabelBoundaries(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	for _, row := range []struct {
		client, name string
	}{
		{"direct", "example.test"},
		{"sub", "a.example.test"},
		{"deep", "x.b.example.test"},
		{"lookalike", "notexample.test"},
		{"other", "example.test.org"},
	} {
		recordClient(t, h, row.client, now.Add(-time.Minute), row.name, "allow", "1.1.1.1")
	}
	ctx := h.ctx(h.admin, "GET /api/v1/domains/example.test/clients")

	exact, err := h.services.Queries.DomainClients(ctx, app.DomainClientsFilter{Domain: "example.test"})
	if err != nil {
		t.Fatalf("exact: %v", err)
	}
	if len(exact.Clients) != 1 || exact.Clients[0].ClientID != "direct" {
		t.Fatalf("exact clients = %+v, want direct only", exact.Clients)
	}

	wide, err := h.services.Queries.DomainClients(ctx, app.DomainClientsFilter{Domain: "example.test", Subdomains: true})
	if err != nil {
		t.Fatalf("subdomains: %v", err)
	}
	if !wide.IncludeSubdomains {
		t.Fatal("include_subdomains not stated on the widened answer")
	}
	got := map[string]bool{}
	for _, c := range wide.Clients {
		got[c.ClientID] = true
	}
	for _, want := range []string{"direct", "sub", "deep"} {
		if !got[want] {
			t.Errorf("subdomain match omits %s: %+v", want, wide.Clients)
		}
	}
	for _, refuse := range []string{"lookalike", "other"} {
		if got[refuse] {
			t.Errorf("subdomain match counted %s, which is not under example.test", refuse)
		}
	}
}

// TestDomainClientsEscapesLikeWildcards holds the SQL's own escape rule: _ is a wildcard in
// LIKE, so a domain containing one must be matched literally. A test that only recorded
// exact-underscore names could not tell literal matching from pattern matching.
func TestDomainClientsEscapesLikeWildcards(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	recordClient(t, h, "literal", now.Add(-time.Minute), "a.ex_mple.test", "allow", "1.1.1.1")
	// exAmple.test matches the LIKE pattern %.ex_mple.test only if _ is read as "any one
	// character"; matched literally it is a different name and must not be counted.
	recordClient(t, h, "wildcard", now.Add(-time.Minute), "a.exAmple.test", "allow", "1.1.1.1")
	recordClient(t, h, "literal", now.Add(-30*time.Second), "a.ex_mple.test", "nxdomain", "")

	got, err := h.services.Queries.DomainClients(h.ctx(h.admin, "GET /api/v1/domains/ex_mple.test/clients"),
		app.DomainClientsFilter{Domain: "ex_mple.test", Subdomains: true})
	if err != nil {
		t.Fatalf("domain clients: %v", err)
	}
	if len(got.Clients) != 1 || got.Clients[0].ClientID != "literal" {
		t.Fatalf("clients = %+v, want literal only: _ matched as a wildcard would admit wildcard too", got.Clients)
	}
	if got.Clients[0].Queries != 2 {
		t.Fatalf("literal queries = %d, want 2", got.Clients[0].Queries)
	}
}

// TestDomainClientsStatesAndHonoursTheWindow: rows outside the window are absent, the
// window shorthand is clamped the way Stats clamps it, and the answer says which window it
// used. A default an answer does not state is a default the caller will guess at.
func TestDomainClientsStatesAndHonoursTheWindow(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	recordClient(t, h, "recent", now.Add(-30*time.Second), "w.example.test", "allow", "1.1.1.1")
	recordClient(t, h, "older", now.Add(-2*time.Minute), "w.example.test", "allow", "1.1.1.1")
	recordClient(t, h, "far", now.Add(-2*time.Hour), "w.example.test", "allow", "1.1.1.1")
	ctx := h.ctx(h.admin, "GET /api/v1/domains/w.example.test/clients")

	got, err := h.services.Queries.DomainClients(ctx, app.DomainClientsFilter{Domain: "w.example.test"})
	if err != nil {
		t.Fatalf("default window: %v", err)
	}
	if got.WindowSeconds != 900 || len(got.Clients) != 2 {
		t.Fatalf("default window = %ds over %d clients, want 900s over recent and older", got.WindowSeconds, len(got.Clients))
	}

	// The floor Stats applies: 5s is served as 60s, and the answer says so rather than
	// pretending the caller asked for what they got.
	floor, err := h.services.Queries.DomainClients(ctx, app.DomainClientsFilter{Domain: "w.example.test", Window: 5 * time.Second})
	if err != nil {
		t.Fatalf("window floor: %v", err)
	}
	if floor.WindowSeconds != 60 {
		t.Fatalf("window_seconds = %d for a 5s ask, want the 60s floor", floor.WindowSeconds)
	}
	if len(floor.Clients) != 1 || floor.Clients[0].ClientID != "recent" {
		t.Fatalf("clients = %+v, want only recent inside the clamped window", floor.Clients)
	}
}

// TestDomainClientsReportsTruncationAtTheCap: the cap is a documented constant, and a list
// that hit it says so. A caller that cannot tell "everyone" from "the first two hundred"
// reads a partial incident roll as the whole population.
func TestDomainClientsReportsTruncationAtTheCap(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	// cap+1 clients so the cut is real, each with one row a labelled second apart: the
	// survivors are the most recent cap, deterministically.
	for i := 0; i <= app.DomainClientsMaxClients; i++ {
		recordClient(t, h, fmt.Sprintf("client-%03d", i), now.Add(-time.Duration(app.DomainClientsMaxClients+1-i)*time.Second),
			"cap.example.test", "allow", "1.1.1.1")
	}
	got, err := h.services.Queries.DomainClients(h.ctx(h.admin, "GET /api/v1/domains/cap.example.test/clients"),
		app.DomainClientsFilter{Domain: "cap.example.test"})
	if err != nil {
		t.Fatalf("domain clients: %v", err)
	}
	if len(got.Clients) != app.DomainClientsMaxClients {
		t.Fatalf("clients = %d, want the cap %d", len(got.Clients), app.DomainClientsMaxClients)
	}
	if !got.Truncated {
		t.Fatal("truncated = false over cap+1 clients, want true")
	}
	// The first survivor is the most recent client, not the earliest: a cap that keeps the
	// stale half of the incident answers yesterday's question.
	if got.Clients[0].ClientID != fmt.Sprintf("client-%03d", app.DomainClientsMaxClients) {
		t.Fatalf("first client = %s, want the most recent one", got.Clients[0].ClientID)
	}
}

// TestDomainClientsNormalizesTheDomainTheWayItIsStored: the data plane records lowercase
// names without a trailing dot, so a caller's uppercase or dotted spelling is normalized to
// the stored form rather than answered with an empty list.
func TestDomainClientsNormalizesTheDomainTheWayItIsStored(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	recordClient(t, h, "tv", now.Add(-time.Minute), "echo.example.test", "allow", "1.1.1.1")
	ctx := h.ctx(h.admin, "GET /api/v1/domains/ECHO.Example.TEST./clients")

	got, err := h.services.Queries.DomainClients(ctx, app.DomainClientsFilter{Domain: "ECHO.Example.TEST."})
	if err != nil {
		t.Fatalf("domain clients: %v", err)
	}
	if got.Domain != "echo.example.test" {
		t.Fatalf("answer domain = %q, want the normalized spelling", got.Domain)
	}
	if len(got.Clients) != 1 || got.Clients[0].ClientID != "tv" {
		t.Fatalf("clients = %+v, want tv over the normalized name", got.Clients)
	}
}

// TestDomainClientsRefusesWhatCannotBeADomain: an impossible domain is a validation error on
// the field, not an empty answer. "No clients" and "not a domain" are different facts, and
// answering zeros for both would hide the second behind the first.
func TestDomainClientsRefusesWhatCannotBeADomain(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/domains/x/clients")
	for _, bad := range []string{"", "  ", "bad..name", ".lead", strings.Repeat("a", 64) + ".test",
		"spaced name.test", "ex%ample.test"} {
		if _, err := h.services.Queries.DomainClients(ctx, app.DomainClientsFilter{Domain: bad}); err == nil {
			t.Errorf("domain %q was accepted; want a validation error naming the field", bad)
		} else if !strings.Contains(err.Error(), "domain") {
			t.Errorf("domain %q refused with %v; want the problem to name the field", bad, err)
		}
	}
	// An unknown domain is not an error: it is an empty list over the stated window.
	none, err := h.services.Queries.DomainClients(ctx, app.DomainClientsFilter{Domain: "nobody.example.test"})
	if err != nil {
		t.Fatalf("unknown domain: %v", err)
	}
	if len(none.Clients) != 0 || none.Truncated || none.WindowSeconds != 900 {
		t.Fatalf("unknown domain answered %+v, want an empty list over the stated window", none)
	}
}

// TestDomainClientsNeedsOnlyReadScope keeps the declaration honest: it is a read, so a read
// credential is enough and no wider scope is quietly required.
func TestDomainClientsNeedsOnlyReadScope(t *testing.T) {
	h := newHarness(t)
	p := h.tokenFor(t) // a fresh token carries exactly [read]
	if _, err := h.services.Queries.DomainClients(h.ctx(p, "GET /api/v1/domains/example.test/clients"),
		app.DomainClientsFilter{Domain: "example.test"}); err != nil {
		t.Fatalf("domain clients with a read credential: %v", err)
	}
}
