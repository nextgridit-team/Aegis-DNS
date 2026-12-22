package app_test

// DomainClients is the per-client answer to an incident (issue #59: "Show which clients
// contacted a domain"), so the tests hold it to the properties that make that answer
// trustworthy: the boundary rules of the match (label edges, not substring), the window the
// answer states, the cap that says when it cut the list, and the normalization that lets a
// caller spell a domain the way the data plane stored it. Nothing here fabricates counts:
// every row goes through the management store, the same path the ingest drainer uses.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func TestDomainClientsAnswersWhoContactedIt(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	recordClient(t, h, clientRow{id: "tv", tag: "lab", at: now.Add(-10 * time.Minute), name: "ads.example.test", action: "nxdomain", upstream: ""})
	recordClient(t, h, clientRow{id: "tv", tag: "lab", at: now.Add(-2 * time.Minute), name: "ads.example.test", action: "allow", upstream: "1.1.1.1"})
	recordClient(t, h, clientRow{id: "laptop", tag: "lab", at: now.Add(-5 * time.Minute), name: "ads.example.test", action: "nxdomain", upstream: ""})
	// Different domain: present in the store, absent from the answer.
	recordClient(t, h, clientRow{id: "tv", tag: "lab", at: now.Add(-1 * time.Minute), name: "tracker.other.test", action: "nxdomain", upstream: ""})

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
		recordClient(t, h, clientRow{id: row.client, tag: "lab", at: now.Add(-time.Minute), name: row.name, action: "allow", upstream: "1.1.1.1"})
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
	recordClient(t, h, clientRow{id: "literal", tag: "lab", at: now.Add(-time.Minute), name: "a.ex_mple.test", action: "allow", upstream: "1.1.1.1"})
	// exAmple.test matches the LIKE pattern %.ex_mple.test only if _ is read as "any one
	// character"; matched literally it is a different name and must not be counted.
	recordClient(t, h, clientRow{id: "wildcard", tag: "lab", at: now.Add(-time.Minute), name: "a.exAmple.test", action: "allow", upstream: "1.1.1.1"})
	recordClient(t, h, clientRow{id: "literal", tag: "lab", at: now.Add(-30 * time.Second), name: "a.ex_mple.test", action: "nxdomain", upstream: ""})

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
	recordClient(t, h, clientRow{id: "recent", tag: "lab", at: now.Add(-30 * time.Second), name: "w.example.test", action: "allow", upstream: "1.1.1.1"})
	recordClient(t, h, clientRow{id: "older", tag: "lab", at: now.Add(-2 * time.Minute), name: "w.example.test", action: "allow", upstream: "1.1.1.1"})
	recordClient(t, h, clientRow{id: "far", tag: "lab", at: now.Add(-2 * time.Hour), name: "w.example.test", action: "allow", upstream: "1.1.1.1"})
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
		recordClient(t, h, clientRow{id: fmt.Sprintf("client-%03d", i), tag: "lab", at: now.Add(-time.Duration(app.DomainClientsMaxClients+1-i) * time.Second), name: "cap.example.test", action: "allow", upstream: "1.1.1.1"})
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
	recordClient(t, h, clientRow{id: "tv", tag: "lab", at: now.Add(-time.Minute), name: "echo.example.test", action: "allow", upstream: "1.1.1.1"})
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

// taggedRow is one recorded query with the client tag spelled, so the fixtures below can hold
// a client whose binding's tag changed inside the window - the rename-mid-incident shape.
type taggedRow struct {
	client, tag, name, action, upstream string
	at                                  time.Time
}

func recordTagged(t *testing.T, h *harness, r taggedRow) {
	t.Helper()
	if _, err := h.store.RecordQuery(context.Background(), storage.QueryRow{
		At: r.at, ClientID: r.client, ClientTag: r.tag, Name: r.name, QType: 1,
		Rcode: 0, Action: r.action, Generation: 1, Upstream: r.upstream, ElapsedUS: 100,
	}); err != nil {
		t.Fatalf("record %s for %s: %v", r.name, r.client, err)
	}
}

// TestDomainClientsReportsTheTagFromTheMostRecentRow pins the tag's meaning: the tag on the
// client's most recent matching row, not an aggregate over the group. The fixture spells the
// two apart - cam carried "zulu" earlier in the window and "alpha" on its last query, and
// "zulu" is the lexicographically larger of the two, so a MAX(client_tag) reading answers
// "zulu" while the most-recent-row reading answers "alpha". A binding renamed mid-incident is
// exactly this shape, and the operator asking "who is this client" needs the name it
// presented last.
func TestDomainClientsReportsTheTagFromTheMostRecentRow(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	recordTagged(t, h, taggedRow{client: "cam", tag: "zulu", name: "ads.example.test", action: "nxdomain", at: now.Add(-10 * time.Minute)})
	recordTagged(t, h, taggedRow{client: "cam", tag: "alpha", name: "ads.example.test", action: "nxdomain", at: now.Add(-2 * time.Minute)})

	got, err := h.services.Queries.DomainClients(h.ctx(h.admin, "GET /api/v1/domains/ads.example.test/clients"),
		app.DomainClientsFilter{Domain: "ads.example.test"})
	if err != nil {
		t.Fatalf("domain clients: %v", err)
	}
	if len(got.Clients) != 1 {
		t.Fatalf("clients = %+v, want cam alone", got.Clients)
	}
	cam := got.Clients[0]
	if cam.ClientID != "cam" || cam.ClientTag != "alpha" {
		t.Fatalf("cam = %s with tag %q, want the tag from the most recent row (alpha), not the largest (zulu)", cam.ClientID, cam.ClientTag)
	}
	if !cam.LastSeen.Equal(now.Add(-2 * time.Minute)) {
		t.Fatalf("cam last seen = %s, want the -2m row the tag came from", cam.LastSeen)
	}
}

// TestDomainClientsAggregatesUnboundSourcesTogether states what the review asked the record to
// say: queries from sources no binding matched all carry the empty client_id, so they answer
// as one client under that empty id rather than disappearing from the list.
func TestDomainClientsAggregatesUnboundSourcesTogether(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	recordTagged(t, h, taggedRow{name: "ads.example.test", action: "nxdomain", at: now.Add(-10 * time.Minute)})
	recordTagged(t, h, taggedRow{name: "ads.example.test", action: "allow", upstream: "1.1.1.1", at: now.Add(-4 * time.Minute)})
	recordTagged(t, h, taggedRow{client: "tv", tag: "lab", name: "ads.example.test", action: "nxdomain", at: now.Add(-2 * time.Minute)})

	got, err := h.services.Queries.DomainClients(h.ctx(h.admin, "GET /api/v1/domains/ads.example.test/clients"),
		app.DomainClientsFilter{Domain: "ads.example.test"})
	if err != nil {
		t.Fatalf("domain clients: %v", err)
	}
	if len(got.Clients) != 2 {
		t.Fatalf("clients = %+v, want the unbound aggregate and tv", got.Clients)
	}
	// tv asked last, so the unbound aggregate answers second.
	if got.Clients[0].ClientID != "tv" || got.Clients[1].ClientID != "" {
		t.Fatalf("order = %q, %q; want tv then the empty client_id", got.Clients[0].ClientID, got.Clients[1].ClientID)
	}
	if got.Clients[1].Queries != 2 {
		t.Fatalf("unbound aggregate queries = %d, want both unbound rows counted together", got.Clients[1].Queries)
	}
}
