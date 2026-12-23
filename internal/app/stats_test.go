package app_test

// Stats is the aggregate an incident starts from ("is this a spike? what is being blocked?"),
// so the tests hold it to the two properties that make an aggregate trustworthy: the window is
// stated, and the names are ordered so two runs over the same rows agree.

import (
	"context"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// record writes one query_log row through the management store, the same path the ingest
// drainer uses. Nothing here fabricates stats: the numbers come back out of SQL.
func record(t *testing.T, h *harness, at time.Time, name, action, upstream string) {
	t.Helper()
	recordClient(t, h, clientRow{id: "client-1", tag: "lab", at: at, name: name, action: action, upstream: upstream})
}

// clientRow is one row a test records for a named client: the binding's id, its tag, when
// it asked, and what the resolver did with it.
type clientRow struct {
	id, tag, name, action, upstream string
	at                              time.Time
}

// recordClient is record with the client named, so a test can hold the client_id filter to
// "one client's rows" rather than to a total that could be right for the wrong reason. The
// tag is the binding's tag, so a test can filter by either spelling of the same client.
func recordClient(t *testing.T, h *harness, r clientRow) {
	t.Helper()
	if _, err := h.store.RecordQuery(context.Background(), storage.QueryRow{
		At: r.at, ClientID: r.id, ClientTag: r.tag, Name: r.name, QType: 1,
		Rcode: 0, Action: r.action, Generation: 1, Upstream: r.upstream, ElapsedUS: 100,
	}); err != nil {
		t.Fatalf("record %s for %s: %v", r.name, r.id, err)
	}
}

func TestStatsCountsTheWindowAndOrdersTheNames(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	// a.example and b.example tie at three blocks, so the tiebreak (name ascending) is what
	// decides their order: a test that only checked "ordered by count" would pass a version
	// whose output flips between runs.
	for i := 0; i < 3; i++ {
		record(t, h, now.Add(-time.Minute), "b.example", "nxdomain", "")
		record(t, h, now.Add(-time.Minute), "a.example", "nodata", "")
	}
	record(t, h, now.Add(-time.Minute), "c.example", "nxdomain", "")
	for i := 0; i < 2; i++ {
		record(t, h, now.Add(-time.Minute), "ok.example", "allow", "1.1.1.1")
	}
	// Outside the default 15m window: present in the store, absent from the answer.
	record(t, h, now.Add(-time.Hour), "old.example", "nxdomain", "")

	got, err := h.services.Queries.Stats(h.ctx(h.admin, "GET /api/v1/stats"), app.StatsFilter{})
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if got.Total != 9 || got.Blocked != 7 {
		t.Fatalf("total/blocked = %d/%d, want 9/7", got.Total, got.Blocked)
	}
	if got.WindowSeconds != int(app.DefaultStatsWindow.Seconds()) {
		t.Fatalf("window_seconds = %d, want the default %v", got.WindowSeconds, app.DefaultStatsWindow)
	}
	if len(got.TopBlocked) != 3 {
		t.Fatalf("top_blocked = %+v, want three names", got.TopBlocked)
	}
	want := []app.NameCount{{Name: "a.example", Count: 3}, {Name: "b.example", Count: 3}, {Name: "c.example", Count: 1}}
	for i, w := range want {
		if got.TopBlocked[i] != w {
			t.Fatalf("top_blocked[%d] = %+v, want %+v (count desc, then name asc)", i, got.TopBlocked[i], w)
		}
	}
	// 7 of 9 rows were answered without an upstream: the only cache signal a recorded row has.
	if got.CacheHitPct < 77.7 || got.CacheHitPct > 77.8 {
		t.Fatalf("cache_hit_pct = %v, want ~77.8", got.CacheHitPct)
	}
}

// TestStatsCountsOnlyTheRequestedClient is the filter the route declares: client_id was
// declared on the route, parsed by the handler and dropped by the aggregation, so
// `client_id=nobody` answered every client's traffic. The filter is applied in the statement
// that applies the window, and the three cases below are the ones a caller can tell apart: the
// narrowed answer, the unknown client (zeros, not everything), and the unfiltered answer.
func TestStatsCountsOnlyTheRequestedClient(t *testing.T) {
	h := newHarness(t)
	at := time.Now().UTC().Add(-time.Minute)
	recordClient(t, h, clientRow{id: "client-1", tag: "lab", at: at, name: "blocked.example", action: "nxdomain", upstream: ""})
	recordClient(t, h, clientRow{id: "client-1", tag: "lab", at: at, name: "blocked.example", action: "nxdomain", upstream: ""})
	recordClient(t, h, clientRow{id: "client-1", tag: "lab", at: at, name: "ok.example", action: "allow", upstream: "1.1.1.1"})
	recordClient(t, h, clientRow{id: "client-2", tag: "guest", at: at, name: "other.example", action: "nxdomain", upstream: ""})
	ctx := h.ctx(h.admin, "GET /api/v1/stats")

	got, err := h.services.Queries.Stats(ctx, app.StatsFilter{ClientID: "client-1"})
	if err != nil {
		t.Fatalf("stats(client-1): %v", err)
	}
	if got.Total != 3 || got.Blocked != 2 {
		t.Fatalf("total/blocked = %d/%d for client-1, want 3/2 (client-2's row is not client-1's)",
			got.Total, got.Blocked)
	}
	if got.WindowSeconds != int(app.DefaultStatsWindow.Seconds()) {
		t.Fatalf("window_seconds = %d, want the default %v stated for a filtered answer",
			got.WindowSeconds, app.DefaultStatsWindow)
	}
	if len(got.TopBlocked) != 1 || got.TopBlocked[0] != (app.NameCount{Name: "blocked.example", Count: 2}) {
		t.Fatalf("top_blocked = %+v for client-1, want blocked.example x2 only", got.TopBlocked)
	}

	// A client that recorded nothing is zero traffic, not every client's traffic.
	none, err := h.services.Queries.Stats(ctx, app.StatsFilter{ClientID: "nobody"})
	if err != nil {
		t.Fatalf("stats(nobody): %v", err)
	}
	if none.Total != 0 || none.Blocked != 0 || len(none.TopBlocked) != 0 {
		t.Fatalf("stats(nobody) = total %d, blocked %d, top %+v: an unknown client must answer zeros",
			none.Total, none.Blocked, none.TopBlocked)
	}
	if none.WindowSeconds != int(app.DefaultStatsWindow.Seconds()) {
		t.Fatalf("window_seconds = %d for an unknown client, want the window still stated", none.WindowSeconds)
	}

	// No filter still means every client.
	all, err := h.services.Queries.Stats(ctx, app.StatsFilter{})
	if err != nil {
		t.Fatalf("stats(all): %v", err)
	}
	if all.Total != 4 || all.Blocked != 3 {
		t.Fatalf("unfiltered total/blocked = %d/%d, want 4/3", all.Total, all.Blocked)
	}
}

func TestStatsWindowIsClampedAndStated(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/stats")
	for _, c := range []struct {
		window time.Duration
		want   int
	}{
		{0, 900},                  // the default
		{10 * time.Second, 60},    // clamped up to the floor
		{48 * time.Hour, 86400},   // clamped down to the ceiling
		{2 * time.Hour, 2 * 3600}, // inside the range, honoured
	} {
		got, err := h.services.Queries.Stats(ctx, app.StatsFilter{Window: c.window})
		if err != nil {
			t.Fatalf("stats(%v): %v", c.window, err)
		}
		if got.WindowSeconds != c.want {
			t.Fatalf("stats(%v).window_seconds = %d, want %d", c.window, got.WindowSeconds, c.want)
		}
	}
	if _, err := h.services.Queries.Stats(ctx, app.StatsFilter{
		From: time.Now(), To: time.Now().Add(-time.Hour),
	}); app.CodeOf(err) != app.CodeInvalidArgument {
		t.Fatalf("reversed window = %v, want invalid", err)
	}
}

// TestStatsTopBlockedIsCapped keeps the payload bounded: a resolver asked "what is being
// blocked" during an attack can see thousands of names, and a summary that returns all of them
// is not a summary.
func TestStatsTopBlockedIsCapped(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC()
	for i := 0; i < app.StatsTopNames+2; i++ {
		name := "n" + string(rune('a'+i)) + ".example"
		record(t, h, now.Add(-time.Minute), name, "nxdomain", "")
	}
	got, err := h.services.Queries.Stats(h.ctx(h.admin, "GET /api/v1/stats"), app.StatsFilter{})
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if len(got.TopBlocked) != app.StatsTopNames {
		t.Fatalf("top_blocked has %d names, want the cap %d", len(got.TopBlocked), app.StatsTopNames)
	}
}

// TestStatsReportsTheIngestDropCount proves the number the ingest path reports is the number
// Stats answers, read through the documented seam rather than recomputed: there is no second
// tally that could disagree with the one the resolver keeps.
func TestStatsReportsTheIngestDropCount(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := func() time.Time { return time.Now().UTC() }
	var drops int64 = 17
	svcs, err := app.New(app.Deps{
		Feeds: store, Policies: store, Audit: store, Queries: store, Tokens: store,
		System: store, Auth: auth.NewManager(store, "", now), Approvals: store,
		Webhooks:    store,
		Evidence:    store,
		ApprovalTTL: time.Hour, QueryLogDropped: func() int64 { return drops },
		Now: now, CompilerVersion: "0.1.0",
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	issued, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	p, err := svcs.Auth.Authenticate(ctx, issued.Secret)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	reqCtx := app.WithPrincipal(ctx, p)
	reqCtx = app.WithTransport(reqCtx, "test")
	got, err := svcs.Queries.Stats(reqCtx, app.StatsFilter{})
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if got.Dropped != drops {
		t.Fatalf("dropped = %d, want the ingest counter %d", got.Dropped, drops)
	}
	drops = 0
	got, err = svcs.Queries.Stats(reqCtx, app.StatsFilter{})
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if got.Dropped != 0 {
		t.Fatalf("dropped = %d after the counter reset, want 0", got.Dropped)
	}
}

// TestStatsReportsTheProbeChannelBesideTheQueryLogDrops: the two counters of what did not cross a
// handoff are reported together, because the question they answer is the same one — "the audit
// trail is quiet; was there nothing to record, or did the recording not arrive?"
func TestStatsReportsTheProbeChannelBesideTheQueryLogDrops(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/stats")
	got, err := h.services.Queries.Stats(ctx, app.StatsFilter{})
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	// No channel wired in this harness: zero, not a guess and not an error.
	if got.VerifyAnswered != 0 || got.VerifyFailed != 0 || got.VerifyDropped != 0 {
		t.Fatalf("verify counters = %d/%d/%d with no probe channel, want 0/0/0",
			got.VerifyAnswered, got.VerifyFailed, got.VerifyDropped)
	}
}

// TestExplicitWindowWiderThanADayIsClampedToItsLastDay is the 24h ceiling on the explicit
// from/to path. The ceiling was documented and tested for the `window` shorthand only; on the
// explicit from/to path it was applied silently, so a caller asking for a week got a day with
// nothing on the wire saying so. The clamp is the same rule (the aggregate is a scan, so an
// unbounded request is an unbounded scan); what changed is that it is stated, documented, and
// held by a test.
func TestExplicitWindowWiderThanADayIsClampedToItsLastDay(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/stats")
	now := time.Now().UTC().Truncate(time.Second)
	// One row inside the last 24h and one row 5 days back: the clamp keeps the first and
	// drops the second, which is what makes the assertion about rows rather than arithmetic.
	recordClient(t, h, clientRow{id: "client-1", tag: "lab", at: now.Add(-time.Hour), name: "recent.example", action: "nxdomain", upstream: ""})
	recordClient(t, h, clientRow{id: "client-1", tag: "lab", at: now.Add(-5 * 24 * time.Hour), name: "ancient.example", action: "nxdomain", upstream: ""})

	got, err := h.services.Queries.Stats(ctx, app.StatsFilter{From: now.Add(-7 * 24 * time.Hour), To: now})
	if err != nil {
		t.Fatalf("stats(7d): %v", err)
	}
	if got.WindowSeconds != int(app.MaxStatsWindow.Seconds()) {
		t.Fatalf("window_seconds = %d for a 7-day from/to, want the 24h ceiling %d stated",
			got.WindowSeconds, int(app.MaxStatsWindow.Seconds()))
	}
	if got.Total != 1 || got.Blocked != 1 {
		t.Fatalf("total/blocked = %d/%d, want 1/1: the row outside the clamped window must not be counted",
			got.Total, got.Blocked)
	}
	if len(got.TopBlocked) != 1 || got.TopBlocked[0].Name != "recent.example" {
		t.Fatalf("top_blocked = %+v, want only recent.example", got.TopBlocked)
	}

	// A span inside the ceiling is honoured as asked, so the clamp is not a blanket rewrite.
	got, err = h.services.Queries.Stats(ctx, app.StatsFilter{From: now.Add(-2 * time.Hour), To: now})
	if err != nil {
		t.Fatalf("stats(2h explicit): %v", err)
	}
	if got.WindowSeconds != 2*3600 {
		t.Fatalf("window_seconds = %d for an explicit 2h, want 7200", got.WindowSeconds)
	}
}

// TestStatsCountsOnlyTheRequestedClientsTag is the tag spelling of the client filter:
// an operator knows a client by its binding tag, so the same window can be narrowed by
// client_tag alone. The rows a tag names are the rows its binding's ids recorded, and a
// tag nobody carries answers zeros, not everyone.
func TestStatsCountsOnlyTheRequestedClientsTag(t *testing.T) {
	h := newHarness(t)
	at := time.Now().UTC().Add(-time.Minute)
	recordClient(t, h, clientRow{id: "client-1", tag: "lab", at: at, name: "blocked.example", action: "nxdomain", upstream: ""})
	recordClient(t, h, clientRow{id: "client-1", tag: "lab", at: at, name: "ok.example", action: "allow", upstream: "1.1.1.1"})
	recordClient(t, h, clientRow{id: "client-2", tag: "guest", at: at, name: "guest.example", action: "nxdomain", upstream: ""})
	ctx := h.ctx(h.admin, "GET /api/v1/stats")

	got, err := h.services.Queries.Stats(ctx, app.StatsFilter{ClientTag: "lab"})
	if err != nil {
		t.Fatalf("stats(tag lab): %v", err)
	}
	if got.Total != 2 || got.Blocked != 1 {
		t.Fatalf("total/blocked = %d/%d for tag lab, want 2/1 (client-2's rows are the guest tag's)",
			got.Total, got.Blocked)
	}

	// A tag no binding produced answers zeros, not every client's traffic.
	none, err := h.services.Queries.Stats(ctx, app.StatsFilter{ClientTag: "nobody"})
	if err != nil {
		t.Fatalf("stats(tag nobody): %v", err)
	}
	if none.Total != 0 {
		t.Fatalf("total = %d for tag nobody, want 0", none.Total)
	}

	// The two spellings intersect: a client id paired with a tag that binding does not
	// carry names no rows, rather than widening to whichever filter alone would match.
	crossed, err := h.services.Queries.Stats(ctx, app.StatsFilter{ClientID: "client-1", ClientTag: "guest"})
	if err != nil {
		t.Fatalf("stats(crossed): %v", err)
	}
	if crossed.Total != 0 {
		t.Fatalf("total = %d for client-1 AND tag guest, want 0: the filters intersect, they do not union", crossed.Total)
	}
}
