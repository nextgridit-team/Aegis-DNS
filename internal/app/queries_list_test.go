package app_test

// queries.list is the read an incident starts from, so the tests hold it to the two
// properties a filtered log page must have: every filter the route accepts actually narrows
// the answer, and a match is reachable however deep in the log it sits - the old service
// filtered a fixed fetch window in memory, so the only blocked query older than four pages of
// noise was invisible to the filter that was looking for it.

import (
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// seedQuery writes one query_log row. The row is built at the call site so a test reads the
// fields it is about to filter on where it seeds them.
func seedQuery(t *testing.T, h *harness, row storage.QueryRow) {
	t.Helper()
	if row.QType == 0 {
		row.QType = 1
	}
	if row.Generation == 0 {
		row.Generation = 1
	}
	if row.ClientTag == "" {
		row.ClientTag = row.ClientID
	}
	if _, err := h.store.RecordQuery(h.ctx(h.admin, "GET /api/v1/queries"), row); err != nil {
		t.Fatalf("record %s: %v", row.Name, err)
	}
}

// names reads the page in the order it was returned.
func names(t *testing.T, page app.QueryPage) []string {
	t.Helper()
	out := make([]string, 0, len(page.Queries))
	for _, q := range page.Queries {
		out = append(out, q.Name)
	}
	return out
}

func sameNames(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("names = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("names = %v, want %v", got, want)
		}
	}
}

// TestQueriesListAppliesEveryFilterItAccepts is the acceptance the route's parameter list
// promises: each of the six filters returns exactly the rows it names, the name match folds
// case and a trailing dot on either side, and combining filters intersects them. A filter that
// matches nothing returns an empty page, not everyone's rows.
func TestQueriesListAppliesEveryFilterItAccepts(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/queries")
	now := time.Now().UTC()
	seedQuery(t, h, storage.QueryRow{At: now.Add(-10 * time.Minute), ClientID: "tv",
		Name: "Ads.Example.COM.", Action: "nxdomain", Rcode: 3})
	seedQuery(t, h, storage.QueryRow{At: now.Add(-5 * time.Minute), ClientID: "laptop",
		Name: "tracker.example.com", Action: "allow"})
	seedQuery(t, h, storage.QueryRow{At: now.Add(-1 * time.Minute), ClientID: "tv",
		Name: "mail.example.com", Action: "allow"})

	list := func(f app.QueryFilter) app.QueryPage {
		t.Helper()
		page, err := h.services.Queries.ListQueries(ctx, f)
		if err != nil {
			t.Fatalf("list %+v: %v", f, err)
		}
		return page
	}

	rcode := 3
	sameNames(t, names(t, list(app.QueryFilter{Name: "ads.example.com"})), "Ads.Example.COM.")
	sameNames(t, names(t, list(app.QueryFilter{Action: "nxdomain"})), "Ads.Example.COM.")
	sameNames(t, names(t, list(app.QueryFilter{Rcode: &rcode})), "Ads.Example.COM.")
	sameNames(t, names(t, list(app.QueryFilter{ClientID: "tv"})), "mail.example.com", "Ads.Example.COM.")
	sameNames(t, names(t, list(app.QueryFilter{Since: now.Add(-6 * time.Minute)})),
		"mail.example.com", "tracker.example.com")
	sameNames(t, names(t, list(app.QueryFilter{Until: now.Add(-6 * time.Minute)})), "Ads.Example.COM.")
	sameNames(t, names(t, list(app.QueryFilter{ClientID: "tv", Action: "allow"})), "mail.example.com")
	empty := list(app.QueryFilter{ClientID: "nobody"})
	if len(empty.Queries) != 0 {
		t.Fatalf("client_id=nobody = %d rows, want 0", len(empty.Queries))
	}
	if empty.Queries == nil {
		t.Fatal("an empty page is an empty list, not a missing one")
	}
}

// TestQueriesListReachesAMatchBeyondTheFirstFetchWindow pins the fix itself: the only
// nxdomain row in the log is the oldest one, sixty allow rows deep beyond any window the
// service fetched before, and the action filter still returns it.
func TestQueriesListReachesAMatchBeyondTheFirstFetchWindow(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/queries")
	now := time.Now().UTC()
	seedQuery(t, h, storage.QueryRow{At: now.Add(-time.Hour), ClientID: "tv",
		Name: "old-blocked.example.com", Action: "nxdomain", Rcode: 3})
	for i := 0; i < 60; i++ {
		seedQuery(t, h, storage.QueryRow{At: now.Add(-time.Minute), ClientID: "tv",
			Name: "noise.example.com", Action: "allow"})
	}
	page, err := h.services.Queries.ListQueries(ctx, app.QueryFilter{Action: "nxdomain", Limit: 10})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	sameNames(t, names(t, page), "old-blocked.example.com")
	if page.Next != "" {
		t.Fatalf("a single match has no next page, got %q", page.Next)
	}
}

// TestQueriesListPagesAFilteredListingExactly walks a filtered listing to its end through the
// cursor: every page holds only matching rows, ids descend without repeating, and the last
// page carries no cursor. A cursor that skipped or repeated a match would fail one of those.
func TestQueriesListPagesAFilteredListingExactly(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/queries")
	now := time.Now().UTC()
	for i := 0; i < 30; i++ {
		seedQuery(t, h, storage.QueryRow{At: now.Add(-time.Minute), ClientID: "tv",
			Name: "tv-traffic.example.com", Action: "allow"})
		seedQuery(t, h, storage.QueryRow{At: now.Add(-time.Minute), ClientID: "laptop",
			Name: "laptop-traffic.example.com", Action: "allow"})
	}
	seen := map[int64]bool{}
	last := int64(1 << 62)
	cursor := ""
	pages := 0
	for {
		page, err := h.services.Queries.ListQueries(ctx, app.QueryFilter{ClientID: "tv", Cursor: cursor, Limit: 7})
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		if len(page.Queries) == 0 {
			break
		}
		pages++
		for _, q := range page.Queries {
			if q.ClientID != "tv" {
				t.Fatalf("client_id=tv returned %s's row", q.ClientID)
			}
			if seen[q.ID] {
				t.Fatalf("row %d returned twice", q.ID)
			}
			if q.ID >= last {
				t.Fatalf("row %d does not descend after %d", q.ID, last)
			}
			seen[q.ID] = true
			last = q.ID
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	if len(seen) != 30 {
		t.Fatalf("walked %d tv rows over %d pages, want 30", len(seen), pages)
	}
}
