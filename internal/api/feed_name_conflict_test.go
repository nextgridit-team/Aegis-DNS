package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// TestCreateFeedDuplicateNameIsConflict proves a name collision is the caller's mistake: a
// 409 naming the feed and the remedy, and never the storage engine's constraint text.
func TestCreateFeedDuplicateNameIsConflict(t *testing.T) {
	f := newFixture(t)
	body := feedBody("dup-feed")

	code, raw, _ := f.do(t, http.MethodPost, "/api/v1/feeds", f.tokens["admin"], body)
	if code != http.StatusCreated {
		t.Fatalf("first create = %d (%s), want 201", code, truncate(raw))
	}

	code2, raw2, _ := f.do(t, http.MethodPost, "/api/v1/feeds", f.tokens["admin"], body)
	if code2 != http.StatusConflict {
		t.Fatalf("duplicate create = %d (%s), want 409", code2, truncate(raw2))
	}
	p := decodeProblem(t, raw2)
	if p.Code != app.CodeConflict {
		t.Fatalf("duplicate code = %q, want %q", p.Code, app.CodeConflict)
	}
	if !strings.Contains(p.Detail, "dup-feed") {
		t.Fatalf("duplicate detail does not name the feed: %q", p.Detail)
	}
	if p.Hint == "" {
		t.Fatalf("duplicate refusal has no hint for the caller")
	}
	for _, leak := range []string{"UNIQUE", "constraint", "storage:", "feeds.name"} {
		if strings.Contains(string(raw2), leak) {
			t.Fatalf("duplicate body carries the internal detail %q: %s", leak, truncate(raw2))
		}
	}

	// The second attempt changed nothing: exactly one feed bears the name.
	page, err := f.app.Intelligence.ListFeeds(f.adminCtx(), app.FeedFilter{})
	if err != nil {
		t.Fatalf("list feeds: %v", err)
	}
	n := 0
	for _, feed := range page.Feeds {
		if feed.Name == "dup-feed" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("feeds named dup-feed = %d, want 1", n)
	}
}

// TestFeedValidationRefusalsCarryNoInternalText generalises the rule above beyond the name
// collision: a refusal a caller can fix must not quote the storage engine or name an internal
// document. The licence gate is the other refusal a create reaches.
func TestFeedValidationRefusalsCarryNoInternalText(t *testing.T) {
	f := newFixture(t)
	body := feedBody("no-licence")
	delete(body, "license")
	code, raw, _ := f.do(t, http.MethodPost, "/api/v1/feeds", f.tokens["admin"], body)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("create without a licence = %d (%s), want 422", code, truncate(raw))
	}
	p := decodeProblem(t, raw)
	if p.Field != "license" {
		t.Fatalf("licence refusal field = %q, want %q", p.Field, "license")
	}
	for _, leak := range []string{"storage:", "ADR-", ".md"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("licence refusal carries the internal detail %q: %s", leak, truncate(raw))
		}
	}
}
