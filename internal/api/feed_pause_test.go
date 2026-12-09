package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// feedProblem is a problem+json body as a caller reads it.
type feedProblem struct {
	Status int    `json:"status"`
	Code   string `json:"code"`
	Field  string `json:"field"`
	Detail string `json:"detail"`
	Hint   string `json:"hint"`
}

func decodeProblem(t *testing.T, body []byte) feedProblem {
	t.Helper()
	var p feedProblem
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("body is not problem+json: %v (%s)", err, truncate(body))
	}
	return p
}

// TestCreateFeedEnabledIsHonouredOrRefused pins the three cases a create can carry for
// enabled: omitted and true register an enabled feed, and false is refused rather than
// silently registered as enabled. A build that cannot pause a feed must not accept a request
// that says it did.
func TestCreateFeedEnabledIsHonouredOrRefused(t *testing.T) {
	f := newFixture(t)

	create := func(t *testing.T, name string, enabled *bool) (int, []byte) {
		t.Helper()
		body := feedBody(name)
		if enabled != nil {
			body["enabled"] = *enabled
		}
		code, raw, _ := f.do(t, http.MethodPost, "/api/v1/feeds", f.tokens["admin"], body)
		return code, raw
	}
	stateOf := func(t *testing.T, raw []byte) (created struct {
		ID      string `json:"id"`
		Enabled *bool  `json:"enabled"`
	}) {
		t.Helper()
		if err := json.Unmarshal(raw, &created); err != nil {
			t.Fatalf("decode feed: %v (%s)", err, truncate(raw))
		}
		return created
	}

	// 1. The field omitted: registered and enabled, exactly as before.
	codeOmitted, rawOmitted := create(t, "feed-omitted", nil)
	if codeOmitted != http.StatusCreated {
		t.Fatalf("omitted enabled = %d (%s), want 201", codeOmitted, truncate(rawOmitted))
	}
	if got := stateOf(t, rawOmitted); got.Enabled == nil || !*got.Enabled {
		t.Fatalf("omitted enabled: feed enabled = %v, want true (%s)", got.Enabled, truncate(rawOmitted))
	}

	// 2. true: registered and enabled.
	yes := true
	codeTrue, rawTrue := create(t, "feed-true", &yes)
	if codeTrue != http.StatusCreated {
		t.Fatalf("enabled=true = %d (%s), want 201", codeTrue, truncate(rawTrue))
	}
	if got := stateOf(t, rawTrue); got.Enabled == nil || !*got.Enabled {
		t.Fatalf("enabled=true: feed enabled = %v, want true (%s)", got.Enabled, truncate(rawTrue))
	}

	// 3. false: refused with a problem object that says plainly what this build cannot do.
	no := false
	codeFalse, rawFalse := create(t, "feed-false", &no)
	if codeFalse != http.StatusUnprocessableEntity {
		t.Fatalf("enabled=false = %d (%s), want 422", codeFalse, truncate(rawFalse))
	}
	p := decodeProblem(t, rawFalse)
	if p.Code != app.CodeInvalidArgument {
		t.Fatalf("enabled=false code = %q, want %q", p.Code, app.CodeInvalidArgument)
	}
	if p.Field != "enabled" {
		t.Fatalf("enabled=false field = %q, want %q", p.Field, "enabled")
	}
	if !strings.Contains(p.Detail, "pause") || !strings.Contains(p.Detail, "Delete the feed") {
		t.Fatalf("enabled=false detail does not state the refusal and the remedy: %q", p.Detail)
	}

	// The refusal changed nothing: no feed was stored under that name.
	page, err := f.app.Intelligence.ListFeeds(f.adminCtx(), app.FeedFilter{})
	if err != nil {
		t.Fatalf("list feeds: %v", err)
	}
	for _, feed := range page.Feeds {
		if feed.Name == "feed-false" {
			t.Fatalf("a refused enabled=false create stored feed %q", feed.Name)
		}
	}
}
