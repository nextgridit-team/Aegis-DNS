package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
)

// TestCreateFeedDialectIsHonouredOrRefused pins the dialect at registration. Every shape this
// build parses is stored as sent, an omitted dialect is hosts, and a shape no parser accepts is
// refused with the field and the accepted values - not registered and left to fail on the first
// sync, long after the caller could have corrected it.
func TestCreateFeedDialectIsHonouredOrRefused(t *testing.T) {
	f := newFixture(t)

	create := func(t *testing.T, name, dialect string, omit bool) (int, []byte) {
		t.Helper()
		body := feedBody(name)
		if omit {
			delete(body, "dialect")
		} else {
			body["dialect"] = dialect
		}
		code, raw, _ := f.do(t, http.MethodPost, "/api/v1/feeds", f.tokens["admin"], body)
		return code, raw
	}
	storedDialect := func(t *testing.T, raw []byte) string {
		t.Helper()
		var created struct {
			Dialect string `json:"dialect"`
		}
		if err := json.Unmarshal(raw, &created); err != nil {
			t.Fatalf("decode feed: %v (%s)", err, truncate(raw))
		}
		return created.Dialect
	}

	// 1. A dialect with no parser is refused at registration, naming the field and the values
	// this build does read.
	storedRows := func() string {
		page, err := f.app.Intelligence.ListFeeds(f.adminCtx(), app.FeedFilter{Limit: 1000})
		if err != nil {
			return "list failed: " + err.Error()
		}
		out := make([]string, 0, len(page.Feeds))
		for _, feed := range page.Feeds {
			out = append(out, feed.Name+"="+feed.Dialect)
		}
		return strings.Join(out, ", ")
	}
	codeBogus, rawBogus := create(t, "f-dial2", "bogus", false)
	if codeBogus != http.StatusUnprocessableEntity {
		t.Fatalf("dialect=bogus = %d (%s), want 422; stored feeds: %s",
			codeBogus, truncate(rawBogus), storedRows())
	}
	p := decodeProblem(t, rawBogus)
	t.Logf("dialect=bogus refused with: %s", rawBogus)
	if p.Code != app.CodeInvalidArgument {
		t.Fatalf("dialect=bogus code = %q, want %q", p.Code, app.CodeInvalidArgument)
	}
	if p.Field != "dialect" {
		t.Fatalf("dialect=bogus field = %q, want %q", p.Field, "dialect")
	}
	for _, want := range append(append([]string{}, intelligence.Dialects...), "bogus") {
		if !strings.Contains(p.Detail, want) {
			t.Fatalf("dialect=bogus detail does not name %q: %q", want, p.Detail)
		}
	}

	// The refusal stored nothing: no feed carries that name, and none carries the refused shape.
	page, err := f.app.Intelligence.ListFeeds(f.adminCtx(), app.FeedFilter{Limit: 1000})
	if err != nil {
		t.Fatalf("list feeds: %v", err)
	}
	for _, feed := range page.Feeds {
		if feed.Name == "f-dial2" {
			t.Fatalf("a refused dialect=bogus create stored feed %q", feed.Name)
		}
		if feed.Dialect == "bogus" {
			t.Fatalf("a refused dialect=bogus create stored a feed with dialect %q", feed.Dialect)
		}
	}

	// 2. Every dialect the document declares is accepted and comes back as sent.
	for i, dialect := range intelligence.Dialects {
		name := "f-dial-ok-" + strings.ReplaceAll(dialect, " ", "-")
		code, raw := create(t, name, dialect, false)
		if code != http.StatusCreated {
			t.Fatalf("dialect=%s = %d (%s), want 201", dialect, code, truncate(raw))
		}
		if got := storedDialect(t, raw); got != dialect {
			t.Fatalf("dialect=%s stored as %q, want %q (case %d)", dialect, got, dialect, i)
		}
	}

	// 3. An omitted dialect means hosts, the shape a source starts as.
	codeOmitted, rawOmitted := create(t, "f-dial-default", "", true)
	if codeOmitted != http.StatusCreated {
		t.Fatalf("omitted dialect = %d (%s), want 201", codeOmitted, truncate(rawOmitted))
	}
	if got := storedDialect(t, rawOmitted); got != intelligence.DialectHosts {
		t.Fatalf("omitted dialect stored as %q, want %q", got, intelligence.DialectHosts)
	}

	// 4. "auto" is not a shape this build parses: it names a detection step there is no code
	// for, so it is refused by name rather than stored and failing at sync.
	codeAuto, rawAuto := create(t, "f-dial-auto", "auto", false)
	if codeAuto != http.StatusUnprocessableEntity {
		t.Fatalf("dialect=auto = %d (%s), want 422", codeAuto, truncate(rawAuto))
	}
	if got := decodeProblem(t, rawAuto); got.Field != "dialect" {
		t.Fatalf("dialect=auto field = %q, want dialect", got.Field)
	}
}
