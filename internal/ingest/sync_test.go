package ingest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// syncHarness is a migrated store, a syncer over a test server, and an injected clock.
type syncHarness struct {
	t     *testing.T
	store *storage.Store
	clock *clock
	feed  storage.Feed
}

type clock struct{ t time.Time }

func (c *clock) Now() time.Time          { return c.t }
func (c *clock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func newHarness(t *testing.T) *syncHarness {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)}
	st, err := storage.Open(context.Background(), filepath.Join(t.TempDir(), "aegis.db"), storage.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return &syncHarness{t: t, store: st, clock: clk}
}

func (h *syncHarness) syncer(string) *Syncer {
	return NewSyncer(h.store, NewFetcher("test"), NewHostsAdapter, h.clock.Now)
}

func (h *syncHarness) register(t *testing.T, url string, class string, refresh time.Duration) storage.Feed {
	t.Helper()
	feed, err := h.store.CreateFeed(context.Background(), storage.NewFeed{
		Name:         "fixture",
		Format:       storage.FormatHosts,
		URL:          url,
		License:      storage.LicenseOperatorSupplied,
		TermsURL:     "https://example.com/terms",
		AckBy:        "test",
		Class:        class,
		RefreshEvery: refresh,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	h.feed = feed
	return feed
}

// server serves a fixed body and records the requests it saw.
type server struct {
	*httptest.Server
	requests []*http.Request
	headers  []http.Header
}

func newServer(t *testing.T, handler http.HandlerFunc) *server {
	t.Helper()
	s := &server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests = append(s.requests, r)
		s.headers = append(s.headers, r.Header.Clone())
		handler(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

const hostsBody = "0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.net\n"

// TestSyncStoresEntriesAndReportsOK is the base case.
func TestSyncStoresEntriesAndReportsOK(t *testing.T) {
	h := newHarness(t)
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte(hostsBody))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)

	res, err := h.syncer(srv.URL).Sync(context.Background(), feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeOK || res.EntriesWritten != 2 {
		t.Fatalf("result = %+v, want ok with 2 entries", res)
	}
	entries, err := h.store.Entries(context.Background(), feed.ID)
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	if len(entries) != 2 || entries[0].Pattern != "ads.example.com" {
		t.Fatalf("stored entries = %+v", entries)
	}
	if got := srv.headers[0].Get("User-Agent"); !strings.HasPrefix(got, "Aegis-DNS/test") {
		t.Fatalf("user agent = %q, want one naming Aegis and the version", got)
	}
}

// TestSecondSyncIsConditionalAndUnchanged is the conditional-request path: the ETag from the
// first sync is sent back, the source answers 304, and nothing is written.
func TestSecondSyncIsConditionalAndUnchanged(t *testing.T) {
	h := newHarness(t)
	etag := `"v1"`
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write([]byte(hostsBody))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	syncer := h.syncer(srv.URL)

	if _, err := syncer.Sync(context.Background(), feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}
	h.clock.Advance(time.Hour)
	res, err := syncer.Sync(context.Background(), feed)
	if err != nil {
		t.Fatalf("second Sync: %v", err)
	}
	if res.Outcome != OutcomeUnchanged {
		t.Fatalf("second sync = %+v, want unchanged", res)
	}
	if got := srv.headers[1].Get("If-None-Match"); got != etag {
		t.Fatalf("second request carried If-None-Match %q, want %q", got, etag)
	}
	if n := countSyncs(t, h.store, feed.ID); n != 1 {
		t.Fatalf("%d sync rows after an unchanged fetch, want 1 (only the successful one)", n)
	}
}

// TestFetchFailurePreservesEntries is the first of the two failure outcomes: a transport
// failure records a failed sync and leaves the entries alone.
func TestFetchFailurePreservesEntries(t *testing.T) {
	h := newHarness(t)
	ok := true
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(hostsBody))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	syncer := h.syncer(srv.URL)
	if _, err := syncer.Sync(context.Background(), feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}

	ok = false
	res, err := syncer.Sync(context.Background(), feed)
	if err != nil {
		t.Fatalf("Sync on a 500 returned a Go error rather than a recorded outcome: %v", err)
	}
	if res.Outcome != OutcomeFetchFailed {
		t.Fatalf("outcome = %s, want %s", res.Outcome, OutcomeFetchFailed)
	}
	if n := countEntries(t, h.store, feed.ID); n != 2 {
		t.Fatalf("%d entries after a failed fetch, want the previous 2 preserved", n)
	}
	last, err := h.store.LastSync(context.Background(), feed.ID)
	if err != nil {
		t.Fatalf("LastSync: %v", err)
	}
	if last.Outcome != string(OutcomeFetchFailed) || last.HTTPStatus != 500 {
		t.Fatalf("recorded sync = %+v, want a 500 fetch_failed", last)
	}
}

// TestZeroByteBodyIsAFailedSync is criterion 4's sharpest edge: success with no bytes is not
// an empty feed.
func TestZeroByteBodyIsAFailedSync(t *testing.T) {
	h := newHarness(t)
	empty := false
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if empty {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write([]byte(hostsBody))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	syncer := h.syncer(srv.URL)
	if _, err := syncer.Sync(context.Background(), feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}

	empty = true
	res, err := syncer.Sync(context.Background(), feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeFetchFailed {
		t.Fatalf("a 0-byte 200 recorded %s, want %s (zero bytes is not an empty feed)",
			res.Outcome, OutcomeFetchFailed)
	}
	if n := countEntries(t, h.store, feed.ID); n != 2 {
		t.Fatalf("%d entries after a 0-byte body, want the previous 2 preserved", n)
	}
}

// TestEmptyListEmptiesTheFeed is the other side: a real, parsed, empty list is valid and the
// feed publishes nothing.
func TestEmptyListEmptiesTheFeed(t *testing.T) {
	h := newHarness(t)
	body := hostsBody
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	syncer := h.syncer(srv.URL)
	if _, err := syncer.Sync(context.Background(), feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}

	body = "# a list with no entries\n"
	res, err := syncer.Sync(context.Background(), feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeOK {
		t.Fatalf("an empty list recorded %s, want ok", res.Outcome)
	}
	if n := countEntries(t, h.store, feed.ID); n != 0 {
		t.Fatalf("%d entries after an empty list, want 0", n)
	}
}

// TestParseFailurePreservesEntries is the second failure outcome: bad new data must not
// destroy good old data, and the parse error is recorded on the row.
func TestParseFailurePreservesEntries(t *testing.T) {
	h := newHarness(t)
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(hostsBody))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	syncer := h.syncer(srv.URL)
	if _, err := syncer.Sync(context.Background(), feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}

	badSyncer := NewSyncer(h.store, NewFetcher("test"), func(storage.Feed, io.Reader) (intelligence.Adapter, error) {
		return nil, fmt.Errorf("ingest: unparsable body at line 3")
	}, h.clock.Now)
	res, err := badSyncer.Sync(context.Background(), feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeParseFailed {
		t.Fatalf("outcome = %s, want %s", res.Outcome, OutcomeParseFailed)
	}
	if n := countEntries(t, h.store, feed.ID); n != 2 {
		t.Fatalf("%d entries after a parse failure, want the previous 2 preserved", n)
	}
	last, err := h.store.LastSync(context.Background(), feed.ID)
	if err != nil {
		t.Fatalf("LastSync: %v", err)
	}
	if !strings.Contains(last.Detail, "unparsable") {
		t.Fatalf("recorded detail = %q, want the parse error", last.Detail)
	}
}

// TestPlainTextErrorPageIsRefusedWhole is the hole this grammar exists to close. A proxy that
// answers a feed URL with an error status rarely answers HTML: 502, 429 and 503 pages are
// commonly a bare line of text, and a hosts parser that scanned such a line for name-shaped
// tokens imported "502", "bad" and "gateway" as rules. The next publish then deleted the real
// blocks, so the fetch that failed destroyed the thing the feed was there to serve.
//
// Every body here is prose, not a list: three words, two words, a sentence with a colon, a JSON
// error object. None is a hosts line, so each must refuse the document — no entries written, no
// entries deleted, no generation published — and the refusal must say which line it could not
// read and show what it read, because "the feed is empty" would be a lie about a body that was
// never empty.
func TestPlainTextErrorPageIsRefusedWhole(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"plain 502", "502 Bad Gateway\n"},
		{"plain 429", "429 Too Many Requests\n"},
		{"plain 503", "Service Unavailable\n"},
		{"error sentence", "Error: upstream request timed out\n"},
		{"json error body", `{"error":"502 Bad Gateway"}` + "\n"},
		{"content-type style page", "Error: the upstream server did not respond in time\nContact the site owner.\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCompileHarness(t)
			ctx := context.Background()
			feed := h.syncedFeed(t, "ads", "0.0.0.0 blocked.test\n0.0.0.0 tracker.test\n")
			if n := countEntries(t, h.store, feed.ID); n != 2 {
				t.Fatalf("%d entries after the good body, want 2", n)
			}
			first, err := h.compiler().Compile(ctx)
			if err != nil {
				t.Fatalf("first Compile: %v", err)
			}
			if first.Rules != 2 {
				t.Fatalf("first compile published %d rules, want 2", first.Rules)
			}

			body := tc.body
			srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(body))
			})
			feed.URL = srv.URL
			res, err := h.syncer(srv.URL).Sync(ctx, feed)
			if err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if res.Outcome != OutcomeParseFailed {
				t.Fatalf("outcome = %s (%q), want %s: an error page is not a list",
					res.Outcome, res.Detail, OutcomeParseFailed)
			}
			if res.EntriesDeleted != 0 || res.EntriesWritten != 0 {
				t.Fatalf("entries_deleted=%d entries_written=%d, want 0 and 0: a refused body changes nothing",
					res.EntriesDeleted, res.EntriesWritten)
			}
			if !strings.Contains(res.Detail, "line 1") {
				t.Fatalf("detail = %q, want it to name the line it could not read", res.Detail)
			}
			if quoted := strconv.Quote(strings.SplitN(tc.body, "\n", 2)[0]); !strings.Contains(res.Detail, quoted) {
				t.Fatalf("detail = %q, want it to quote %s", res.Detail, quoted)
			}
			if n := countEntries(t, h.store, feed.ID); n != 2 {
				t.Fatalf("%d entries after an error page, want the previous 2 preserved", n)
			}

			second, err := h.compiler().Compile(ctx)
			if err != nil {
				t.Fatalf("Compile after the refusal: %v", err)
			}
			if !second.Unchanged || second.Generation != first.Generation {
				t.Fatalf("compile after a refusal = %+v, want unchanged at generation %d: a refused body publishes nothing",
					second, first.Generation)
			}

			// A later complete body still syncs: the refusal is a verdict about one response,
			// not a latch on the feed.
			body = "0.0.0.0 blocked.test\n"
			recovered, err := h.syncer(srv.URL).Sync(ctx, feed)
			if err != nil {
				t.Fatalf("recovering Sync: %v", err)
			}
			if recovered.Outcome != OutcomeOK || recovered.EntryCount != 1 {
				t.Fatalf("recovering sync = %+v, want ok with 1 entry", recovered)
			}
			if n := countEntries(t, h.store, feed.ID); n != 1 {
				t.Fatalf("%d entries after a complete body, want 1", n)
			}
		})
	}
}

// TestHTMLBodyIsARefusal is the other half of the markup refusal: a page served as a feed
// is refused as a parse failure naming the cause, not applied as junk entries and not
// surfaced as an internal storage error. The previous entries stay.
func TestHTMLBodyIsARefusal(t *testing.T) {
	h := newHarness(t)
	requests := 0
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests > 1 {
			_, _ = w.Write([]byte("<!DOCTYPE html>\n<html><head><title>502 Bad Gateway</title></head>\n" +
				"<body><h1>502 Bad Gateway</h1><p>upstream did not respond</p></body></html>\n"))
			return
		}
		_, _ = w.Write([]byte(hostsBody))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	syncer := h.syncer(srv.URL)
	if _, err := syncer.Sync(context.Background(), feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}

	res, err := syncer.Sync(context.Background(), feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeParseFailed {
		t.Fatalf("outcome = %s, want %s", res.Outcome, OutcomeParseFailed)
	}
	if !strings.Contains(res.Detail, "markup") {
		t.Fatalf("detail = %q, want it to say the body is markup", res.Detail)
	}
	if n := countEntries(t, h.store, feed.ID); n != 2 {
		t.Fatalf("%d entries after an HTML body, want the previous 2 preserved", n)
	}
	last, err := h.store.LastSync(context.Background(), feed.ID)
	if err != nil {
		t.Fatalf("LastSync: %v", err)
	}
	if last.Outcome != string(OutcomeParseFailed) || !strings.Contains(last.Detail, "markup") {
		t.Fatalf("recorded sync = %+v, want parse_failed naming markup", last)
	}
}

// TestMarkupIsRefusedByFirstToken pins the subject of the refusal to the body's first token
// rather than a list of known openings. A comment or an element can come before the doctype
// an allowlist would look for, and an error page need not be a complete document at all.
// Every shape here is a document served where a feed belongs; none may replace the feed.
func TestMarkupIsRefusedByFirstToken(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"comment before doctype", []byte("<!-- served by edge cache -->\n<!doctype html>\n<html><body>502</body></html>\n")},
		{"bare element error page", []byte("<div>502 Bad Gateway</div>\n")},
		{"leading whitespace", []byte("\n	  <body>maintenance</body>\n")},
		{"UTF-8 BOM then element", append([]byte{0xEF, 0xBB, 0xBF}, []byte("<html><body>login</body></html>\n")...)},
		{"no-break space then element", []byte("\u00a0<html>\n<body>502 Bad Gateway</body>\ntrap-nbsp.example\n</html>\n")},
		{"vertical tab then element", []byte("\v<html>\n<body>502 Bad Gateway</body>\ntrap-vtab.example\n</html>\n")},
		{"form feed then element", []byte("\f<html>\n<body>502 Bad Gateway</body>\ntrap-ff.example\n</html>\n")},
		{"XML envelope", []byte("<?xml version=\"1.0\"?>\n<hosts><host name=\"x\"/></hosts>\n")},
		// The three prefixes that used to be refused for the wrong reason. Each is an error page
		// with one byte stuck in front of it; read as content, that byte made the first token
		// corrupt, the dialect reported one unreadable line, and the operator was told the feed
		// was empty. The verdict is markup, because the page is what is there.
		{"zero-width space then element", []byte("\u200b<html><body>502 Bad Gateway</body></html>\n")},
		{"NUL then element", []byte("\x00<html><body>503</body></html>\n")},
		{"cut UTF-8 lead byte then element", []byte("\xe2\x82<html><body>504</body></html>\n")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			var body []byte
			srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(body)
			})
			feed := h.register(t, srv.URL, "ads", time.Hour)
			syncer := h.syncer(srv.URL)

			body = []byte(hostsBody)
			if _, err := syncer.Sync(context.Background(), feed); err != nil {
				t.Fatalf("first Sync: %v", err)
			}
			body = tc.body
			res, err := syncer.Sync(context.Background(), feed)
			if err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if res.Outcome != OutcomeParseFailed {
				t.Fatalf("outcome = %s, want %s", res.Outcome, OutcomeParseFailed)
			}
			if !strings.Contains(res.Detail, "markup, not a feed") {
				t.Fatalf("detail = %q, want it to say the body is markup, not a feed", res.Detail)
			}
			if res.EntriesDeleted != 0 {
				t.Fatalf("entries_deleted = %d, want 0", res.EntriesDeleted)
			}
			if n := countEntries(t, h.store, feed.ID); n != 2 {
				t.Fatalf("%d entries after a markup body, want the previous 2 preserved", n)
			}
		})
	}
}

// TestTruncatedBodyIsRefusedAndPreservesEntries is the completeness rule. A response cut
// short — whether its declared Content-Length is never reached or it is a chunked body that
// ends mid-line — is recorded as truncated, deletes nothing, leaves the previous entries in
// place, and publishes nothing new. A complete body after it still syncs.
//
// The first case is carried by the transport, not by this package: net/http compares the bytes
// it received against the declared Content-Length and reports the short read as
// io.ErrUnexpectedEOF, which fetch.go maps to ErrTruncated. That is why there is no separate
// Content-Length comparison in fetch.go to reach; this case fails at the read, and the detail
// names the transfer rather than a length.
func TestTruncatedBodyIsRefusedAndPreservesEntries(t *testing.T) {
	cases := []struct {
		name    string
		respond func(w http.ResponseWriter, r *http.Request, good string)
		detail  string
	}{
		{
			name: "declared length not met",
			respond: func(w http.ResponseWriter, r *http.Request, good string) {
				// The transport refuses to hand back a body shorter than this declaration.
				w.Header().Set("Content-Length", strconv.Itoa(len(good)+64))
				_, _ = w.Write([]byte(good[:32]))
			},
			detail: "truncated",
		},
		{
			name: "chunked body ends mid-line",
			respond: func(w http.ResponseWriter, r *http.Request, good string) {
				// Stop inside the second name, at a byte that is not a line boundary, and
				// flush so the response is chunked and declares no Content-Length.
				_, _ = w.Write([]byte(good[:34]))
				w.(http.Flusher).Flush()
			},
			detail: "newline",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			mode := ""
			srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "":
					_, _ = w.Write([]byte(hostsBody))
				case "recovered":
					_, _ = w.Write([]byte(hostsBody + "0.0.0.0 extra.example\n"))
				default:
					tc.respond(w, r, hostsBody)
				}
			})
			feed := h.register(t, srv.URL, "ads", time.Hour)
			syncer := h.syncer(srv.URL)
			ctx := context.Background()
			if _, err := syncer.Sync(ctx, feed); err != nil {
				t.Fatalf("first Sync: %v", err)
			}
			compiler := NewCompiler(h.store, t.TempDir(), "0.0.0", config.ClientIdentity{}, h.clock.Now)
			before, err := compiler.Compile(ctx)
			if err != nil {
				t.Fatalf("first Compile: %v", err)
			}
			if before.Rules != 2 {
				t.Fatalf("first generation has %d rules, want 2", before.Rules)
			}

			mode = tc.name
			res, err := syncer.Sync(ctx, feed)
			if err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if res.Outcome != OutcomeTruncated {
				t.Fatalf("outcome = %s, want %s", res.Outcome, OutcomeTruncated)
			}
			if !strings.Contains(res.Detail, tc.detail) {
				t.Fatalf("detail = %q, want it to mention %q", res.Detail, tc.detail)
			}
			if res.EntriesDeleted != 0 {
				t.Fatalf("entries_deleted = %d, want 0: a fragment must not delete entries", res.EntriesDeleted)
			}
			entries, err := h.store.Entries(ctx, feed.ID)
			if err != nil {
				t.Fatalf("Entries: %v", err)
			}
			if len(entries) != 2 {
				t.Fatalf("%d entries after a truncated body, want 2", len(entries))
			}
			if !hasPattern(entries, "tracker.example.net") {
				t.Fatalf("the previous entries no longer block tracker.example.net: %+v", entries)
			}
			after, err := compiler.Compile(ctx)
			if err != nil {
				t.Fatalf("second Compile: %v", err)
			}
			if !after.Unchanged || after.Generation != before.Generation {
				t.Fatalf("generation moved from %d to %d after a truncated body", before.Generation, after.Generation)
			}

			mode = "recovered"
			res, err = syncer.Sync(ctx, feed)
			if err != nil {
				t.Fatalf("Sync after recovery: %v", err)
			}
			if res.Outcome != OutcomeOK || res.EntryCount != 3 {
				t.Fatalf("a complete body after a truncation = %+v, want ok with 3 entries", res)
			}
		})
	}
}

func hasPattern(entries []storage.Entry, pattern string) bool {
	for _, e := range entries {
		if e.Pattern == pattern {
			return true
		}
	}
	return false
}

// TestSizeCapIsEnforcedWhileReading checks the cap is a STREAM limit: the server streams
// without end and without a Content-Length, so a cap applied after the read would sit there
// until the client timeout. The test therefore asserts both the error and that it arrived
// quickly, which is the difference between "rejected" and "rejected eventually".
func TestSizeCapIsEnforcedWhileReading(t *testing.T) {
	h := newHarness(t)
	chunk := strings.Repeat("# filler line\n", 64)
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		// No Content-Length, and no end: a cap read from a header would have nothing to read.
		for {
			if _, err := w.Write([]byte(chunk)); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	syncer := NewSyncer(h.store, NewFetcher("test", WithMaxBytes(4096)), NewHostsAdapter, h.clock.Now)

	startedAt := time.Now()
	res, err := syncer.Sync(context.Background(), feed)
	elapsed := time.Since(startedAt)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeFetchFailed || !strings.Contains(res.Detail, "size cap") {
		t.Fatalf("result = %+v, want a fetch failure naming the size cap", res)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("the cap took %s to bite against an endless source: it is checked after reading, not while reading", elapsed)
	}
}

// TestRedirectLimit stops a redirect loop rather than following it.
func TestRedirectLimit(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/again", http.StatusFound)
	}))
	defer srv.Close()

	h := newHarness(t)
	feed := h.register(t, srv.URL, "ads", time.Hour)
	res, err := h.syncer(srv.URL).Sync(context.Background(), feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeFetchFailed || !strings.Contains(res.Detail, "redirect") {
		t.Fatalf("result = %+v, want a fetch failure naming redirects", res)
	}
}

// TestCancellationBeforeAFetchIsNotASyncFailure: our own cancellation is a caller-side
// event, not the feed's failure, so it returns an error and records nothing. Recording a sync
// row for it would put our restarts into the feed's history.
func TestCancellationBeforeAFetchIsNotASyncFailure(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(hostsBody))
	})
	h := newHarness(t)
	feed := h.register(t, srv.URL, "ads", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err == nil {
		t.Fatal("a cancelled context returned no error")
	}
	if n := countSyncs(t, h.store, feed.ID); n != 0 {
		t.Fatalf("%d sync rows recorded for our own cancellation, want 0", n)
	}
}

// TestFetchTimeoutIsRecordedAsAFailure: once bytes are being waited for, a deadline IS the
// feed's failure and belongs in its history.
func TestFetchTimeoutIsRecordedAsAFailure(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(hostsBody))
	})
	h := newHarness(t)
	feed := h.register(t, srv.URL, "ads", time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	res, err := h.syncer(srv.URL).Sync(ctx, feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeFetchFailed {
		t.Fatalf("outcome = %s, want %s for a timed-out fetch", res.Outcome, OutcomeFetchFailed)
	}
	if n := countSyncs(t, h.store, feed.ID); n != 1 {
		t.Fatalf("%d sync rows after a timed-out fetch, want 1", n)
	}
}

func countEntries(t *testing.T, st *storage.Store, feedID int64) int {
	t.Helper()
	entries, err := st.Entries(context.Background(), feedID)
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	return len(entries)
}

func countSyncs(t *testing.T, st *storage.Store, feedID int64) int {
	t.Helper()
	var n int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM feed_syncs WHERE feed_id = ?`, feedID).Scan(&n); err != nil {
		t.Fatalf("count syncs: %v", err)
	}
	return n
}

// stubAdapter reports what a test tells it: n entries and the given drop counts.
type stubAdapter struct {
	entries []intelligence.Entry
	drops   intelligence.Drops
	i       int
}

func (a *stubAdapter) Next() (intelligence.Entry, error) {
	if a.i >= len(a.entries) {
		return intelligence.Entry{}, io.EOF
	}
	e := a.entries[a.i]
	a.i++
	return e, nil
}

func (a *stubAdapter) Drops() intelligence.Drops { return a.drops }

// TestEmptyFeedRequiresAPositiveStatement is D58's first leg: zero entries AND zero refused
// content is a well-formed empty document, so the feed is emptied and the sync is recorded as
// ok. The zero-drop case cannot be produced by the hosts adapter (a 0-byte body is caught as a
// fetch failure), so it is driven through a stub adapter — the loop's rule is what is under
// test here.
func TestEmptyFeedRequiresAPositiveStatement(t *testing.T) {
	h := newHarness(t)
	body := hostsBody
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	ctx := context.Background()
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}
	// A different body, so the digest differs and the loop actually runs its emptiness rule.
	body = "# the list is empty this week\n"

	// Zero entries and zero refused content: the loop's own rule, tested without an adapter
	// that would add counts of its own.
	stub := &stubAdapter{drops: intelligence.NewDrops(nil)}
	syncer := NewSyncer(h.store, NewFetcher("test"),
		func(storage.Feed, io.Reader) (intelligence.Adapter, error) { return stub, nil }, h.clock.Now)
	res, err := syncer.Sync(ctx, feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeOK {
		t.Fatalf("a positive empty statement recorded %s, want ok", res.Outcome)
	}
	if n := countEntries(t, h.store, feed.ID); n != 0 {
		t.Fatalf("%d entries after a stated empty feed, want 0", n)
	}
}

// TestRefusedEmptyKeepsEntries is D58's second leg: zero entries with refused content is a
// body the adapter could not read as a list, so it is refused — preserved, recorded as
// refused_empty (not fetch_failed), with both counts in the detail.
func TestRefusedEmptyKeepsEntries(t *testing.T) {
	h := newHarness(t)
	body := hostsBody
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	ctx := context.Background()
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}
	good, err := h.store.LastSuccessfulSync(ctx, feed.ID)
	if err != nil {
		t.Fatalf("LastSuccessfulSync: %v", err)
	}

	// Only public-suffix entries: readable lines, nothing importable. The clock moves first,
	// so a freshness input taken from the newest row would be visibly later than the last
	// successful one.
	h.clock.Advance(30 * time.Minute)
	body = "0.0.0.0 com\n0.0.0.0 co.uk\n"
	res, err := h.syncer(srv.URL).Sync(ctx, feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeRefusedEmpty {
		t.Fatalf("outcome = %s, want %s (not fetch_failed: the source answered)", res.Outcome, OutcomeRefusedEmpty)
	}
	if n := countEntries(t, h.store, feed.ID); n != 2 {
		t.Fatalf("%d entries after a refused empty, want the previous 2 preserved", n)
	}
	last, err := h.store.LastSync(ctx, feed.ID)
	if err != nil {
		t.Fatalf("LastSync: %v", err)
	}
	if last.Outcome != string(OutcomeRefusedEmpty) {
		t.Fatalf("recorded outcome = %q, want %q", last.Outcome, OutcomeRefusedEmpty)
	}
	if !strings.Contains(last.Detail, "refused-content=2") {
		t.Fatalf("detail = %q, want both counts in it", last.Detail)
	}
	// D58: freshness does not move — the last SUCCESSFUL sync is still the earlier one.
	after, err := h.store.LastSuccessfulSync(ctx, feed.ID)
	if err != nil {
		t.Fatalf("LastSuccessfulSync: %v", err)
	}
	if !after.FinishedAt.Equal(good.FinishedAt) {
		t.Fatalf("the last successful sync moved to %s from %s: a refused body changed the freshness input",
			after.FinishedAt, good.FinishedAt)
	}
}

// TestWhitespaceOnlyBodyRefuses pins the exact case: a body that is nothing but blank
// space is an absence, not a statement that the feed is empty, so it must not destroy the
// feed's entries.
func TestWhitespaceOnlyBodyRefuses(t *testing.T) {
	h := newHarness(t)
	body := hostsBody
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	ctx := context.Background()
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}

	body = "\n \n\t\n"
	res, err := h.syncer(srv.URL).Sync(ctx, feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeRefusedEmpty {
		t.Fatalf("a whitespace-only body recorded %s, want %s", res.Outcome, OutcomeRefusedEmpty)
	}
	if n := countEntries(t, h.store, feed.ID); n != 2 {
		t.Fatalf("%d entries after a whitespace-only body, want the previous 2 preserved", n)
	}
	if !strings.Contains(res.Detail, "blanks=") {
		t.Fatalf("detail = %q, want the blank count", res.Detail)
	}
}

// TestThreeOutcomesAreThreeDistinctRows: an unparsable body is still a parse failure, so
// fetch_failed, parse_failed and refused_empty are three different rows an operator can tell
// apart.
func TestThreeOutcomesAreThreeDistinctRows(t *testing.T) {
	h := newHarness(t)
	body := hostsBody
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	ctx := context.Background()
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}

	// refused_empty: readable, nothing importable.
	body = "0.0.0.0 com\n"
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("refused_empty Sync: %v", err)
	}

	// parse_failed: the adapter cannot read the body at all.
	badSyncer := NewSyncer(h.store, NewFetcher("test"),
		func(storage.Feed, io.Reader) (intelligence.Adapter, error) {
			return nil, fmt.Errorf("ingest: %w at line 1", intelligence.ErrUnparsable)
		}, h.clock.Now)
	if _, err := badSyncer.Sync(ctx, feed); err != nil {
		t.Fatalf("parse_failed Sync: %v", err)
	}

	// fetch_failed: the source does not answer.
	failSyncer := NewSyncer(h.store, NewFetcher("test"), NewHostsAdapter, h.clock.Now)
	if _, err := failSyncer.Sync(ctx, storage.Feed{ID: feed.ID, URL: "http://127.0.0.1:1/none", Format: feed.Format}); err != nil {
		t.Fatalf("fetch_failed Sync: %v", err)
	}

	rows, err := h.store.DB().Query(`SELECT outcome FROM feed_syncs WHERE feed_id = ? ORDER BY id`, feed.ID)
	if err != nil {
		t.Fatalf("read rows: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got = append(got, o)
	}
	// Literal strings, not the constants: if two outcomes ever collapse to one value this test
	// must fail, and comparing against the constants would move both sides together.
	want := []string{"ok", "refused_empty", "parse_failed", "fetch_failed"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("recorded outcomes = %v, want %v", got, want)
	}
}
