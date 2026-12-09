package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// TestEverySupportedDialectSyncs is the control for the markup and completeness refusals:
// a body that really is a list still imports through the production adapter selection.
func TestEverySupportedDialectSyncs(t *testing.T) {
	cases := []struct {
		format  string
		body    string
		pattern string
	}{
		{intelligence.DialectHosts, "0.0.0.0 hosts.fmt.example\n", "hosts.fmt.example"},
		{intelligence.DialectAdblock, "||adblock.fmt.example^\n", "adblock.fmt.example"},
		{intelligence.DialectRPZ, "rpz.fmt.example CNAME .\n", "rpz.fmt.example"},
	}
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			feed, store, syncer, ctx := syncFixture(t, storage.Format(tc.format), tc.body)
			res, err := syncer.Sync(ctx, feed)
			if err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if res.Outcome != ingest.OutcomeOK || res.EntriesWritten != 1 {
				t.Fatalf("result = %+v, want ok with 1 entry", res)
			}
			assertPattern(t, ctx, store, feed, tc.pattern)
		})
	}
}

// TestAutoDialectSyncsAsHosts covers the default a caller gets by omitting the field,
// including an auto feed already in storage: "auto" resolves to hosts and does not sit in
// storage as a dialect that can never sync.
func TestAutoDialectSyncsAsHosts(t *testing.T) {
	feed, store, syncer, ctx := syncFixture(t, storage.Format("auto"), "0.0.0.0 auto.fmt.example\n")
	res, err := syncer.Sync(ctx, feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != ingest.OutcomeOK || res.EntriesWritten != 1 {
		t.Fatalf("result = %+v, want ok with 1 entry", res)
	}
	assertPattern(t, ctx, store, feed, "auto.fmt.example")
}

// TestUnknownStoredDialectIsRefusedAtSync keeps the other half honest: a row with a dialect
// this build cannot parse is refused rather than guessed, and the refusal names the dialect.
func TestUnknownStoredDialectIsRefusedAtSync(t *testing.T) {
	feed, _, syncer, ctx := syncFixture(t, storage.Format("csv"), "0.0.0.0 x.example\n")
	res, err := syncer.Sync(ctx, feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != ingest.OutcomeParseFailed {
		t.Fatalf("outcome = %s, want %s", res.Outcome, ingest.OutcomeParseFailed)
	}
	if !strings.Contains(res.Detail, "cannot parse") {
		t.Fatalf("detail = %q, want it to say the dialect cannot be parsed", res.Detail)
	}
}

func syncFixture(t *testing.T, format storage.Format, body string) (storage.Feed, *storage.Store, *ingest.Syncer, context.Context) {
	t.Helper()
	ctx := context.Background()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "aegis.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	feed, err := store.CreateFeed(ctx, storage.NewFeed{
		Name: "fmt-" + string(format), Format: format, URL: srv.URL,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/terms",
		AckBy: "test", Class: "ads", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	syncer := ingest.NewSyncer(store, ingest.NewFetcher("test"), adapterFor, nil)
	return feed, store, syncer, ctx
}

func assertPattern(t *testing.T, ctx context.Context, store *storage.Store, feed storage.Feed, pattern string) {
	t.Helper()
	entries, err := store.Entries(ctx, feed.ID)
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	for _, e := range entries {
		if e.Pattern == pattern {
			return
		}
	}
	t.Fatalf("entries = %+v, want %q", entries, pattern)
}
