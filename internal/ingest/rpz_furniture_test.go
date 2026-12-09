package ingest

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// TestRPZLocalDataImportsInsteadOfRefusingTheFeed is the feed-level face of the RPZ local-data
// rule. At a policy owner, an A, AAAA, MX or TXT record is the walled-garden form of a policy
// record, not a stray zone file: the owner becomes a block, the data is the sink this build
// cannot serve, and the collapsed-redirect warning says the answer was simplified. A body made
// only of them is therefore a valid feed, and the mixed body that used to fail — CNAME rules
// plus one local-data line — syncs whole. A record type the dialect does not read still refuses
// the document and leaves the entries in place.
func TestRPZLocalDataImportsInsteadOfRefusingTheFeed(t *testing.T) {
	h := newHarness(t)
	mode := "cname"
	bodies := map[string]string{
		"cname": "blocked.example.com CNAME .\nwalled.example.net CNAME .\n",
		// The local-data forms of a walled garden: three address/preference answers and a TXT.
		"localdata": "bad.domain.com A 10.0.0.1\n" +
			"v6.domain.com AAAA 2001:db8::1\n" +
			"mx.domain.com MX 0 wgmail.example.\n" +
			`txt.domain.com TXT "v=spf1 -all"` + "\n",
		// The body that stopped a working feed: CNAME rules plus one local-data line.
		"mixed": "blocked.example.com CNAME .\nwalled.example.net CNAME .\nbad.domain.com A 10.0.0.1\n",
		// A type this dialect does not read: still refused, still named by line.
		"unreadable": "ptr.example.com PTR host.example.com\n",
		// The zone's header alone: still furniture, still a body that says "nothing to block".
		"header": "$TTL 300\n@ 300 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 300\n@ IN NS ns.example.\n",
	}
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(bodies[mode]))
	})
	ctx := context.Background()
	feed, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "rpz", Format: storage.Format("rpz"), URL: srv.URL,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/terms",
		AckBy: "test", Class: "ads", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	syncer := NewSyncer(h.store, NewFetcher("test"),
		func(f storage.Feed, body io.Reader) (intelligence.Adapter, error) {
			return intelligence.NewByDialect(string(f.Format), body, intelligence.Source{ID: f.Name, Serial: f.URL})
		}, h.clock.Now)

	first, err := syncer.Sync(ctx, feed)
	if err != nil {
		t.Fatalf("first Sync: %v", err)
	}
	if first.Outcome != OutcomeOK || first.EntryCount != 2 {
		t.Fatalf("first sync = %s with %d entries, want ok with 2", first.Outcome, first.EntryCount)
	}

	// A local-data-only body is a valid feed: every record imports a block, the previous two
	// are replaced, and the report says the walled-garden answer was simplified.
	mode = "localdata"
	res, err := syncer.Sync(ctx, feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeOK || res.EntryCount != 4 || res.EntriesWritten != 4 || res.EntriesDeleted != 2 {
		t.Fatalf("local-data sync = %s (entries %d, written %d, deleted %d), want ok with 4 written and 2 deleted",
			res.Outcome, res.EntryCount, res.EntriesWritten, res.EntriesDeleted)
	}
	last, err := h.store.LastSync(ctx, feed.ID)
	if err != nil {
		t.Fatalf("LastSync: %v", err)
	}
	if want := "redirect_collapsed=4 (a walled garden is answered NXDOMAIN)"; last.Detail != want {
		t.Fatalf("sync detail = %q, want %q: every local-data record is a simplified answer", last.Detail, want)
	}
	entries, err := h.store.Entries(ctx, feed.ID)
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	bypattern := map[string]storage.Entry{}
	for _, e := range entries {
		bypattern[e.Pattern] = e
	}
	for _, want := range []struct{ pattern, sink string }{
		{"bad.domain.com", "10.0.0.1"},
		{"v6.domain.com", "2001:db8::1"},
		{"mx.domain.com", "0 wgmail.example."},
		{"txt.domain.com", `"v=spf1 -all"`},
	} {
		e, ok := bypattern[want.pattern]
		if !ok {
			t.Fatalf("%s was not imported; entries = %+v", want.pattern, entries)
		}
		if e.Action != "nxdomain" || e.Sink != want.sink {
			t.Fatalf("%s = action %s sink %q, want nxdomain with %q", want.pattern, e.Action, e.Sink, want.sink)
		}
	}

	// The mixed body keeps both kinds of rule.
	mode = "mixed"
	res, err = syncer.Sync(ctx, feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeOK || res.EntryCount != 3 || res.EntriesDeleted != 3 {
		t.Fatalf("mixed sync = %s (entries %d, deleted %d), want ok with 3 entries and the 3 that are gone deleted",
			res.Outcome, res.EntryCount, res.EntriesDeleted)
	}
	entries, err = h.store.Entries(ctx, feed.ID)
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	bypattern = map[string]storage.Entry{}
	for _, e := range entries {
		bypattern[e.Pattern] = e
	}
	if _, ok := bypattern["blocked.example.com"]; !ok {
		t.Fatalf("the CNAME rule was lost from a mixed body: %+v", entries)
	}
	if e, ok := bypattern["bad.domain.com"]; !ok || e.Sink != "10.0.0.1" {
		t.Fatalf("the local-data rule was lost from a mixed body: %+v", entries)
	}
	last, err = h.store.LastSync(ctx, feed.ID)
	if err != nil {
		t.Fatalf("LastSync: %v", err)
	}
	if !strings.Contains(last.Detail, "redirect_collapsed=1") {
		t.Fatalf("mixed sync detail = %q, want the one collapsed local-data answer", last.Detail)
	}

	// A type the dialect does not read still refuses the document, and the entries stay.
	mode = "unreadable"
	res, err = syncer.Sync(ctx, feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeParseFailed {
		t.Fatalf("outcome for an unreadable record type = %s, want %s", res.Outcome, OutcomeParseFailed)
	}
	if !strings.Contains(res.Detail, "line 1") {
		t.Fatalf("detail = %q, want it to name the first record", res.Detail)
	}
	if res.EntriesDeleted != 0 {
		t.Fatalf("entries_deleted = %d, want 0: a refused body deletes nothing", res.EntriesDeleted)
	}
	entries, err = h.store.Entries(ctx, feed.ID)
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("%d entries after a refused body, want the 3 the feed held: %+v", len(entries), entries)
	}

	// The header alone is still furniture, and a body that is only furniture still clears the
	// feed: that is the deliberate empty-list statement the runbook describes.
	mode = "header"
	res, err = syncer.Sync(ctx, feed)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if res.Outcome != OutcomeOK || res.EntryCount != 0 || res.EntriesDeleted != 3 {
		t.Fatalf("header-only sync = %s (entries %d, deleted %d), want ok with 0 entries and 3 deleted",
			res.Outcome, res.EntryCount, res.EntriesDeleted)
	}
}
