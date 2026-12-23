package storage

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testStore opens a migrated store in a temp directory with an injectable clock. The clock
// is what lets the incremental test prove that untouched rows keep their original
// updated_at without sleeping.
func testStore(t *testing.T) (*Store, *testClock) {
	t.Helper()
	clk := &testClock{t: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "aegis.db"), WithClock(clk.Now))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return s, clk
}

type testClock struct {
	t time.Time
}

func (c *testClock) Now() time.Time { return c.t }

func (c *testClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func mustFeed(t *testing.T, s *Store, name string) Feed {
	t.Helper()
	f, err := s.CreateFeed(context.Background(), NewFeed{
		Name:         name,
		Format:       FormatHosts,
		URL:          "/fixtures/" + name + ".hosts",
		License:      LicenseOperatorSupplied,
		AckBy:        "test",
		Class:        "ads",
		RefreshEvery: 6 * time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	return f
}

// blocklist builds n entries shaped like an adapter's output.
func blocklist(n int) []Entry {
	out := make([]Entry, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, Entry{
			Pattern:      fmt.Sprintf("h%d.example.com", i),
			Match:        "exact",
			Action:       "nxdomain",
			Sink:         "0.0.0.0",
			SourceSerial: "etag-1",
		})
	}
	return out
}

func countRows(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

// TestMigrateIsANoOpTheSecondTime is proof 5: empty to head in one command, and re-running
// is a no-op.
func TestMigrateIsANoOpTheSecondTime(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	before := countRows(t, s, `SELECT COUNT(*) FROM goose_db_version`)
	tables := countRows(t, s, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('feeds','feed_syncs','entries')`)
	if tables != 3 {
		t.Fatalf("%d of the three tables exist after one Migrate", tables)
	}

	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	after := countRows(t, s, `SELECT COUNT(*) FROM goose_db_version`)
	if after != before {
		t.Fatalf("second Migrate added %d goose rows (was %d, now %d): re-running is not a no-op",
			after-before, before, after)
	}
	t.Logf("migrations: %d goose_db_version rows after two Migrate calls", after)
}

// TestMigrateReachesHead is the same claim at the SQL level: the schema is at head and each
// migration is recorded once, so a new migration does not silently skip.
func TestMigrateReachesHead(t *testing.T) {
	s, _ := testStore(t)
	var head int64
	if err := s.DB().QueryRow(`SELECT MAX(version_id) FROM goose_db_version`).Scan(&head); err != nil {
		t.Fatalf("read version: %v", err)
	}
	if head != 18 {
		t.Fatalf("schema version %d, want 18 (init + sync conditions + management + idempotency + idempotency claim + approvals + expiry sweep + expiry announced + retention + webhooks + detection + policy networks + findings + detection memory + evidence + finding marks)", head)
	}
	var applied int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM goose_db_version WHERE version_id = 2`).Scan(&applied); err != nil {
		t.Fatalf("count applied: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration 2 recorded %d times, want 1", applied)
	}
}

// TestApplySyncIsIdempotent is proof 1: the same bytes twice writes nothing the second
// time, and proves it by the write counts the call returns rather than by comparing state.
func TestApplySyncIsIdempotent(t *testing.T) {
	s, clk := testStore(t)
	ctx := context.Background()
	feed := mustFeed(t, s, "ads")

	in := SyncInput{Digest: "sha256:aaa", Serial: "etag-1", HTTPStatus: 200, Bytes: 4096, Entries: blocklist(1000)}
	first, err := s.ApplySync(ctx, feed.ID, in)
	if err != nil {
		t.Fatalf("first ApplySync: %v", err)
	}
	if first.Unchanged || first.EntriesWritten != 1000 || first.EntriesDeleted != 0 {
		t.Fatalf("first sync = %+v, want 1000 written", first)
	}
	syncsBefore := countRows(t, s, `SELECT COUNT(*) FROM feed_syncs WHERE feed_id = ?`, feed.ID)

	clk.Advance(time.Hour)
	second, err := s.ApplySync(ctx, feed.ID, in)
	if err != nil {
		t.Fatalf("second ApplySync: %v", err)
	}
	if !second.Unchanged {
		t.Fatalf("re-syncing identical bytes returned Unchanged=false (%+v)", second)
	}
	if second.EntriesWritten != 0 || second.EntriesDeleted != 0 {
		t.Fatalf("re-sync wrote %d and deleted %d rows, want 0 and 0", second.EntriesWritten, second.EntriesDeleted)
	}
	if second.SyncID != 0 {
		t.Fatalf("re-sync produced sync id %d, want none", second.SyncID)
	}
	if syncsAfter := countRows(t, s, `SELECT COUNT(*) FROM feed_syncs WHERE feed_id = ?`, feed.ID); syncsAfter != syncsBefore {
		t.Fatalf("sync rows went %d -> %d on an unchanged re-sync", syncsBefore, syncsAfter)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM entries WHERE feed_id = ?`, feed.ID); n != 1000 {
		t.Fatalf("%d entries stored, want 1000", n)
	}
}

// TestApplySyncAcceptsDuplicateKeysInOneDocument checks that a feed document that repeats a
// name (a list concatenated from several sources, or the same host listed twice) syncs
// instead of failing the transaction on the entries primary key. The stored set is the
// deduplicated one, and the first occurrence in document order is what is kept.
func TestApplySyncAcceptsDuplicateKeysInOneDocument(t *testing.T) {
	entry := func(pattern, match, sink string) Entry {
		return Entry{Pattern: pattern, Match: match, Action: "nxdomain", Sink: sink, SourceSerial: "etag-1"}
	}
	large := blocklist(1000)
	largeWithDup := make([]Entry, 0, len(large)+1)
	largeWithDup = append(largeWithDup, large[:500]...)
	largeWithDup = append(largeWithDup, large[499]) // the same key again, mid-list
	largeWithDup = append(largeWithDup, large[500:]...)

	cases := []struct {
		name    string
		entries []Entry
		want    int    // rows written by the sync
		stored  int    // rows in entries afterwards
		sink    string // stored sink, checked only when non-empty
	}{
		{
			name:    "exact duplicate",
			entries: []Entry{entry("dup.example.com", "exact", "0.0.0.0"), entry("dup.example.com", "exact", "0.0.0.0")},
			want:    1,
			stored:  1,
		},
		{
			name:    "same name under two matches",
			entries: []Entry{entry("both.example.com", "exact", "0.0.0.0"), entry("both.example.com", "subdomains", "")},
			want:    2,
			stored:  2,
		},
		{
			name:    "duplicate in the middle of a large list",
			entries: largeWithDup,
			want:    1000,
			stored:  1000,
		},
		{
			name:    "first occurrence wins when the duplicate differs",
			entries: []Entry{entry("first.example.com", "exact", "0.0.0.0"), entry("first.example.com", "exact", "127.0.0.1")},
			want:    1,
			stored:  1,
			sink:    "0.0.0.0",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := testStore(t)
			ctx := context.Background()
			feed := mustFeed(t, s, "dup-"+strings.ReplaceAll(tc.name, " ", "-"))
			res, err := s.ApplySync(ctx, feed.ID, SyncInput{Digest: "sha256:dup", Entries: tc.entries})
			if err != nil {
				t.Fatalf("ApplySync: %v", err)
			}
			if res.EntriesWritten != tc.want || res.EntriesDeleted != 0 {
				t.Fatalf("result = %+v, want %d written and 0 deleted", res, tc.want)
			}
			if n := countRows(t, s, `SELECT COUNT(*) FROM entries WHERE feed_id = ?`, feed.ID); n != tc.stored {
				t.Fatalf("%d entries stored, want %d", n, tc.stored)
			}
			if tc.sink != "" {
				var got string
				if err := s.DB().QueryRow(`SELECT sink FROM entries WHERE feed_id = ? AND pattern = ? AND match = ?`,
					feed.ID, tc.entries[0].Pattern, tc.entries[0].Match).Scan(&got); err != nil {
					t.Fatalf("read stored sink: %v", err)
				}
				if got != tc.sink {
					t.Fatalf("stored sink = %q, want %q (first occurrence wins)", got, tc.sink)
				}
			}
		})
	}
}

// TestIncrementalChangesOnlyEditedEntries is proof 2: editing 3 lines of a 1,000-line list
// changes exactly 3 entries and leaves the other 997 untouched — asserted by the write
// count and by the untouched rows keeping their original updated_at.
func TestIncrementalChangesOnlyEditedEntries(t *testing.T) {
	s, clk := testStore(t)
	ctx := context.Background()
	feed := mustFeed(t, s, "ads")

	base := blocklist(1000)
	if _, err := s.ApplySync(ctx, feed.ID, SyncInput{Digest: "sha256:v1", Entries: base}); err != nil {
		t.Fatalf("first ApplySync: %v", err)
	}
	firstStamp := formatTime(clk.Now())

	edited := make([]Entry, len(base))
	copy(edited, base)
	for _, i := range []int{7, 500, 999} {
		edited[i].Sink = "127.0.0.1" // the line changed; the name did not
	}

	clk.Advance(6 * time.Hour)
	res, err := s.ApplySync(ctx, feed.ID, SyncInput{Digest: "sha256:v2", Entries: edited})
	if err != nil {
		t.Fatalf("second ApplySync: %v", err)
	}
	if res.Unchanged {
		t.Fatal("a changed digest was reported as unchanged")
	}
	if res.EntriesWritten != 3 {
		t.Fatalf("edited 3 lines, wrote %d rows", res.EntriesWritten)
	}
	if res.EntriesDeleted != 0 {
		t.Fatalf("edited 3 lines, deleted %d rows", res.EntriesDeleted)
	}

	var untouched, touched int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM entries WHERE feed_id = ? AND updated_at = ?`,
		feed.ID, firstStamp).Scan(&untouched); err != nil {
		t.Fatalf("count untouched: %v", err)
	}
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM entries WHERE feed_id = ? AND updated_at <> ?`,
		feed.ID, firstStamp).Scan(&touched); err != nil {
		t.Fatalf("count touched: %v", err)
	}
	if untouched != 997 || touched != 3 {
		t.Fatalf("updated_at: %d untouched and %d touched, want 997 and 3", untouched, touched)
	}
}

// TestEmptyListWritesNoEntries is proof 3a: a valid but empty list stores no entries.
func TestEmptyListWritesNoEntries(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	feed := mustFeed(t, s, "ads")

	if _, err := s.ApplySync(ctx, feed.ID, SyncInput{Digest: "sha256:e1", Entries: blocklist(3)}); err != nil {
		t.Fatalf("first ApplySync: %v", err)
	}
	res, err := s.ApplySync(ctx, feed.ID, SyncInput{Digest: "sha256:e2"})
	if err != nil {
		t.Fatalf("empty ApplySync: %v", err)
	}
	if res.EntriesWritten != 0 {
		t.Fatalf("an empty list wrote %d entries", res.EntriesWritten)
	}
	if res.EntriesDeleted != 3 {
		t.Fatalf("an empty list removed %d of 3 stored entries", res.EntriesDeleted)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM entries WHERE feed_id = ?`, feed.ID); n != 0 {
		t.Fatalf("%d entries remain after an empty list, want 0", n)
	}
}

// TestFailedFetchPreservesEntries is proof 3b, and the failure mode it rules out is a bad
// fetch deleting a good feed.
func TestFailedFetchPreservesEntries(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	feed := mustFeed(t, s, "ads")

	if _, err := s.ApplySync(ctx, feed.ID, SyncInput{Digest: "sha256:ok", Entries: blocklist(5)}); err != nil {
		t.Fatalf("ApplySync: %v", err)
	}
	if _, err := s.RecordSyncFailure(ctx, feed.ID, Failure{Outcome: OutcomeFetchError, HTTPStatus: 200, Bytes: 0}); err != nil {
		t.Fatalf("RecordSyncFailure: %v", err)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM entries WHERE feed_id = ?`, feed.ID); n != 5 {
		t.Fatalf("%d entries after a 0-byte fetch, want the previous 5 preserved", n)
	}
	last, err := s.LastSync(ctx, feed.ID)
	if err != nil {
		t.Fatalf("LastSync: %v", err)
	}
	if last.Outcome != OutcomeFetchError || last.Bytes != 0 {
		t.Fatalf("last sync = %+v, want a fetch_error with 0 bytes", last)
	}
}

// TestLicenceGateRefusesBeforeAnyWork is proof 4: a remote feed with no recorded licence is
// refused, the refusal is typed and names the missing field, and no row is written.
func TestLicenceGateRefusesBeforeAnyWork(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	cases := []struct {
		name string
		in   NewFeed
		want string
	}{
		{
			"no licence, no terms, no ack",
			NewFeed{Name: "trackers", Format: FormatHosts, URL: "https://example.com/hosts.txt", Class: "ads", RefreshEvery: time.Hour},
			"license",
		},
		{
			"licence present, terms missing",
			NewFeed{Name: "trackers", Format: FormatHosts, URL: "https://example.com/hosts.txt", License: "CC-BY-4.0", AckBy: "ops", Class: "ads", RefreshEvery: time.Hour},
			"terms_url",
		},
		{
			"licence and terms present, acknowledgement missing",
			NewFeed{Name: "trackers", Format: FormatHosts, URL: "https://example.com/hosts.txt", License: "CC-BY-4.0", TermsURL: "https://example.com/terms", Class: "ads", RefreshEvery: time.Hour},
			"ack_by",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.CreateFeed(ctx, tc.in)
			var le *LicenseError
			if !errors.As(err, &le) {
				t.Fatalf("error = %v, want *LicenseError", err)
			}
			if le.Missing() != tc.want {
				t.Fatalf("refusal names %q, want %q", le.Missing(), tc.want)
			}
			if n := countRows(t, s, `SELECT COUNT(*) FROM feeds`); n != 0 {
				t.Fatalf("%d feeds stored despite a refusal: the gate did not run before the write", n)
			}
			if n := countRows(t, s, `SELECT COUNT(*) FROM feed_syncs`); n != 0 {
				t.Fatalf("%d sync rows written despite a refusal", n)
			}
		})
	}
}

// TestLicensedRemoteFeedIsAccepted is the other side of the gate: supplying the three
// fields is enough.
func TestLicensedRemoteFeedIsAccepted(t *testing.T) {
	s, _ := testStore(t)
	f, err := s.CreateFeed(context.Background(), NewFeed{
		Name:         "trackers",
		Format:       FormatHosts,
		URL:          "https://example.com/hosts.txt",
		License:      "CC-BY-4.0",
		TermsURL:     "https://example.com/terms",
		AckBy:        "ops@example.com",
		Class:        "ads",
		RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	if f.AckAt == nil {
		t.Fatal("ack_at was not stamped when the feed was acknowledged")
	}
	if f.RefreshEvery != time.Hour {
		t.Fatalf("refresh_every round-tripped as %s", f.RefreshEvery)
	}
}

// TestLocalFeedStillNeedsAttribution is what D56 asks for, and it replaces the test that
// asserted the old exemption: a local source describes the transport, not the provenance, so
// it declares a licence ("operator-supplied") and an acknowledging operator like any other.
func TestLocalFeedStillNeedsAttribution(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	_, err := s.CreateFeed(ctx, NewFeed{
		Name: "fixture", Format: FormatHosts, URL: "/fixtures/local.hosts", Class: "ads", RefreshEvery: time.Hour,
	})
	var le *LicenseError
	if !errors.As(err, &le) {
		t.Fatalf("a local feed with no licence was accepted (err = %v): D56 requires attribution for every feed", err)
	}
	if le.Missing() != "license" {
		t.Fatalf("refusal names %q, want license", le.Missing())
	}

	// terms_url is the one field a local feed does not need: it is a property of third-party
	// distribution, not of the operator's own bytes.
	f, err := s.CreateFeed(ctx, NewFeed{
		Name: "fixture", Format: FormatHosts, URL: "/fixtures/local.hosts",
		License: LicenseOperatorSupplied, AckBy: "ops", Class: "ads", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("a local feed with an operator-supplied licence was refused: %v", err)
	}
	if f.License != LicenseOperatorSupplied {
		t.Fatalf("license = %q, want the reserved value", f.License)
	}
}

// TestRegisterFeedDoesNotFetchBeforeTheGate is proof 4's "before any bytes are fetched": the
// fetcher panics if it is called at all, so an unlicensed feed reaching it fails loudly
// rather than being caught by an assertion about the order.
func TestRegisterFeedDoesNotFetchBeforeTheGate(t *testing.T) {
	s, _ := testStore(t)
	f := &panicFetcher{}
	_, body, err := s.RegisterFeed(context.Background(), NewFeed{
		Name: "trackers", Format: FormatHosts, URL: "https://example.com/hosts.txt",
		Class: "ads", RefreshEvery: time.Hour,
	}, f)
	var le *LicenseError
	if !errors.As(err, &le) {
		t.Fatalf("error = %v, want *LicenseError", err)
	}
	if f.called {
		t.Fatal("the fetcher was called for an unlicensed feed")
	}
	if body != nil {
		t.Fatalf("a refused feed returned %d bytes", len(body))
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM feeds`); n != 0 {
		t.Fatalf("%d feeds stored despite a refusal", n)
	}
}

type panicFetcher struct{ called bool }

func (p *panicFetcher) Fetch(context.Context, string) ([]byte, error) {
	p.called = true
	panic("storage: the fetcher was called before the licence gate passed")
}

// TestSchemaRefusesUnattributedInsert is D56(a): the invariant is in the schema as well as in
// the application, so a writer that is not the application cannot slip an unattributed feed
// in. An application-only invariant holds only while every writer is the application.
func TestSchemaRefusesUnattributedInsert(t *testing.T) {
	s, _ := testStore(t)
	_, err := s.DB().Exec(`INSERT INTO feeds (name, format, source_url, class, refresh_every,
		created_at, updated_at) VALUES ('raw','hosts','/fixtures/x.hosts','ads',3600,'t','t')`)
	if err == nil {
		t.Fatal("a direct INSERT with no license or ack_by was accepted: the schema does not hold the invariant")
	}
	if !strings.Contains(err.Error(), "CHECK") && !strings.Contains(err.Error(), "constraint") {
		t.Fatalf("refused for an unexpected reason: %v", err)
	}
}

// TestPragmasAreInForce checks the two settings whose absence shows up as a lock error under
// load rather than as a failing test.
func TestPragmasAreInForce(t *testing.T) {
	s, _ := testStore(t)
	var mode string
	if err := s.DB().QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatalf("journal_mode: %v", err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}
	var busy int
	if err := s.DB().QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil {
		t.Fatalf("busy_timeout: %v", err)
	}
	if busy != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busy)
	}
}

// TestUnmigratedStoreRefusesWork is the guard against the one mistake that would otherwise
// look like an empty database.
func TestUnmigratedStoreRefusesWork(t *testing.T) {
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "raw.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.ListFeeds(context.Background()); !errors.Is(err, ErrNotMigrated) {
		t.Fatalf("ListFeeds on an unmigrated store = %v, want ErrNotMigrated", err)
	}
}

// TestApplySyncRequiresADigest keeps idempotence from silently degrading: without a digest
// every sync would look different.
func TestApplySyncRequiresADigest(t *testing.T) {
	s, _ := testStore(t)
	feed := mustFeed(t, s, "ads")
	if _, err := s.ApplySync(context.Background(), feed.ID, SyncInput{Entries: blocklist(2)}); err == nil {
		t.Fatal("ApplySync accepted a sync with no digest")
	}
}

// TestEmbeddedMigrationsMatchApplied is M3 criterion 9's last leg: the version the binary
// embeds is the version the database reports, so a migration added to the tree but not
// applied (or an applied one missing from the embed) fails the gate.
func TestEmbeddedMigrationsMatchApplied(t *testing.T) {
	s, _ := testStore(t)
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatalf("read embedded migrations: %v", err)
	}
	highest := 0
	for _, e := range entries {
		var n int
		if _, err := fmt.Sscanf(e.Name(), "%d_", &n); err != nil {
			continue
		}
		if n > highest {
			highest = n
		}
	}
	applied, err := s.SchemaVersion(context.Background())
	if err != nil {
		t.Fatalf("schema version: %v", err)
	}
	if applied != int64(highest) {
		t.Fatalf("applied schema %d, embedded migrations reach %d", applied, highest)
	}
}
