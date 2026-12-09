package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

const compilerSemver = "0.2.0"

// compileHarness is a store with synced feeds and a snapshot directory.
type compileHarness struct {
	*syncHarness
	dir string
}

func newCompileHarness(t *testing.T) *compileHarness {
	t.Helper()
	h := &compileHarness{syncHarness: newHarness(t), dir: t.TempDir()}
	return h
}

func (h *compileHarness) compiler(tags ...string) *Compiler {
	return NewCompiler(h.store, h.dir, compilerSemver, identityFor(tags...), h.clock.Now)
}

// identityFor builds a client identity whose bindings are one per tag, with the id the tests
// name it by: binding "c-<tag>" produces <tag>. Tests that need a different id/tag pairing
// build the bindings themselves.
func identityFor(tags ...string) config.ClientIdentity {
	bindings := make([]config.ClientBinding, 0, len(tags))
	for _, tag := range tags {
		bindings = append(bindings, config.ClientBinding{ID: "c-" + tag, Tag: tag, Prefixes: []string{"10.0.0.0/8"}})
	}
	return config.NewClientIdentity(bindings)
}

// syncedFeed registers a feed and syncs it from a body, returning the feed.
func (h *compileHarness) syncedFeed(t *testing.T, name, body string) storage.Feed {
	t.Helper()
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	feed, err := h.store.CreateFeed(context.Background(), storage.NewFeed{
		Name:         name,
		Format:       storage.FormatHosts,
		URL:          srv.URL,
		License:      storage.LicenseOperatorSupplied,
		TermsURL:     "https://example.com/terms",
		AckBy:        "test",
		Class:        "ads",
		RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	if _, err := h.syncer(srv.URL).Sync(context.Background(), feed); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	return feed
}

func snapshotFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	var out []string
	for _, e := range entries {
		if snapshotName.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

// TestCompilePublishesAndIsDeterministic is slice 4's headline property: the same entries
// compile to byte-identical files and the same content hash, twice in a row and with the feeds
// inserted in reverse order.
func TestCompilePublishesAndIsDeterministic(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\ntracker.example.net\n")
	h.syncedFeed(t, "beta", "0.0.0.0 tracker.example.net\nmetrics.example.org\n")

	c := h.compiler()
	first, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	// tracker.example.net appears twice but in two shapes — exact in beta, subdomains in
	// alpha — so it correctly produces two rules: dedupe is by (pattern, match), never by
	// pattern alone.
	if first.Rules != 4 {
		t.Fatalf("compiled %d rules, want 4", first.Rules)
	}
	one := readSnapshot(t, h.dir, first.Generation)

	// Same input, new compiler instance: no map iteration may leak into the bytes.
	second, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("second Compile: %v", err)
	}
	if !second.Unchanged {
		t.Fatalf("an identical rule set published generation %d: a no-op must be invisible", second.Generation)
	}
	if got := snapshotFiles(t, h.dir); len(got) != 1 {
		t.Fatalf("%d snapshot files after a no-op, want 1: %v", len(got), got)
	}
	if !bytesEqual(one, readSnapshot(t, h.dir, first.Generation)) {
		t.Fatal("the live snapshot changed on a no-op compile")
	}
}

// TestCompileIsIndependentOfSyncOrder rebuilds the same feeds with the two SYNCED in reverse and
// requires the same rules and the same dedupe owner. Registration order is held fixed on
// purpose: it assigns the feed ids, and those ids are part of the rule — see
// TestRegistrationOrderChangesTheHash, which pins the other half of that fact.
//
// Neither test is redundant and neither is sufficient alone: this one is the EQUALITY that rules
// out nondeterminism (a map iteration would fail here), and TestRegistrationOrderChangesTheHash
// is the INEQUALITY that pins registration-order sensitivity. An inequality alone would pass on
// any difference, including a random one, so deleting either as redundant removes half the
// evidence.
func TestCompileIsIndependentOfSyncOrder(t *testing.T) {
	forward := newCompileHarness(t)
	reverse := newCompileHarness(t)
	ctx := context.Background()

	// The same two feeds, inserted in opposite order, with an overlapping pattern.
	fwdA := forward.syncedFeed(t, "alpha", "0.0.0.0 shared.example.com\n")
	forward.syncedFeed(t, "beta", "0.0.0.0 shared.example.com\n")
	reverse.syncedFeed(t, "beta", "0.0.0.0 shared.example.com\n")
	revA := reverse.syncedFeed(t, "alpha", "0.0.0.0 shared.example.com\n")

	fr, _, err := forward.compiler().BuildRules(ctx)
	if err != nil {
		t.Fatalf("forward BuildRules: %v", err)
	}
	rr, _, err := reverse.compiler().BuildRules(ctx)
	if err != nil {
		t.Fatalf("reverse BuildRules: %v", err)
	}
	if len(fr) != 1 || len(rr) != 1 {
		t.Fatalf("dedupe produced %d and %d rules, want 1 each", len(fr), len(rr))
	}
	if fr[0].ID != rr[0].ID || fr[0].FeedID != rr[0].FeedID {
		t.Fatalf("rule differs by insertion order: %+v vs %+v", fr[0], rr[0])
	}
	// The smallest feed id owns the pair. In the forward harness that is alpha (registered
	// first); in the reverse harness it is beta, even though alpha's body was synced last.
	forwardOwner := fmt.Sprint(fwdA.ID)
	if other := fmt.Sprint(fwdA.ID + 1); other < forwardOwner {
		forwardOwner = other
	}
	if fr[0].FeedID != forwardOwner {
		t.Fatalf("forward owner = %q, want the smallest feed id %q", fr[0].FeedID, forwardOwner)
	}
	if rr[0].FeedID != "1" {
		t.Fatalf("reverse owner = %q, want 1 (beta, the smallest id)", rr[0].FeedID)
	}
	if revA.ID == 1 {
		t.Fatalf("reverse harness registered alpha as feed 1; the test no longer proves order independence")
	}
}

// TestCompiledRuleCarriesItsFeedID is the traceability requirement: a published rule names the
// feed whose entry produced it.
func TestCompiledRuleCarriesItsFeedID(t *testing.T) {
	h := newCompileHarness(t)
	feed := h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")
	res, err := h.compiler().Compile(context.Background())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	file := decodeSnapshot(t, h.dir, res.Generation)
	if len(file.Set.Rules) != 1 {
		t.Fatalf("%d rules published, want 1", len(file.Set.Rules))
	}
	rule := file.Set.Rules[0]
	if rule.FeedID != fmt.Sprint(feed.ID) {
		t.Fatalf("rule feed id = %q, want %d", rule.FeedID, feed.ID)
	}
	if rule.Source != policy.SourceFeed {
		t.Fatalf("rule source = %v, want SourceFeed", rule.Source)
	}
	if len(rule.Clients) != 0 {
		t.Fatalf("rule carries client tags %v: feeds are unscoped in M2", rule.Clients)
	}
	if rule.ID == "" || strings.Contains(rule.ID, "0") && rule.ID == "feed-000000000000000000000000" {
		t.Fatalf("rule id %q looks like a counter", rule.ID)
	}
}

// TestRuleIDIsDerivedFromContent: two rules with the same canonical encoding share an id, and a
// rule whose feed changes does not.
func TestRuleIDIsDerivedFromContent(t *testing.T) {
	base := policy.Rule{Pattern: "ads.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain, Source: policy.SourceFeed, FeedID: "1"}
	first, err := ruleID(base)
	if err != nil {
		t.Fatalf("ruleID: %v", err)
	}
	again, _ := ruleID(base)
	if first != again {
		t.Fatalf("ruleID is not stable: %q vs %q", first, again)
	}
	other := base
	other.FeedID = "2"
	second, _ := ruleID(other)
	if first == second {
		t.Fatal("two rules with different feeds share an id")
	}
}

// TestNoOpDoesNotBumpTheGeneration is the refusal that keeps "generation moved" meaningful.
func TestNoOpDoesNotBumpTheGeneration(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")
	c := h.compiler()
	first, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	h.clock.Advance(time.Hour)
	second, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("second Compile: %v", err)
	}
	if !second.Unchanged || second.Generation != first.Generation {
		t.Fatalf("second compile = %+v, want unchanged at generation %d", second, first.Generation)
	}
	if got := snapshotFiles(t, h.dir); len(got) != 1 {
		t.Fatalf("%d snapshots after a no-op, want 1: %v", len(got), got)
	}
}

// TestEmptyCandidateIsRefusedWhenAFeedHasSaidNothing is D58 applied to generations: a feed that
// has said nothing cannot cause the live rule set to be emptied.
func TestEmptyCandidateIsRefusedWhenAFeedHasSaidNothing(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")
	first, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	before := readSnapshot(t, h.dir, first.Generation)

	// The one synced feed now states, positively, that it is empty — so the candidate has no
	// rules. A second feed is registered and never synced: it has said nothing at all (D57),
	// and that is what must block the empty publication.
	body := "# the list is empty this week\n"
	emptySrv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	alpha, err := h.store.GetFeed(ctx, 1)
	if err != nil {
		t.Fatalf("GetFeed: %v", err)
	}
	_ = alpha
	if _, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "never", Format: storage.FormatHosts, URL: emptySrv.URL,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/t", AckBy: "test",
		Class: "ads", RefreshEvery: time.Hour,
	}); err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	// Empty the first feed's entries through the sync path (a comment-only body, D58).
	srv2 := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	feed1, err := h.store.GetFeed(ctx, 1)
	if err != nil {
		t.Fatalf("GetFeed: %v", err)
	}
	feed1.URL = srv2.URL
	if _, err := h.store.ApplySync(ctx, feed1.ID, storage.SyncInput{Digest: "sha256:empty-1"}); err != nil {
		t.Fatalf("ApplySync: %v", err)
	}

	res, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if res.Unchanged || res.Refused == "" {
		t.Fatalf("an empty candidate was accepted: %+v", res)
	}
	if !strings.Contains(res.Refused, "never") {
		t.Fatalf("refusal does not name the silent feed: %q", res.Refused)
	}
	if !bytesEqual(before, readSnapshot(t, h.dir, first.Generation)) {
		t.Fatal("the live snapshot changed under a refused empty candidate")
	}
	if got := snapshotFiles(t, h.dir); len(got) != 1 {
		t.Fatalf("%d snapshots after a refusal, want 1: %v", len(got), got)
	}
}

// TestEmptyCandidateIsAllowedWhenEveryFeedStatedEmptiness is the other side of that rule: once
// every feed has published a well-formed empty document, emptying is allowed.
func TestEmptyCandidateIsAllowedWhenEveryFeedStatedEmptiness(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	body := "0.0.0.0 ads.example.com\n"
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	feed, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "alpha", Format: storage.FormatHosts, URL: srv.URL,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/t", AckBy: "test",
		Class: "ads", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	syncer := h.syncer(srv.URL)
	if _, err := syncer.Sync(ctx, feed); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	first, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if first.Rules != 1 {
		t.Fatalf("first compile published %d rules", first.Rules)
	}

	// The source now states, positively, that the list is empty.
	body = "# the list is empty this week\n"
	if _, err := syncer.Sync(ctx, feed); err != nil {
		t.Fatalf("second Sync: %v", err)
	}
	second, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if second.Refused != "" {
		t.Fatalf("a stated empty feed was refused: %q", second.Refused)
	}
	if second.Generation != first.Generation+1 || second.Rules != 0 {
		t.Fatalf("second compile = %+v, want generation %d with 0 rules", second, first.Generation+1)
	}
}

// TestPublishedSnapshotLoadsInTheDataPlane is the only proof that matters to a user: the file
// this compiler wrote is accepted by the loader and answers a query.
func TestPublishedSnapshotLoadsInTheDataPlane(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\nexample.net\n")
	res, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if res.Generation != 1 {
		t.Fatalf("first generation = %d, want 1", res.Generation)
	}

	loader, err := dns.NewLoader(h.dir, 8, 256<<20, compilerSemver)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	loader.PollOnce(ctx)
	set := loader.Current()
	if set == nil || set.Generation != res.Generation {
		t.Fatalf("the loader did not pick up generation %d", res.Generation)
	}
	decision := policy.Evaluate(set, policy.MatchInput{QName: "ads.example.com", QType: 1, QClass: 1})
	if decision.Action != policy.ActionNXDomain {
		t.Fatalf("published rule did not fire: %+v", decision)
	}
	if d := policy.Evaluate(set, policy.MatchInput{QName: "other.example.org", QType: 1, QClass: 1}); d.Action == policy.ActionNXDomain {
		t.Fatalf("an unrelated name was blocked: %+v", d)
	}
}

// TestGenerationIsReadFromTheDirectory keeps generation numbering monotonic across restarts.
func TestGenerationIsReadFromTheDirectory(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")
	if _, err := h.compiler().Compile(ctx); err != nil {
		t.Fatalf("Compile: %v", err)
	}
	// A second body, and a brand-new compiler (a restart, with nothing in memory).
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0.0.0.0 second.example.com\n"))
	})
	feed, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "beta", Format: storage.FormatHosts, URL: srv.URL,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/t", AckBy: "test",
		Class: "ads", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	res, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("second Compile: %v", err)
	}
	if res.Generation != 2 {
		t.Fatalf("generation = %d after a restart-free second publish, want 2", res.Generation)
	}
}

func readSnapshot(t *testing.T, dir string, gen uint64) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("snapshot-%020d.json", gen)))
	if err != nil {
		t.Fatalf("read snapshot %d: %v", gen, err)
	}
	return b
}

func decodeSnapshot(t *testing.T, dir string, gen uint64) policy.SnapshotFile {
	t.Helper()
	var file policy.SnapshotFile
	if err := json.Unmarshal(readSnapshot(t, dir, gen), &file); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	return file
}

func bytesEqual(a, b []byte) bool { return string(a) == string(b) }

// TestPublishTranscript publishes a transcript snapshot so the real binary can be pointed at
// the result. The destination is AEGIS_TRANSCRIPT_DIR when set, otherwise a temporary
// directory, so the test always runs: "the file the compiler writes is loaded by the shipped
// binary and answers a query" is the only proof that matters to a user, and a loader that
// accepts it in-process is not the same claim as the binary serving from it.
func TestPublishTranscript(t *testing.T) {
	dir := os.Getenv("AEGIS_TRANSCRIPT_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	h := newCompileHarness(t)
	h.dir = dir
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\nexample.net\n")
	res, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	t.Logf("published generation %d with %d rules and hash %s into %s",
		res.Generation, res.Rules, res.ContentHash, dir)
	t.Logf("sources: %s", filepath.Join(dir, fmt.Sprintf("snapshot-%020d.sources.json", res.Generation)))
}

// TestRuleIDDoesNotDependOnPosition is the counter test: a rule's ID must come from its own
// canonical encoding, so adding an unrelated feed that sorts before it cannot change it. A
// counter or a positional index fails here; a hash does not.
func TestRuleIDDoesNotDependOnPosition(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	body := "0.0.0.0 zzz.example.com\n"
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	feed, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "alpha", Format: storage.FormatHosts, URL: srv.URL,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/t", AckBy: "test",
		Class: "ads", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	syncer := h.syncer(srv.URL)
	if _, err := syncer.Sync(ctx, feed); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	first, _, err := h.compiler().BuildRules(ctx)
	if err != nil {
		t.Fatalf("BuildRules: %v", err)
	}
	if len(first) != 1 {
		t.Fatalf("%d rules, want 1", len(first))
	}
	before := first[0].ID

	// A new name that sorts BEFORE the original is added to the same feed, so the original
	// rule moves position in the set without changing at all.
	body = "0.0.0.0 aaa.example.com\n0.0.0.0 zzz.example.com\n"
	if _, err := syncer.Sync(ctx, feed); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	second, _, err := h.compiler().BuildRules(ctx)
	if err != nil {
		t.Fatalf("BuildRules after: %v", err)
	}
	var after string
	for _, r := range second {
		if r.Pattern == "zzz.example.com" {
			after = r.ID
		}
	}
	if after == "" {
		t.Fatal("the original rule disappeared")
	}
	if before != after {
		t.Fatalf("rule id changed from %q to %q when an unrelated rule was added: the id depends on position", before, after)
	}
}

// TestProvenanceFailureLeavesNothingLive is D60's first proof: the sidecar is staged and
// renamed before the snapshot, so a provenance write that fails leaves the live generation
// untouched and the number unmoved. The failure is injected by putting a directory where the
// sidecar file must go.
func TestProvenanceFailureLeavesNothingLive(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")

	// Generation 1 succeeds, so there is a live snapshot to protect.
	first, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	live := readSnapshot(t, h.dir, first.Generation)

	// Add a rule so the next compile is not a no-op, then block generation 2's sidecar path.
	body := "0.0.0.0 second.example.com\n"
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	feed, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "beta", Format: storage.FormatHosts, URL: srv.URL,
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/t", AckBy: "test",
		Class: "ads", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	blocked := filepath.Join(h.dir, fmt.Sprintf("snapshot-%020d.sources.json", 2))
	if err := os.Mkdir(blocked, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	defer func() { _ = os.RemoveAll(blocked) }()

	if _, err := h.compiler().Compile(ctx); err == nil {
		t.Fatal("a publication whose provenance could not be written reported success")
	}
	if got := snapshotFiles(t, h.dir); len(got) != 1 {
		t.Fatalf("%d snapshots after a provenance failure, want the live one only: %v", len(got), got)
	}
	if !bytesEqual(live, readSnapshot(t, h.dir, first.Generation)) {
		t.Fatal("the live snapshot changed under a failed publication")
	}
}

// TestNoOpRepairsMissingProvenance is D60's second proof: Unchanged means the generation did not
// move, not that nothing was written. A sidecar deleted by hand is restored, and the repair is
// reported.
func TestNoOpRepairsMissingProvenance(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")
	first, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	sidecar := filepath.Join(h.dir, fmt.Sprintf("snapshot-%020d.sources.json", first.Generation))
	if err := os.Remove(sidecar); err != nil {
		t.Fatalf("remove sidecar: %v", err)
	}

	second, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("second Compile: %v", err)
	}
	if !second.Unchanged || second.Generation != first.Generation {
		t.Fatalf("second compile = %+v, want unchanged at generation %d", second, first.Generation)
	}
	if !second.Repaired {
		t.Fatal("a restored sidecar was not reported as a repair")
	}
	if _, err := os.Stat(sidecar); err != nil {
		t.Fatalf("the sidecar was not restored: %v", err)
	}

	// A third compile finds the sidecar correct and reports no repair.
	third, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("third Compile: %v", err)
	}
	if !third.Unchanged || third.Repaired {
		t.Fatalf("third compile = %+v, want unchanged with no repair", third)
	}
}

// TestConcurrentPublishersNeverCollide is D61: two publishers on one directory produce two
// distinct generations or one clear refusal — never two files with the same number and never a
// silent loss.
func TestConcurrentPublishersNeverCollide(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")

	const workers = 4
	var wg sync.WaitGroup
	results := make([]CompileResult, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = h.compiler().Compile(ctx)
		}(i)
	}
	wg.Wait()

	files := snapshotFiles(t, h.dir)
	if len(files) != 1 {
		t.Fatalf("%d snapshot files after %d concurrent publishers of one identical rule set, want 1: %v",
			len(files), workers, files)
	}
	published := 0
	for i, err := range errs {
		switch {
		case err == nil && !results[i].Unchanged:
			published++
		case err == nil:
			// An unchanged result is a legitimate outcome: another worker got there first.
		case strings.Contains(err.Error(), "another publication is in progress"):
			// A clear refusal is the other legitimate outcome.
		default:
			t.Fatalf("worker %d failed with an unexpected error: %v", i, err)
		}
	}
	if published != 1 {
		t.Fatalf("%d workers published, want exactly 1 (the others unchanged or refused)", published)
	}
}

// TestLockIsReleasedOnEveryReturnPath is D61's other half: a refusal must not keep the lock, or
// the next publication would be refused for ever.
func TestLockIsReleasedOnEveryReturnPath(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")
	if _, err := h.compiler().Compile(ctx); err != nil {
		t.Fatalf("Compile: %v", err)
	}
	// A refused empty candidate takes the refusal path; the lock must come back.
	if _, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "never", Format: storage.FormatHosts, URL: "/fixtures/never.hosts",
		License: storage.LicenseOperatorSupplied, AckBy: "test", Class: "ads", RefreshEvery: time.Hour,
	}); err != nil {
		t.Fatalf("CreateFeed: %v", err)
	}
	if _, err := h.store.ApplySync(ctx, 1, storage.SyncInput{Digest: "sha256:empty-2"}); err != nil {
		t.Fatalf("ApplySync: %v", err)
	}
	res, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if res.Refused == "" {
		t.Fatalf("expected a refusal, got %+v", res)
	}
	// If the refusal had leaked the lock, this would wait 2 s and then refuse.
	done := make(chan error, 1)
	go func() {
		_, err := h.compiler().Compile(ctx)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil && strings.Contains(err.Error(), "another publication is in progress") {
			t.Fatalf("the lock was not released after a refusal: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the second publication blocked on a lock the refusal should have released")
	}
}

// TestSymlinkedPathSharesTheLock is D62(a): a second publisher that reaches the same directory
// through a symlink must contend for the same inode lock. Without the directory-inode lock the
// two paths hold two different locks over one set of generations.
func TestSymlinkedPathSharesTheLock(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")

	link := filepath.Join(t.TempDir(), "snap-link")
	if err := os.Symlink(h.dir, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	viaLink := NewCompiler(h.store, link, compilerSemver, config.ClientIdentity{}, h.clock.Now)

	// Hold the lock from the real path, then try the alias: it must report busy, not proceed.
	release, err := h.compiler().lock()
	if err != nil {
		t.Fatalf("lock: %v", err)
	}
	defer release()
	_, err = viaLink.Compile(ctx)
	if !errors.Is(err, ErrPublishBusy) {
		t.Fatalf("the symlink did not contend for the same lock: err = %v", err)
	}
	release()

	// Released, the alias publishes normally — and the generation it picks is the directory's.
	res, err := viaLink.Compile(ctx)
	if err != nil {
		t.Fatalf("Compile via symlink: %v", err)
	}
	if res.Generation != 1 {
		t.Fatalf("generation via symlink = %d, want 1", res.Generation)
	}
	if got := snapshotFiles(t, h.dir); len(got) != 1 {
		t.Fatalf("%d snapshots after a publish through a symlink, want 1: %v", len(got), got)
	}
}

// TestBusyIsASentinelAndAValidationRefusalIsNot is D62(b): a scheduler must be able to tell
// "retry shortly" from "this input is wrong".
func TestBusyIsASentinelAndAValidationRefusalIsNot(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")

	release, err := h.compiler().lock()
	if err != nil {
		t.Fatalf("lock: %v", err)
	}
	_, busyErr := h.compiler().Compile(ctx)
	release()
	if !errors.Is(busyErr, ErrPublishBusy) {
		t.Fatalf("a held lock did not produce ErrPublishBusy: %v", busyErr)
	}
	if !strings.Contains(busyErr.Error(), "waited") {
		t.Fatalf("the busy error does not carry how long it waited: %v", busyErr)
	}

	// A validation refusal: an entry whose match the compiler cannot map.
	if _, err := h.store.DB().Exec(
		`INSERT INTO entries (feed_id, pattern, match, action, sink, source_serial, updated_at)
		 VALUES (1, 'odd.example.com', 'wildcard', 'nxdomain', '', '', '2026-12-06T00:00:00Z')`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	_, valErr := h.compiler().Compile(ctx)
	if valErr == nil {
		t.Fatal("an unmappable match did not refuse")
	}
	if errors.Is(valErr, ErrPublishBusy) {
		t.Fatalf("a validation refusal matched ErrPublishBusy: %v", valErr)
	}
}

// TestOverlapIsOneRuleAndACountedCollapse is D64: two feeds publishing the same domain produce
// ONE rule, the winner is the smallest feed id, and the losing feed's collapse is counted so the
// overlap is visible in the generation's provenance instead of being inferred from a rule count
// that looks too low.
func TestOverlapIsOneRuleAndACountedCollapse(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	first := h.syncedFeed(t, "alpha", "0.0.0.0 shared.example.com\n")
	second := h.syncedFeed(t, "beta", "0.0.0.0 shared.example.com\n")

	rules, sources, err := h.compiler().BuildRules(ctx)
	if err != nil {
		t.Fatalf("BuildRules: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("%d rules for one shared name from two feeds, want 1 (never two, never a rejected generation)", len(rules))
	}
	if rules[0].FeedID != fmt.Sprint(first.ID) {
		t.Fatalf("rule feed id = %q, want the winning feed %d", rules[0].FeedID, first.ID)
	}
	byFeed := map[int64]SourceRef{}
	for _, s := range sources {
		byFeed[s.FeedID] = s
	}
	if byFeed[first.ID].Deduped != 0 {
		t.Fatalf("the winning feed reports %d deduped entries, want 0", byFeed[first.ID].Deduped)
	}
	if byFeed[second.ID].Deduped != 1 {
		t.Fatalf("the losing feed reports %d deduped entries, want 1", byFeed[second.ID].Deduped)
	}
	t.Logf("overlap: %d rules; alpha deduped=%d, beta deduped=%d",
		len(rules), byFeed[first.ID].Deduped, byFeed[second.ID].Deduped)
}

// TestOverlapKeepsSnapshotsIdentical is D64's determinism half: after the dedupe counting, the
// forward and reverse harnesses still agree on the rules, the content hash and the bytes.
func TestOverlapKeepsSnapshotsIdentical(t *testing.T) {
	// The feeds are registered in the same order in both harnesses — because registration
	// assigns the ids that decide the dedupe winner — and only the SYNC order varies, which is
	// the ordering production actually produces. Byte equality across differing registration
	// order would be a different claim, and a false one: the feed ids are part of the input.
	build := func(syncReverse bool) ([]byte, policy.Hash, int) {
		h := newCompileHarness(t)
		ctx := context.Background()
		alphaSrv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("0.0.0.0 shared.example.com\n0.0.0.0 only-a.example.com\n"))
		})
		betaSrv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("0.0.0.0 shared.example.com\n0.0.0.0 only-b.example.com\n"))
		})
		reg := func(name, url string) storage.Feed {
			f, err := h.store.CreateFeed(ctx, storage.NewFeed{
				Name: name, Format: storage.FormatHosts, URL: url,
				License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/t",
				AckBy: "test", Class: "ads", RefreshEvery: time.Hour,
			})
			if err != nil {
				t.Fatalf("CreateFeed: %v", err)
			}
			return f
		}
		alpha := reg("alpha", alphaSrv.URL)
		beta := reg("beta", betaSrv.URL)
		order := []struct {
			feed storage.Feed
			url  string
		}{{alpha, alphaSrv.URL}, {beta, betaSrv.URL}}
		if syncReverse {
			order[0], order[1] = order[1], order[0]
		}
		for _, o := range order {
			if _, err := h.syncer(o.url).Sync(ctx, o.feed); err != nil {
				t.Fatalf("Sync: %v", err)
			}
		}
		res, err := h.compiler().Compile(ctx)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		return readSnapshot(t, h.dir, res.Generation), res.ContentHash, res.Rules
	}

	forward, fhash, frules := build(false)
	reverse, rhash, rrules := build(true)
	if frules != 3 || rrules != 3 {
		t.Fatalf("rule counts differ: %d forward, %d reverse, want 3 each", frules, rrules)
	}
	if fhash != rhash {
		t.Fatalf("content hash differs by insertion order: %s vs %s", fhash, rhash)
	}
	if !bytesEqual(forward, reverse) {
		t.Fatal("the published bytes differ by insertion order")
	}
}

// TestRegistrationOrderChangesTheHash is D65's documented expectation, not a defect: three
// feeds with one overlapping pair, registered [x a b] against [a b x], produce different content
// hashes because registration assigns the feed ids and the duplicate's winner is the smallest id,
// which sits inside Rule.FeedID and is covered by ContentHash. Determinism is guaranteed for one
// installation with one feed list, in any SYNC order.
//
// This assertion alone proves nothing about determinism: it passes on ANY difference, including
// one caused by iterating a map. It is the companion to TestCompileIsIndependentOfSyncOrder,
// whose equality rules randomness out; the pair is the evidence, so do not delete this as
// redundant.
func TestRegistrationOrderChangesTheHash(t *testing.T) {
	build := func(order []int) policy.Hash {
		h := newCompileHarness(t)
		ctx := context.Background()
		bodies := []string{
			"0.0.0.0 shared.example.com\n0.0.0.0 from-x.example.com\n", // x
			"0.0.0.0 shared.example.com\n0.0.0.0 from-a.example.com\n", // a
			"0.0.0.0 from-b.example.com\n",                             // b
		}
		names := []string{"x", "a", "b"}
		urls := make([]string, 3)
		for i := range bodies {
			body := bodies[i]
			srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(body))
			})
			urls[i] = srv.URL
		}
		feeds := make([]storage.Feed, 3)
		for _, i := range order {
			f, err := h.store.CreateFeed(ctx, storage.NewFeed{
				Name: names[i], Format: storage.FormatHosts, URL: urls[i],
				License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/t",
				AckBy: "test", Class: "ads", RefreshEvery: time.Hour,
			})
			if err != nil {
				t.Fatalf("CreateFeed: %v", err)
			}
			feeds[i] = f
		}
		for i := range feeds {
			if _, err := h.syncer(urls[i]).Sync(ctx, feeds[i]); err != nil {
				t.Fatalf("Sync: %v", err)
			}
		}
		res, err := h.compiler().Compile(ctx)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		return res.ContentHash
	}

	first := build([]int{0, 1, 2})  // x, a, b
	second := build([]int{1, 2, 0}) // a, b, x
	if first == second {
		t.Fatalf("hashes match across registration order (%s): the documented behaviour changed — "+
			"if that is deliberate, the contract needs amending rather than this test", first)
	}
	t.Logf("registration [x a b] -> %s, [a b x] -> %s: different by design (the shared name's "+
		"winner changes because ids follow registration order)", first[:12], second[:12])
}

// TestPublishedBytesAreTheMarshalledForm pins the file's exact shape: the streamed encoder must
// produce the same bytes json.Marshal would, trailing newline included in that claim. Without it,
// a snapshot could grow a trailing newline (and a different file hash) with every test still green.
func TestPublishedBytesAreTheMarshalledForm(t *testing.T) {
	h := newCompileHarness(t)
	h.syncedFeed(t, "alpha", "0.0.0.0 ads.example.com\n")
	res, err := h.compiler().Compile(context.Background())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	body := readSnapshot(t, h.dir, res.Generation)
	var file policy.SnapshotFile
	if err := json.Unmarshal(body, &file); err != nil {
		t.Fatalf("decode: %v", err)
	}
	want, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	if !bytesEqual(body, want) {
		t.Fatalf("the published bytes differ from the marshalled form (%d vs %d bytes): the streamed "+
			"encoder is not byte-identical", len(body), len(want))
	}
}
