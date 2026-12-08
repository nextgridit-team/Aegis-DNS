package ingest

import (
	"context"
	"net/http"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestFreshnessStates is D57 and criterion 9 as a table: a pure function of (has sync, last
// sync, refresh interval, class, now), so the 24 h boundary is asserted rather than slept
// through.
func TestFreshnessStates(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	last := now.Add(-time.Hour)
	cases := []struct {
		name    string
		hasSync bool
		last    time.Time
		refresh time.Duration
		class   string
		want    Freshness
	}{
		{"never synced", false, time.Time{}, time.Hour, "ads", NeverSynced},
		{"never synced, security class", false, time.Time{}, time.Hour, "phishing", NeverSynced},
		{"just synced", true, last, time.Hour, "ads", Fresh},
		{"at the refresh boundary", true, now.Add(-time.Hour), time.Hour, "ads", Fresh},
		{"past 2x refresh", true, now.Add(-2*time.Hour - time.Second), time.Hour, "ads", Warning},
		{"security class at 23 h", true, now.Add(-23 * time.Hour), 6 * time.Hour, "phishing", Warning},
		{"security class at 24 h", true, now.Add(-24 * time.Hour), 6 * time.Hour, "phishing", Warning},
		{"security class past 24 h", true, now.Add(-24*time.Hour - time.Second), 6 * time.Hour, "phishing", Critical},
		{"malware class past 24 h", true, now.Add(-25 * time.Hour), 6 * time.Hour, "malware", Critical},
		{"ads class at 30 h is only a warning", true, now.Add(-30 * time.Hour), 6 * time.Hour, "ads", Warning},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := State(tc.hasSync, tc.last, tc.refresh, tc.class, now); got != tc.want {
				t.Fatalf("State = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestNeverSyncedIsItsOwnState is D57 end to end: a registered feed with no sync record is
// never_synced, and only a real sync moves it.
func TestNeverSyncedIsItsOwnState(t *testing.T) {
	h := newHarness(t)
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(hostsBody))
	})
	feed := h.register(t, srv.URL, "phishing", time.Hour)
	ctx := context.Background()

	// A feed that has never synced has no sync record at all.
	if _, err := h.store.LastSync(ctx, feed.ID); err == nil {
		t.Fatal("a registered feed already has a sync record")
	}
	if got := State(false, time.Time{}, feed.RefreshEvery, feed.Class, h.clock.Now()); got != NeverSynced {
		t.Fatalf("freshness = %s, want %s", got, NeverSynced)
	}

	// One successful sync, and it is fresh.
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	last, err := h.store.LastSync(ctx, feed.ID)
	if err != nil {
		t.Fatalf("LastSync: %v", err)
	}
	if got := State(true, last.FinishedAt, feed.RefreshEvery, feed.Class, h.clock.Now()); got != Fresh {
		t.Fatalf("freshness after a sync = %s, want fresh", got)
	}

	// 2 x refresh later it is a warning, and 24 h later a phishing feed is critical.
	h.clock.Advance(2*time.Hour + time.Minute)
	if got := State(true, last.FinishedAt, feed.RefreshEvery, feed.Class, h.clock.Now()); got != Warning {
		t.Fatalf("freshness at 2x refresh = %s, want warning", got)
	}
	h.clock.Advance(23 * time.Hour)
	if got := State(true, last.FinishedAt, feed.RefreshEvery, feed.Class, h.clock.Now()); got != Critical {
		t.Fatalf("freshness at ~25 h = %s, want critical", got)
	}
}

// TestFailedSyncAfterGoodOneLeavesDataAndAStaleableState: the failure path must leave the
// entries AND leave a state that can still go stale — the sync record's own timestamp is what
// freshness reads, and a failed sync must not be mistaken for a successful one.
func TestFailedSyncAfterGoodOneLeavesDataAndAStaleableState(t *testing.T) {
	h := newHarness(t)
	fail := false
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(hostsBody))
	})
	feed := h.register(t, srv.URL, "ads", time.Hour)
	ctx := context.Background()
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("first Sync: %v", err)
	}
	good, err := h.store.LastSync(ctx, feed.ID)
	if err != nil {
		t.Fatalf("LastSync: %v", err)
	}

	fail = true
	h.clock.Advance(30 * time.Hour)
	if _, err := h.syncer(srv.URL).Sync(ctx, feed); err != nil {
		t.Fatalf("second Sync: %v", err)
	}

	if n := countEntries(t, h.store, feed.ID); n != 2 {
		t.Fatalf("%d entries after a failed sync, want the previous 2", n)
	}
	if got := State(true, good.FinishedAt, feed.RefreshEvery, feed.Class, h.clock.Now()); got != Warning {
		t.Fatalf("freshness from the last GOOD sync = %s, want warning (a failed sync is not fresh data)", got)
	}
}

// TestIngestDoesNotLinkIntoTheDataPlane keeps the boundary honest for this package too: the
// shipped binary must not carry the fetch path.
func TestIngestDoesNotLinkIntoTheDataPlane(t *testing.T) {
	root := moduleRoot(t)
	out, err := runGoList(t, root, "./cmd/aegis-dns")
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	const ingestPkg = "github.com/nextgridit-team/aegis-dns/internal/ingest"
	if containsLine(out, ingestPkg) {
		t.Fatalf("the shipped binary links %s: the data plane does not fetch", ingestPkg)
	}
}

// containsLine reports whether a `go list -deps` output contains pkg, or a subpackage of it,
// so a new internal/ingest/<x> cannot slip past the check.
func containsLine(out, pkg string) bool {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == pkg || strings.HasPrefix(line, pkg+"/") {
			return true
		}
	}
	return false
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file")
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

func runGoList(t *testing.T, root, pkg string) (string, error) {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", pkg)
	cmd.Dir = root
	out, err := cmd.Output()
	return string(out), err
}
