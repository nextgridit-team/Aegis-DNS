package storage

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
)

// seedQueries records n queries, one per minute, beginning at start.
func seedQueries(t *testing.T, s *Store, start time.Time, n int) {
	t.Helper()
	rows := make([]QueryRow, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, QueryRow{
			At:       start.Add(time.Duration(i) * time.Minute),
			ClientID: "c1",
			Name:     "q.example.com",
			QType:    1,
			Action:   "allow",
		})
	}
	if _, err := s.RecordQueries(context.Background(), rows); err != nil {
		t.Fatalf("RecordQueries: %v", err)
	}
}

// seedAudit appends n entries, one per minute, beginning at start.
func seedAudit(t *testing.T, s *Store, start time.Time, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := s.AppendAudit(context.Background(), audit.Entry{
			ID:         "aud_" + itoa(i),
			At:         start.Add(time.Duration(i) * time.Minute),
			ActorID:    "agent",
			Transport:  "rest",
			Scope:      "admin",
			Route:      "POST /api/v1/policies",
			Action:     "policy.create",
			ObjectType: "policy",
			ObjectID:   "p",
			Outcome:    audit.OutcomeAllowed,
		}); err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// TestPruneQueriesRemovesExactlyThePrefix is the boundary claim on both sides: a row older
// than the cutoff is gone, a row exactly at it and a row after it stay.
func TestPruneQueriesRemovesExactlyThePrefix(t *testing.T) {
	s, clk := testStore(t)
	start := clk.Now().Add(-time.Hour)
	seedQueries(t, s, start, 5)

	// Every seeded row is at start, start+1m ... start+4m. Cut at start+3m: three rows are
	// older, one is exactly at the cutoff, one is after it.
	cutoff := start.Add(3 * time.Minute)
	res, err := s.PruneQueries(context.Background(), cutoff, 100)
	if err != nil {
		t.Fatalf("PruneQueries: %v", err)
	}
	if res.Deletions != 3 {
		t.Fatalf("deleted %d, want 3 (rows at start, +1m, +2m)", res.Deletions)
	}
	if res.More {
		t.Fatal("More is true, want false: nothing older than the cutoff remains")
	}
	if res.OldestRetained == nil || !res.OldestRetained.Equal(cutoff) {
		t.Fatalf("OldestRetained = %v, want the row exactly at the cutoff (%v)", res.OldestRetained, cutoff)
	}
	if got := countRows(t, s, `SELECT COUNT(*) FROM query_log`); got != 2 {
		t.Fatalf("query_log holds %d rows, want 2 (the row at the cutoff and the one after)", got)
	}
}

// TestPruneQueriesDrainsInBatches is the bounded-pass claim: one call removes at most batch
// rows and says there is more, and the caller reaches the same state by asking again.
func TestPruneQueriesDrainsInBatches(t *testing.T) {
	s, clk := testStore(t)
	start := clk.Now().Add(-2 * time.Hour)
	seedQueries(t, s, start, 10)
	cutoff := start.Add(10 * time.Minute) // every seeded row is older than this

	var passes, removed int
	for i := 0; i < 10; i++ {
		res, err := s.PruneQueries(context.Background(), cutoff, 3)
		if err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
		if res.Deletions > 3 {
			t.Fatalf("pass %d removed %d rows, want at most 3", i, res.Deletions)
		}
		removed += res.Deletions
		passes++
		if !res.More {
			break
		}
	}
	if removed != 10 {
		t.Fatalf("drained %d rows over %d passes, want 10", removed, passes)
	}
	if passes < 4 {
		t.Fatalf("10 rows at 3 per pass took %d passes, want at least 4: the pass is not bounded", passes)
	}
	if got := countRows(t, s, `SELECT COUNT(*) FROM query_log`); got != 0 {
		t.Fatalf("query_log holds %d rows after draining, want 0", got)
	}
	// The record of what happened is one row per pass, and the last one says the table is
	// empty rather than more.
	state, err := s.RetentionState(context.Background())
	if err != nil {
		t.Fatalf("RetentionState: %v", err)
	}
	var last *RetentionPrune
	for i := range state.Last {
		if state.Last[i].Target == TargetQueryLog {
			last = &state.Last[i]
		}
	}
	if last == nil {
		t.Fatal("no query_log pass recorded")
	}
	if last.More {
		t.Fatal("the last recorded pass says more rows are due, want false")
	}
	if last.Outcome != "pruned" {
		t.Fatalf("last outcome %q, want pruned", last.Outcome)
	}
}

// TestPruneAuditKeepsTheChainVerifiable is the reason the anchor exists: the surviving chain
// must verify, and its start must be the anchor the prune wrote, not genesis.
func TestPruneAuditKeepsTheChainVerifiable(t *testing.T) {
	s, clk := testStore(t)
	start := clk.Now().Add(-time.Hour)
	seedAudit(t, s, start, 6)

	cutoff := start.Add(3 * time.Minute)
	res, err := s.PruneAudit(context.Background(), cutoff, 100)
	if err != nil {
		t.Fatalf("PruneAudit: %v", err)
	}
	if res.Deletions != 3 {
		t.Fatalf("deleted %d, want 3", res.Deletions)
	}
	if res.AnchorSeq != 3 || res.AnchorHash == "" {
		t.Fatalf("anchor = seq %d hash %q, want seq 3 and a hash", res.AnchorSeq, res.AnchorHash)
	}

	entries, err := s.AuditRange(context.Background(), "", "")
	if err != nil {
		t.Fatalf("AuditRange: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("retained %d entries, want 3", len(entries))
	}
	anchors, err := s.AuditAnchors(context.Background())
	if err != nil {
		t.Fatalf("AuditAnchors: %v", err)
	}
	start2, broken, intact := audit.VerifyChainFrom(entries, anchors)
	if !intact {
		t.Fatalf("pruned chain reported broken at %q (start %+v)", broken, start2)
	}
	if start2.Kind != "anchor" || start2.Seq != 3 {
		t.Fatalf("verified start = %+v, want an anchor start at seq 3", start2)
	}
}

// TestPrunedChainWithoutAnAnchorFails is the guard that keeps the verifier honest: deleting
// the oldest rows behind the storage layer's back leaves a chain that must not verify.
func TestPrunedChainWithoutAnAnchorFails(t *testing.T) {
	s, clk := testStore(t)
	start := clk.Now().Add(-time.Hour)
	seedAudit(t, s, start, 6)

	// Delete the prefix directly, the way an operator with sqlite3 would, and write no anchor.
	if _, err := s.DB().Exec(`DELETE FROM audit_log WHERE seq <= 3`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	entries, err := s.AuditRange(context.Background(), "", "")
	if err != nil {
		t.Fatalf("AuditRange: %v", err)
	}
	anchors, err := s.AuditAnchors(context.Background())
	if err != nil {
		t.Fatalf("AuditAnchors: %v", err)
	}
	if len(anchors) != 0 {
		t.Fatalf("%d anchors after a direct delete, want 0", len(anchors))
	}
	_, broken, intact := audit.VerifyChainFrom(entries, anchors)
	if intact {
		t.Fatal("a chain truncated with no anchor verified; the check is a tautology")
	}
	if broken != entries[0].ID {
		t.Fatalf("broken at %q, want the first retained entry %q", broken, entries[0].ID)
	}
}

// TestAnchorThatDoesNotMatchTheFirstRetainedEntryFails is the other half: an anchor that is
// present but names a different row is not a licence to verify.
func TestAnchorThatDoesNotMatchTheFirstRetainedEntryFails(t *testing.T) {
	s, clk := testStore(t)
	start := clk.Now().Add(-time.Hour)
	seedAudit(t, s, start, 6)

	if _, err := s.PruneAudit(context.Background(), start.Add(3*time.Minute), 100); err != nil {
		t.Fatalf("PruneAudit: %v", err)
	}
	// Rewrite the anchor's entry hash and its own digest so the anchor chain is internally
	// consistent; the first retained entry still names the hash the prune actually wrote.
	if _, err := s.DB().Exec(`UPDATE audit_anchors SET audit_hash = 'deadbeef', anchor_hash = 'deadbeef'`); err != nil {
		t.Fatalf("rewrite anchor: %v", err)
	}
	entries, err := s.AuditRange(context.Background(), "", "")
	if err != nil {
		t.Fatalf("AuditRange: %v", err)
	}
	anchors, err := s.AuditAnchors(context.Background())
	if err != nil {
		t.Fatalf("AuditAnchors: %v", err)
	}
	_, broken, intact := audit.VerifyChainFrom(entries, anchors)
	if intact {
		t.Fatal("a chain whose anchor names a different row verified")
	}
	if broken != entries[0].ID && broken != "anchor:3" {
		t.Fatalf("broken at %q, want the first retained entry or anchor:3", broken)
	}
}

// TestRetentionStateReportsWhatHappened is the read the status surface serves: the oldest row
// each table kept, the anchor count and the last pass.
func TestRetentionStateReportsWhatHappened(t *testing.T) {
	s, clk := testStore(t)
	start := clk.Now().Add(-time.Hour)
	seedQueries(t, s, start, 4)
	seedAudit(t, s, start, 4)

	if _, err := s.PruneQueries(context.Background(), start.Add(2*time.Minute), 100); err != nil {
		t.Fatalf("PruneQueries: %v", err)
	}
	if _, err := s.PruneAudit(context.Background(), start.Add(2*time.Minute), 100); err != nil {
		t.Fatalf("PruneAudit: %v", err)
	}
	state, err := s.RetentionState(context.Background())
	if err != nil {
		t.Fatalf("RetentionState: %v", err)
	}
	if state.QueryOldest == nil || !state.QueryOldest.Equal(start.Add(2*time.Minute)) {
		t.Fatalf("QueryOldest = %v, want %v", state.QueryOldest, start.Add(2*time.Minute))
	}
	if state.AuditOldest == nil || !state.AuditOldest.Equal(start.Add(2*time.Minute)) {
		t.Fatalf("AuditOldest = %v, want %v", state.AuditOldest, start.Add(2*time.Minute))
	}
	if state.Anchors != 1 {
		t.Fatalf("Anchors = %d, want 1", state.Anchors)
	}
	if len(state.Last) != 2 {
		t.Fatalf("Last holds %d passes, want one per table", len(state.Last))
	}
	for _, p := range state.Last {
		if p.Deletions != 2 {
			t.Fatalf("%s pass deleted %d rows, want 2", p.Target, p.Deletions)
		}
	}
}

// TestMoreMeansTheBatchWasFullInBothTables pins the single meaning of `more`: this pass
// removed exactly its batch, so a caller should run another one. The case that separates the
// two readings is a table that holds exactly one batch of due rows - nothing remains past the
// cutoff, and the pass still says more, because "the batch was full" is the only thing a
// caller can act on without counting. The second pass here is the bounded cost of that
// answer: it removes nothing and says no.
func TestMoreMeansTheBatchWasFullInBothTables(t *testing.T) {
	s, clk := testStore(t)
	start := clk.Now().Add(-2 * time.Hour)
	seedQueries(t, s, start, 2)
	seedAudit(t, s, start, 2)
	cutoff := clk.Now().Add(-time.Hour) // every seeded row is due

	passes := []struct {
		target string
		prune  func(context.Context, time.Time, int) (PruneResult, error)
		table  string
	}{
		{TargetQueryLog, s.PruneQueries, `SELECT COUNT(*) FROM query_log`},
		{TargetAuditLog, s.PruneAudit, `SELECT COUNT(*) FROM audit_log`},
	}
	for _, p := range passes {
		t.Run(p.target, func(t *testing.T) {
			res, err := p.prune(context.Background(), cutoff, 2)
			if err != nil {
				t.Fatalf("first pass: %v", err)
			}
			if res.Deletions != 2 {
				t.Fatalf("first pass deleted %d rows, want 2: the case under test is a full batch", res.Deletions)
			}
			if got := countRows(t, s, p.table); got != 0 {
				t.Fatalf("%s holds %d rows after the pass, want 0: the pass emptied the table", p.target, got)
			}
			if !res.More {
				t.Fatal("More is false after a pass that removed exactly its batch: a caller would stop with nothing to do and no way to know")
			}

			res, err = p.prune(context.Background(), cutoff, 2)
			if err != nil {
				t.Fatalf("second pass: %v", err)
			}
			if res.Deletions != 0 || res.More {
				t.Fatalf("second pass deleted %d rows with More=%v, want 0 and false: the extra pass is a no-op", res.Deletions, res.More)
			}
		})
	}
}

// TestFailedPassHistoryStaysBounded covers the record of a prune that keeps failing. A store
// whose prune fails every tick writes one failure row per tick; at the default interval that
// is hundreds a day, so the history has to be trimmed on this path exactly as it is on the
// path that deleted rows.
func TestFailedPassHistoryStaysBounded(t *testing.T) {
	s, clk := testStore(t)
	for i := 0; i < retentionPruneHistoryRows+10; i++ {
		s.RecordPruneFailure(context.Background(), TargetQueryLog, clk.Now(), "store is not writable")
	}
	// The bound is on rows kept, not on rows written: the newest row must survive the trim,
	// because that is the one the status surface reports.
	got := countRows(t, s, `SELECT COUNT(*) FROM retention_prunes WHERE target = ?`, TargetQueryLog)
	if got > retentionPruneHistoryRows {
		t.Fatalf("retention_prunes holds %d failure rows for one target, want at most %d: the failure path is not trimmed",
			got, retentionPruneHistoryRows)
	}
	state, err := s.RetentionState(context.Background())
	if err != nil {
		t.Fatalf("RetentionState: %v", err)
	}
	var last *RetentionPrune
	for i := range state.Last {
		if state.Last[i].Target == TargetQueryLog {
			last = &state.Last[i]
		}
	}
	if last == nil || last.Outcome != "failed" {
		t.Fatalf("last recorded pass = %+v, want a failed pass: trimming must not drop the row it just wrote", last)
	}
}

// TestPruneRefusesAZeroBatch keeps a caller from asking for a pass that can never finish.
func TestPruneRefusesAZeroBatch(t *testing.T) {
	s, _ := testStore(t)
	if _, err := s.PruneQueries(context.Background(), time.Now(), 0); err == nil {
		t.Fatal("PruneQueries accepted a batch of 0")
	}
	if _, err := s.PruneAudit(context.Background(), time.Now(), 0); err == nil {
		t.Fatal("PruneAudit accepted a batch of 0")
	}
}

// TestAppendAfterAFullPruneContinuesFromTheAnchor closes the case where the prune removed every
// entry: the next append must continue the chain the anchor describes, not start a new one.
func TestAppendAfterAFullPruneContinuesFromTheAnchor(t *testing.T) {
	s, clk := testStore(t)
	start := clk.Now().Add(-2 * time.Hour)
	seedAudit(t, s, start, 3)

	cutoff := clk.Now().Add(-time.Hour) // every seeded entry is older
	res, err := s.PruneAudit(context.Background(), cutoff, 100)
	if err != nil {
		t.Fatalf("PruneAudit: %v", err)
	}
	if res.Deletions != 3 {
		t.Fatalf("deleted %d, want 3", res.Deletions)
	}
	if got := countRows(t, s, `SELECT COUNT(*) FROM audit_log`); got != 0 {
		t.Fatalf("audit_log holds %d rows after a full prune, want 0", got)
	}
	appended, err := s.AppendAudit(context.Background(), audit.Entry{
		ID: "aud_after", At: clk.Now(), ActorID: "agent", Outcome: audit.OutcomeAllowed,
	})
	if err != nil {
		t.Fatalf("AppendAudit after full prune: %v", err)
	}
	if appended.PrevHash == nil || *appended.PrevHash != res.LastPrunedHash {
		t.Fatalf("new entry's prev_hash = %v, want the last pruned entry's hash %s", appended.PrevHash, res.LastPrunedHash)
	}
	entries, err := s.AuditRange(context.Background(), "", "")
	if err != nil {
		t.Fatalf("AuditRange: %v", err)
	}
	anchors, err := s.AuditAnchors(context.Background())
	if err != nil {
		t.Fatalf("AuditAnchors: %v", err)
	}
	if _, broken, intact := audit.VerifyChainFrom(entries, anchors); !intact {
		t.Fatalf("chain broken at %q after an append past a full prune", broken)
	}
}

// TestConcurrentWritersDuringAPruneLeaveAVerifiableChain covers the interleaving the review could
// not measure: appends landing while passes are removing the chain's prefix. Every writer and
// every pass takes the store's mutex and its own transaction, so the claim is not that they run at
// once but that no interleaving leaves a row without a predecessor and no pass leaves an anchor
// the survivors do not continue from.
//
// The assertion is the property, not the schedule: a chain read after the noise must verify from
// its newest anchor, with the entries that were written during the passes still in it.
func TestConcurrentWritersDuringAPruneLeaveAVerifiableChain(t *testing.T) {
	s, clk := testStore(t)
	ctx := context.Background()
	start := clk.Now().Add(-2 * time.Hour)
	seedAudit(t, s, start, 8)

	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for w := 0; w < 2; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if _, err := s.AppendAudit(ctx, audit.Entry{
					ID:      "live_" + itoa(w) + "_" + itoa(i),
					At:      clk.Now().Add(time.Duration(i) * time.Second),
					ActorID: "agent", Outcome: audit.OutcomeAllowed,
				}); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 4; i++ {
			// A cutoff an hour back: the seeded rows are due, the live ones are not.
			if _, err := s.PruneAudit(ctx, clk.Now().Add(-time.Hour), 3); err != nil {
				errs <- err
				return
			}
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent pass: %v", err)
	}

	entries, err := s.AuditRange(ctx, "", "")
	if err != nil {
		t.Fatalf("AuditRange: %v", err)
	}
	anchors, err := s.AuditAnchors(ctx)
	if err != nil {
		t.Fatalf("AuditAnchors: %v", err)
	}
	if len(anchors) == 0 {
		t.Fatal("the passing prunes wrote no anchor; nothing was pruned")
	}
	chainStart, broken, intact := audit.VerifyChainFrom(entries, anchors)
	if !intact {
		t.Fatalf("chain broken at %q after writers raced a prune", broken)
	}
	if chainStart.Kind != "anchor" {
		t.Fatalf("start = %+v, want an anchor start: the prefix was pruned", chainStart)
	}
	// The rows written during the passes are still there and still on the chain.
	live := 0
	for _, e := range entries {
		if strings.HasPrefix(e.ID, "live_") {
			live++
		}
	}
	if live != 20 {
		t.Fatalf("%d of 20 entries written during the passes survived; a prune removed a row that was not due", live)
	}
}

// TestRetentionStateReportsMillisecondsNotMicroseconds pins the unit boundary between the
// column and the report. duration_us is stored in microseconds and last_prune publishes
// duration_ms; reading the column straight into a field named milliseconds reports a pass that
// took 197µs as 197ms - a 1000x overstatement that reads as a slow pass and sends an operator
// looking for a store problem that does not exist.
//
// The known-value half is the part a real pass cannot give: a prune on a temp store finishes in
// under a millisecond, so 0 == 0 would pass whichever way the conversion went. The agreement
// half is the part a known value cannot give: it compares the status block against the number
// the retention.pruned event carries for the same pass, which is the other reader of that
// duration and the value the operator would have seen first.
func TestRetentionStateReportsMillisecondsNotMicroseconds(t *testing.T) {
	s, clk := testStore(t)
	start := clk.Now().Add(-time.Hour)
	seedQueries(t, s, start, 4)

	res, err := s.PruneQueries(context.Background(), start.Add(2*time.Minute), 100)
	if err != nil {
		t.Fatalf("PruneQueries: %v", err)
	}
	if res.Deletions == 0 {
		t.Fatal("the prune removed nothing; the agreement half of this test proves nothing")
	}

	// The event's number for this pass: internal/retention publishes exactly this expression.
	eventMS := res.Duration.Milliseconds()

	byTarget := func() map[string]RetentionPrune {
		t.Helper()
		state, err := s.RetentionState(context.Background())
		if err != nil {
			t.Fatalf("RetentionState: %v", err)
		}
		out := map[string]RetentionPrune{}
		for _, p := range state.Last {
			out[p.Target] = p
		}
		return out
	}

	got := byTarget()[TargetQueryLog]
	if got.DurationMS != eventMS {
		t.Fatalf("a real pass: status reports %d ms, the pruned event reports %d ms for the same pass",
			got.DurationMS, eventMS)
	}
	if got.DurationMS > 1000 {
		t.Fatalf("a real pass on a temp store reported %d ms: the column is being read as milliseconds",
			got.DurationMS)
	}

	// Known microsecond values, written where the pass would have written them. 7.25ms in
	// microseconds must read 7 on the wire only if the conversion truncates like
	// time.Duration.Milliseconds; 2_500_000µs is 2500ms, which no truncation ambiguity reaches.
	for _, c := range []struct {
		us   int64
		want int64
	}{
		{us: 2_500_000, want: 2500},
		{us: 7_250, want: 7},
		{us: 197, want: 0},
	} {
		if _, err := s.DB().Exec(`
			INSERT INTO retention_prunes (target, cutoff, pruned_at, rows_deleted, oldest_retained,
			                             more, duration_us, outcome, detail)
			VALUES (?, ?, ?, 1, NULL, 0, ?, 'pruned', '')`,
			TargetQueryLog, formatTime(res.Cutoff), formatTime(res.PrunedAt), c.us); err != nil {
			t.Fatalf("insert %dµs: %v", c.us, err)
		}
		got := byTarget()[TargetQueryLog]
		if got.DurationMS != c.want {
			t.Fatalf("duration_us=%d reported as %d ms, want %d: the column is microseconds",
				c.us, got.DurationMS, c.want)
		}
	}
}
