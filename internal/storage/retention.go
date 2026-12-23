package storage

// Retention as storage sees it: removing the oldest rows of each table a bounded batch at a
// time, and keeping the durable records a pruned audit chain needs to stay verifiable.
//
// Three rules shape the file:
//
//   - A prune is a prefix. The audit log is a chain, so the rows removed must be the oldest
//     contiguous run of it; a row whose timestamp is out of order holds the prefix at itself
//     until the rows before it are due, and that is the only safe answer - removing a row
//     from the middle leaves a gap no anchor can describe.
//   - The deletion and its anchor are one transaction. A crash between them would leave a
//     chain that starts after a prune with nothing recording where it started, which is
//     exactly the state the verifier refuses.
//   - One batch per call. The caller asks again on its next tick, so a table with more work
//     than one batch costs a short transaction per tick instead of one long lock. Nothing
//     here holds the store's mutex across a whole pass.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
)

// Prune targets. They are the table names, so a stored record names the table it measured.
const (
	TargetQueryLog = "query_log"
	TargetAuditLog = "audit_log"
	TargetFindings = "findings"
	TargetEvidence = "evidence"
)

// rollbackTx ends the transaction when its caller returns without committing. Rollback
// answers ErrTxDone once the transaction has committed, which is the expected answer on the
// success path this defer shares; any other failure belongs to a store that is already
// failing the caller unwinding it, and the caller's error is the one the operator reads.
func rollbackTx(tx *sql.Tx) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		// Nothing this helper can add: the failure that led here is already returning.
		_ = err
	}
}

// ErrNoRetentionBatch is returned for a batch size below one. It is refused rather than
// clamped: a caller that asked for zero rows per pass asked for a prune that never finishes,
// and the next tick would repeat the same no-op for ever.
var ErrNoRetentionBatch = errors.New("storage: retention batch must be at least 1")

// PruneResult is what one bounded pass did, which is the whole report: the rows removed, the
// oldest row that survived, whether the pass filled its batch, and how long the transaction
// took. AnchorSeq and AnchorHash are set for the audit log only - they name the anchor the
// pass wrote.
//
// More is one rule for both tables: the pass removed exactly batch rows, so a caller that
// runs another pass may find more work. It is not "rows remain past the cutoff" - on the
// audit log a due entry behind a retained one is blocked by the prefix rule and can never be
// removed by asking again - and it is deliberately true for a pass that emptied its table
// exactly at its batch: the one no-op pass that costs is bounded, while a caller that stops
// on "nothing remains" would have to count, and a caller that stops on "the batch was full"
// only has to look at one number.
type PruneResult struct {
	Target         string
	Cutoff         time.Time
	PrunedAt       time.Time
	Deletions      int
	OldestRetained *time.Time
	More           bool
	Duration       time.Duration
	// LastPrunedHash is the chain hash of the last removed entry: the predecessor the first
	// surviving entry names, and the point the chain continues from if the prune emptied it.
	LastPrunedHash audit.Hash
	// AnchorSeq and AnchorHash name the anchor row the pass wrote, whose digest covers the
	// last pruned entry and the anchor before it.
	AnchorSeq  int64
	AnchorHash audit.Hash
}

// PruneQueries removes up to batch recorded queries older than cutoff, oldest first. Rows
// with a timestamp at or after the cutoff are kept, and the pass reports the oldest row it
// left so an operator can see the boundary that was applied rather than infer it.
func (s *Store) PruneQueries(ctx context.Context, cutoff time.Time, batch int) (PruneResult, error) {
	if batch < 1 {
		return PruneResult{}, ErrNoRetentionBatch
	}
	if err := s.checkReady(); err != nil {
		return PruneResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	started := time.Now()
	res := PruneResult{Target: TargetQueryLog, Cutoff: cutoff.UTC(), PrunedAt: s.nowUTC()}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("storage: prune queries: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// The subselect is the batch: the oldest rows past the cutoff, bounded. DELETE takes
	// exactly those ids, so a writer appending newer rows cannot widen the set.
	del, err := tx.ExecContext(ctx, `
		DELETE FROM query_log WHERE id IN (
			SELECT id FROM query_log WHERE at < ? ORDER BY at, id LIMIT ?
		)`, formatTime(res.Cutoff), batch)
	if err != nil {
		return res, fmt.Errorf("storage: prune queries: %w", err)
	}
	n, err := del.RowsAffected()
	if err != nil {
		return res, fmt.Errorf("storage: prune queries: %w", err)
	}
	res.Deletions = int(n)
	if res.OldestRetained, err = oldestQuery(ctx, tx); err != nil {
		return res, err
	}
	res.More = res.Deletions == batch
	res.Duration = time.Since(started)
	if err := insertPrune(ctx, tx, res, "pruned", ""); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("storage: prune queries: %w", err)
	}
	return res, nil
}

// PruneFindings removes up to batch closed findings older than cutoff, oldest close first.
// The prune key is closed_at and only closed findings are due: a finding that is open or
// acknowledged is live state an operator may be reading, and it reaches closed_at only when
// it closes - so a finding that stays open for a month is never pruned out from under the
// month it describes, and its retention window starts when it closes. The subselect is the
// bounded batch, exactly as the query log's pass shapes it, so a writer merging repeats into
// an open finding cannot widen the set a pass removes.
func (s *Store) PruneFindings(ctx context.Context, cutoff time.Time, batch int) (PruneResult, error) {
	if batch < 1 {
		return PruneResult{}, ErrNoRetentionBatch
	}
	if err := s.checkReady(); err != nil {
		return PruneResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	started := time.Now()
	res := PruneResult{Target: TargetFindings, Cutoff: cutoff.UTC(), PrunedAt: s.nowUTC()}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("storage: prune findings: %w", err)
	}
	defer rollbackTx(tx)

	del, err := tx.ExecContext(ctx, `
		DELETE FROM findings WHERE id IN (
			SELECT id FROM findings
			WHERE status = 'closed' AND closed_at IS NOT NULL AND closed_at < ?
			ORDER BY closed_at, id LIMIT ?
		)`, formatTime(res.Cutoff), batch)
	if err != nil {
		return res, fmt.Errorf("storage: prune findings: %w", err)
	}
	n, err := del.RowsAffected()
	if err != nil {
		return res, fmt.Errorf("storage: prune findings: %w", err)
	}
	res.Deletions = int(n)
	if res.OldestRetained, err = oldestClosedFinding(ctx, tx); err != nil {
		return res, err
	}
	res.More = res.Deletions == batch
	res.Duration = time.Since(started)
	if err := insertPrune(ctx, tx, res, "pruned", ""); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("storage: prune findings: %w", err)
	}
	return res, nil
}

// PruneAudit removes up to batch audit entries older than cutoff, oldest first, and writes
// the anchor that records where the surviving chain now begins - in the same transaction as
// the deletion.
//
// The cut point is the first entry whose timestamp is at or after the cutoff, not "the oldest
// batch rows that happen to be due": the chain can only lose a prefix, so a due row behind a
// retained one waits for the retained one to become due. The anchor names the last removed
// entry, which is the predecessor the first surviving entry already names.
func (s *Store) PruneAudit(ctx context.Context, cutoff time.Time, batch int) (PruneResult, error) {
	if batch < 1 {
		return PruneResult{}, ErrNoRetentionBatch
	}
	if err := s.checkReady(); err != nil {
		return PruneResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	started := time.Now()
	res := PruneResult{Target: TargetAuditLog, Cutoff: cutoff.UTC(), PrunedAt: s.nowUTC()}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("storage: prune audit: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	firstKept, err := auditCutPoint(ctx, tx, res.Cutoff)
	if err != nil {
		return res, err
	}

	var (
		lastSeq  int64
		lastHash string
		seen     int
	)
	rows, err := tx.QueryContext(ctx, `SELECT seq, hash FROM audit_log WHERE seq < ? ORDER BY seq LIMIT ?`,
		firstKept, batch)
	if err != nil {
		return res, fmt.Errorf("storage: prune audit: %w", err)
	}
	for rows.Next() {
		if err := rows.Scan(&lastSeq, &lastHash); err != nil {
			_ = rows.Close()
			return res, fmt.Errorf("storage: prune audit: %w", err)
		}
		seen++
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return res, fmt.Errorf("storage: prune audit: %w", err)
	}
	_ = rows.Close()

	if seen > 0 {
		del, err := tx.ExecContext(ctx, `DELETE FROM audit_log WHERE seq <= ?`, lastSeq)
		if err != nil {
			return res, fmt.Errorf("storage: prune audit: %w", err)
		}
		n, err := del.RowsAffected()
		if err != nil {
			return res, fmt.Errorf("storage: prune audit: %w", err)
		}
		if int(n) != seen {
			return res, fmt.Errorf("storage: prune audit: deleted %d of %d selected entries", n, seen)
		}
		res.Deletions = int(n)
		anchor, err := writeAnchor(ctx, tx, lastSeq, lastHash, res.Cutoff, res.PrunedAt, res.Deletions)
		if err != nil {
			return res, err
		}
		res.LastPrunedHash = anchor.Hash
		res.AnchorSeq, res.AnchorHash = anchor.Seq, anchor.AnchorHash
	}

	if res.OldestRetained, err = oldestAudit(ctx, tx); err != nil {
		return res, err
	}
	// More means the pass filled its batch, the same rule the query table uses: a due entry
	// behind a retained one is blocked until that one ages out, so reporting it as more work
	// would have every tick claim a backlog it cannot touch. Hitting the batch is the only
	// case where asking again can delete anything.
	res.More = res.Deletions == batch
	res.Duration = time.Since(started)
	if err := insertPrune(ctx, tx, res, "pruned", ""); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("storage: prune audit: %w", err)
	}
	return res, nil
}

// auditCutPoint returns the first seq that must survive: the oldest entry whose timestamp is
// at or after the cutoff. When every entry is due it returns one past the highest seq ever
// written, so the whole table is the prefix.
func auditCutPoint(ctx context.Context, tx *sql.Tx, cutoff time.Time) (int64, error) {
	var firstKept int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MIN(seq), 0) FROM audit_log WHERE at >= ?`,
		formatTime(cutoff)).Scan(&firstKept); err != nil {
		return 0, fmt.Errorf("storage: prune audit: %w", err)
	}
	if firstKept != 0 {
		return firstKept, nil
	}
	// seq is AUTOINCREMENT, so MAX(seq)+1 is past every seq ever used even when the table is
	// empty after an earlier prune.
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM audit_log`).Scan(&firstKept); err != nil {
		return 0, fmt.Errorf("storage: prune audit: %w", err)
	}
	return firstKept, nil
}

// writeAnchor appends one anchor for a prune that removed the chain's prefix. The previous
// anchor's hash is read inside the same transaction, so two passes cannot both claim the
// same predecessor.
func writeAnchor(ctx context.Context, tx *sql.Tx, seq int64, hash string, cutoff, at time.Time, rows int) (audit.Anchor, error) {
	a := audit.Anchor{
		Seq:      seq,
		Hash:     audit.Hash(hash),
		Cutoff:   cutoff.UTC(),
		PrunedAt: at,
		Rows:     rows,
	}
	var prev string
	err := tx.QueryRowContext(ctx, `SELECT anchor_hash FROM audit_anchors ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	switch {
	case err == nil:
		p := audit.Hash(prev)
		a.PrevAnchor = &p
	case errors.Is(err, sql.ErrNoRows):
	default:
		return audit.Anchor{}, fmt.Errorf("storage: prune audit: read anchor head: %w", err)
	}
	var prevHash audit.Hash
	if a.PrevAnchor != nil {
		prevHash = *a.PrevAnchor
	}
	a.AnchorHash = audit.ComputeAnchorHash(prevHash, a)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_anchors (seq, audit_hash, cutoff, pruned_at, rows, prev_anchor, anchor_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		a.Seq, a.Hash.String(), formatTime(a.Cutoff), formatTime(a.PrunedAt), a.Rows,
		prevHash.String(), a.AnchorHash.String()); err != nil {
		return audit.Anchor{}, fmt.Errorf("storage: prune audit: write anchor: %w", err)
	}
	return a, nil
}

// retentionPruneHistoryRows bounds the record of passes kept per table. The record exists to
// answer "what did the last prune do", not to be an audit trail of its own, and a row per pass
// would grow with the clock instead of with the work; two hundred is more history than any
// reading of this table needs.
const retentionPruneHistoryRows = 200

// insertPrune records one pass. It is inside the deleting transaction, so a recorded pass and
// its deletions land together, and a pass that removed nothing records nothing: the record
// means the table moved, not that the clock ticked.
func insertPrune(ctx context.Context, tx *sql.Tx, res PruneResult, outcome, detail string) error {
	if res.Deletions == 0 && outcome != "failed" {
		return nil
	}
	more := 0
	if res.More {
		more = 1
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO retention_prunes (target, cutoff, pruned_at, rows_deleted, oldest_retained,
		                             more, duration_us, outcome, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		res.Target, formatTime(res.Cutoff), formatTime(res.PrunedAt), res.Deletions,
		nullTime(res.OldestRetained), more, res.Duration.Microseconds(), outcome, detail)
	if err != nil {
		return fmt.Errorf("storage: record retention pass: %w", err)
	}
	return trimPruneHistory(ctx, tx, res.Target)
}

// execer is the statement-running subset of *sql.DB and *sql.Tx, so the history bound is the
// same code inside a pass's transaction and on the best-effort failure path outside one.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// trimPruneHistory keeps the record bounded: everything but the newest rows for this target.
func trimPruneHistory(ctx context.Context, q execer, target string) error {
	if _, err := q.ExecContext(ctx, `
		DELETE FROM retention_prunes WHERE target = ? AND id NOT IN (
			SELECT id FROM retention_prunes WHERE target = ? ORDER BY id DESC LIMIT ?
		)`, target, target, retentionPruneHistoryRows); err != nil {
		return fmt.Errorf("storage: record retention pass: %w", err)
	}
	return nil
}

// RecordPruneFailure records a pass that refused or failed. It is best effort by contract:
// the caller already has the error that caused it, and a store that cannot take this row is
// the same store that could not prune. A failure row never claims deletions, and it is
// trimmed like any other pass: a store whose prune fails every tick must not grow its own
// history without bound.
func (s *Store) RecordPruneFailure(ctx context.Context, target string, cutoff time.Time, detail string) {
	if target != TargetQueryLog && target != TargetAuditLog && target != TargetFindings {
		return
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO retention_prunes (target, cutoff, pruned_at, rows_deleted, oldest_retained,
		                             more, duration_us, outcome, detail)
		VALUES (?, ?, ?, 0, NULL, 0, 0, 'failed', ?)`,
		target, formatTime(cutoff.UTC()), formatTime(s.nowUTC()), detail); err != nil {
		return
	}
	_ = trimPruneHistory(ctx, s.db, target)
}

// RetentionPrune is one recorded pass, as the state surface reports it.
type RetentionPrune struct {
	Target         string     `json:"target"`
	Cutoff         time.Time  `json:"cutoff"`
	PrunedAt       time.Time  `json:"pruned_at"`
	Deletions      int        `json:"rows_deleted"`
	OldestRetained *time.Time `json:"oldest_retained_at,omitempty"`
	More           bool       `json:"more"`
	DurationMS     int64      `json:"duration_ms"`
	Outcome        string     `json:"outcome"`
	Detail         string     `json:"detail,omitempty"`
}

// RetentionState is what the two tables hold now and what the last pass did, for the read
// surface. The timestamps are the oldest row each table still keeps, which is the boundary a
// window produced; counts are deliberately absent, because counting a large table on every
// status read is a scan an operator did not ask for.
type RetentionState struct {
	QueryOldest *time.Time `json:"query_oldest_at,omitempty"`
	AuditOldest *time.Time `json:"audit_oldest_at,omitempty"`
	// FindingsOldest is the oldest closed_at the findings table still keeps. It is nil while
	// no finding has closed, which is also nil while no detector has ever run - the state
	// read does not distinguish "never pruned because nothing closed" from "empty", because
	// both mean the window has not produced a boundary yet. Open and acknowledged findings
	// never age out, so they do not appear in this boundary at all.
	FindingsOldest *time.Time `json:"findings_oldest_at,omitempty"`
	// EvidenceOldest is the oldest stored_at the evidence table still keeps. The boundary
	// is this product's clock, so the number says where the window cut, not what any
	// source claims about when its events happened.
	EvidenceOldest *time.Time `json:"evidence_oldest_at,omitempty"`
	// Anchors is how many prune anchors the audit chain carries.
	Anchors int `json:"audit_anchors"`
	// Last is the most recent recorded pass per target.
	Last []RetentionPrune `json:"last_prune"`
}

// RetentionState reads the current retention state in four short statements.
func (s *Store) RetentionState(ctx context.Context) (RetentionState, error) {
	if err := s.checkReady(); err != nil {
		return RetentionState{}, err
	}
	out := RetentionState{Last: []RetentionPrune{}}
	var err error
	if out.QueryOldest, err = oldestQuery(ctx, s.db); err != nil {
		return RetentionState{}, err
	}
	if out.AuditOldest, err = oldestAudit(ctx, s.db); err != nil {
		return RetentionState{}, err
	}
	if out.FindingsOldest, err = oldestClosedFinding(ctx, s.db); err != nil {
		return RetentionState{}, err
	}
	if out.EvidenceOldest, err = oldestEvidence(ctx, s.db); err != nil {
		return RetentionState{}, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_anchors`).Scan(&out.Anchors); err != nil {
		return RetentionState{}, fmt.Errorf("storage: retention state: %w", err)
	}
	for _, target := range []string{TargetQueryLog, TargetAuditLog, TargetFindings, TargetEvidence} {
		var (
			p          RetentionPrune
			cutoff     string
			prunedAt   string
			oldest     sql.NullString
			durationUS int64
			more       int
		)
		err := s.db.QueryRowContext(ctx, `
			SELECT target, cutoff, pruned_at, rows_deleted, oldest_retained, more, duration_us,
			       outcome, detail
			FROM retention_prunes WHERE target = ? ORDER BY id DESC LIMIT 1`, target).
			Scan(&p.Target, &cutoff, &prunedAt, &p.Deletions, &oldest, &more, &durationUS,
				&p.Outcome, &p.Detail)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return RetentionState{}, fmt.Errorf("storage: retention state: %w", err)
		}
		// The column is microseconds and the field is milliseconds: dividing here is the
		// report's unit change, not a rounding choice. Truncation is deliberate - it is the
		// same conversion the pruned event applies to PruneResult.Duration, so the two
		// records of one pass agree to the millisecond instead of differing by 1000x.
		p.DurationMS = durationUS / 1000
		if p.Cutoff, err = parseTime(cutoff); err != nil {
			return RetentionState{}, fmt.Errorf("storage: retention state: %w", err)
		}
		if p.PrunedAt, err = parseTime(prunedAt); err != nil {
			return RetentionState{}, fmt.Errorf("storage: retention state: %w", err)
		}
		if p.OldestRetained, err = parseNullTime(oldest); err != nil {
			return RetentionState{}, fmt.Errorf("storage: retention state: %w", err)
		}
		p.More = more == 1
		out.Last = append(out.Last, p)
	}
	return out, nil
}

// AuditAnchors returns the prune anchors in chain order, oldest first. An empty slice means
// the chain has never been pruned.
func (s *Store) AuditAnchors(ctx context.Context) ([]audit.Anchor, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT seq, audit_hash, cutoff, pruned_at, rows, prev_anchor, anchor_hash
		FROM audit_anchors ORDER BY seq`)
	if err != nil {
		return nil, fmt.Errorf("storage: audit anchors: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []audit.Anchor
	for rows.Next() {
		var (
			a        audit.Anchor
			hash     string
			cutoff   string
			prunedAt string
			prev     string
			anchor   string
		)
		if err := rows.Scan(&a.Seq, &hash, &cutoff, &prunedAt, &a.Rows, &prev, &anchor); err != nil {
			return nil, fmt.Errorf("storage: audit anchors: %w", err)
		}
		a.Hash = audit.Hash(hash)
		if a.Cutoff, err = parseTime(cutoff); err != nil {
			return nil, fmt.Errorf("storage: audit anchors: %w", err)
		}
		if a.PrunedAt, err = parseTime(prunedAt); err != nil {
			return nil, fmt.Errorf("storage: audit anchors: %w", err)
		}
		if prev != "" {
			p := audit.Hash(prev)
			a.PrevAnchor = &p
		}
		a.AnchorHash = audit.Hash(anchor)
		out = append(out, a)
	}
	return out, rows.Err()
}

// queryer is the subset of *sql.DB and *sql.Tx these reads need, so one helper serves both
// a pass (inside its transaction) and the state surface (outside one).
type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func oldestQuery(ctx context.Context, q queryer) (*time.Time, error) {
	return oldestAt(ctx, q, `SELECT at FROM query_log ORDER BY at LIMIT 1`, TargetQueryLog)
}

func oldestAudit(ctx context.Context, q queryer) (*time.Time, error) {
	return oldestAt(ctx, q, `SELECT at FROM audit_log ORDER BY seq LIMIT 1`, TargetAuditLog)
}

// oldestClosedFinding reads the oldest closed_at the findings table still keeps. Open and
// acknowledged findings are never pruned and have no close time, so they stand outside this
// boundary by design: the number is where the window cut, not how old the oldest row is.
func oldestClosedFinding(ctx context.Context, q queryer) (*time.Time, error) {
	return oldestAt(ctx, q, `SELECT closed_at FROM findings
		WHERE status = 'closed' AND closed_at IS NOT NULL ORDER BY closed_at LIMIT 1`, TargetFindings)
}

// oldestAt reads the oldest row's timestamp from one table, or nil when it holds none.
func oldestAt(ctx context.Context, q queryer, query, target string) (*time.Time, error) {
	var at string
	err := q.QueryRowContext(ctx, query).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: oldest %s row: %w", target, err)
	}
	t, err := parseTime(at)
	if err != nil {
		return nil, fmt.Errorf("storage: oldest %s row: %w", target, err)
	}
	return &t, nil
}
