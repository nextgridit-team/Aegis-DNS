package storage

// Detection's read and write of the query log. It is its own file because it belongs to
// one caller — the detector runtime's periodic pass — and because the pass's contract
// (rows in the order the drain wrote them, a durable position, nothing else) is easier
// to see when the file's subject is that contract.
//
// The pass never reads the unix datagram socket, never subscribes to the event sink and
// shares no lock with the answer path: it reads rows the drain already committed, which
// is what keeps detection a management-plane consumer that resolution never waits for.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// DetectionCursor returns the newest query_log row id a committed detection pass
// processed. Zero means no pass has committed yet, so the next pass reads from the first
// row — the honest answer for a deployment that has just turned detection on.
func (s *Store) DetectionCursor(ctx context.Context) (int64, error) {
	if err := s.checkReady(); err != nil {
		return 0, err
	}
	return detectionCursor(ctx, s.db)
}

func detectionCursor(ctx context.Context, db interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}) (int64, error) {
	var last int64
	err := db.QueryRowContext(ctx, `SELECT last_row_id FROM detection_cursor WHERE id = 1`).
		Scan(&last)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("storage: detection cursor: %w", err)
	}
	return last, nil
}

// AdvanceDetectionCursor records the newest row id a pass processed, for a runtime that
// stores no findings. One that does moves the position in CommitFindingPass, together with
// what it found.
func (s *Store) AdvanceDetectionCursor(ctx context.Context, to int64) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	if to < 0 {
		return fmt.Errorf("storage: advance detection cursor: id %d is negative", to)
	}
	return advanceDetectionCursor(ctx, s.db, to, s.nowUTC())
}

func advanceDetectionCursor(ctx context.Context, db execer, to int64, at time.Time) error {
	if _, err := db.ExecContext(ctx, `
		INSERT INTO detection_cursor (id, last_row_id, advanced_at) VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET last_row_id = excluded.last_row_id,
		                              advanced_at = excluded.advanced_at`,
		to, formatTime(at)); err != nil {
		return fmt.Errorf("storage: advance detection cursor: %w", err)
	}
	return nil
}

// RowsAfterID returns up to limit recorded queries with id greater than after, in id
// order — the order the drain wrote them, which is the order a detector's state must
// see. The pass's batch bound is the caller's; storage adds none of its own beyond the
// ceiling every read shares.
func (s *Store) RowsAfterID(ctx context.Context, after int64, limit int) ([]QueryRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, at, client_id, client_tag, name, qtype, rcode, action, rule_id,
		       generation, upstream, elapsed_us
		FROM query_log WHERE id > ? ORDER BY id ASC LIMIT ?`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: rows after id: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanAllQueryRows(rows, "storage: rows after id")
}

// RowsAtOrBehind returns the newest limit recorded queries with id at or below before
// and at no older than since, in id order. This is the warm-up replay's source: the rows
// a previous pass already processed, read again after a restart so detectors can rebuild
// the state they keep in memory. The bound by before is what makes the replay state
// only — rows past the cursor are never part of it, so the first pass after a restart
// cannot feed any row to a detector twice.
func (s *Store) RowsAtOrBehind(ctx context.Context, before int64, since time.Time, limit int) ([]QueryRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	if limit <= 0 || before <= 0 {
		return nil, nil
	}
	// The newest limit rows are selected in descending order and reversed, so the limit
	// takes the rows closest to the cursor rather than the oldest ones inside the window.
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, at, client_id, client_tag, name, qtype, rcode, action, rule_id,
		       generation, upstream, elapsed_us
		FROM query_log WHERE id <= ? AND at >= ? ORDER BY id DESC LIMIT ?`,
		before, formatTime(since), limit)
	if err != nil {
		return nil, fmt.Errorf("storage: rows at or behind: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out, err := scanAllQueryRows(rows, "storage: rows at or behind")
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// scanAllQueryRows drains a query-log read into a slice. Every read in this file walks
// the same twelve columns; one walker keeps the scans from drifting apart.
func scanAllQueryRows(rows *sql.Rows, where string) ([]QueryRow, error) {
	var out []QueryRow
	for rows.Next() {
		r, err := scanQuery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	return out, nil
}
