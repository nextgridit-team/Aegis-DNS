package storage

// The ingest path's write. It is its own file because it belongs to one caller — the management
// plane's query-log drainer — and because "one transaction per batch" is easier to see when the
// transaction is the whole file's subject.

import (
	"context"
	"fmt"
)

// RecordQueries writes a batch of recorded queries in one transaction: the whole batch lands or
// none of it does. The ingest drainer hands over what it took off the data plane's queue, and a
// batch that wrote half its rows would misreport the traffic it was handed.
//
// A row with no name is refused rather than written: a recorded query whose name is empty is not
// a fact about a query, and silently storing it would put a blank entry in every Stats answer
// that counts by name.
func (s *Store) RecordQueries(ctx context.Context, rows []QueryRow) (int, error) {
	if err := s.checkReady(); err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("storage: record queries: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO query_log (at, client_id, client_tag, name, qtype, rcode, action, rule_id,
		                       generation, upstream, elapsed_us)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, fmt.Errorf("storage: record queries: %w", err)
	}
	defer func() { _ = stmt.Close() }()
	written := 0
	for i, q := range rows {
		if q.Name == "" {
			return 0, fmt.Errorf("storage: record queries: row %d has no name", i)
		}
		at := q.At
		if at.IsZero() {
			at = s.nowUTC()
		}
		if _, err := stmt.ExecContext(ctx, formatTime(at), q.ClientID, q.ClientTag, q.Name,
			q.QType, q.Rcode, q.Action, q.RuleID, q.Generation, q.Upstream, q.ElapsedUS); err != nil {
			return 0, fmt.Errorf("storage: record queries: row %d: %w", i, err)
		}
		written++
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("storage: record queries: %w", err)
	}
	return written, nil
}
