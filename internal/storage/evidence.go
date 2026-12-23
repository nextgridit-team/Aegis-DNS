package storage

// External evidence rows: what another system reported, stored only as far as it helps
// judge a DNS finding. This file is the write side of the intake and the prune side of
// retention; there is deliberately no listing read here, because the only reader the
// design grants is the finding-side correlation join, and it reads through its own query.
//
// Two rules shape the file:
//
//   - The intake key is (source, source_event_id), and it is a constraint, not a hope:
//     the insert is refused by the table when the pair is already held, and the caller
//     reports a duplicate instead of storing a second row. A submitter that resends after
//     a timeout cannot double-count an event.
//   - The client resolution is stamped, never recomputed. The row carries the
//     resolved_client_id and tag exactly as intake resolved them; bindings change, and
//     re-resolving an old address at read time would silently re-attribute old evidence
//     to whichever client holds the address now.

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// EvidenceRow is one accepted external record, with its entities.
type EvidenceRow struct {
	ID        string
	Source    string
	EventID   string
	Time      time.Time
	Type      string
	Severity  string
	ClientID  string // the stamped resolution: empty when no binding matched
	ClientTag string
	StoredAt  time.Time
	Entities  []EvidenceEntityRow
}

// EvidenceEntityRow is one typed value a record named, in canonical form.
type EvidenceEntityRow struct {
	Type  string
	Value string
}

// InsertEvidence stores one accepted record. It reports whether the row is new: a pair
// (source, source_event_id) the table already holds stores nothing and reports false,
// which is the duplicate verdict, not an error. The record and its entities are one
// transaction, so a reader never sees a record without its entities.
func (s *Store) InsertEvidence(ctx context.Context, row EvidenceRow) (bool, error) {
	if err := s.checkReady(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("storage: insert evidence: %w", err)
	}
	defer rollbackTx(tx)

	res, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO evidence (id, source, source_event_id, time, type, severity,
		                               resolved_client_id, resolved_client_tag, stored_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		row.ID, row.Source, row.EventID, formatTime(row.Time), row.Type, row.Severity,
		row.ClientID, row.ClientTag, formatTime(row.StoredAt))
	if err != nil {
		return false, fmt.Errorf("storage: insert evidence: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: insert evidence: %w", err)
	}
	if n == 0 {
		// The pair is already held. Nothing is written, not even the entities: a resend
		// must not be able to widen a record that was already accepted.
		return false, nil
	}
	for _, e := range row.Entities {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO evidence_entities (evidence_id, type, value) VALUES (?, ?, ?)`,
			row.ID, e.Type, e.Value); err != nil {
			return false, fmt.Errorf("storage: insert evidence entity: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("storage: insert evidence: %w", err)
	}
	return true, nil
}

// LookupEvidence reads one record by its intake key. It is the seam the duplicate
// verdict and the tests read: the row comes back exactly as it was stored, stamp
// included, so a reader can check what intake resolved without re-resolving anything.
func (s *Store) LookupEvidence(ctx context.Context, source, eventID string) (EvidenceRow, bool, error) {
	if err := s.checkReady(); err != nil {
		return EvidenceRow{}, false, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, source, source_event_id, time, type, severity,
		       resolved_client_id, resolved_client_tag, stored_at
		FROM evidence WHERE source = ? AND source_event_id = ?`, source, eventID)
	if err != nil {
		return EvidenceRow{}, false, fmt.Errorf("storage: lookup evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return EvidenceRow{}, false, fmt.Errorf("storage: lookup evidence: %w", err)
		}
		return EvidenceRow{}, false, nil
	}
	var row EvidenceRow
	var at, stored string
	if err := rows.Scan(&row.ID, &row.Source, &row.EventID, &at, &row.Type, &row.Severity,
		&row.ClientID, &row.ClientTag, &stored); err != nil {
		return EvidenceRow{}, false, fmt.Errorf("storage: lookup evidence: %w", err)
	}
	if err := rows.Err(); err != nil {
		return EvidenceRow{}, false, fmt.Errorf("storage: lookup evidence: %w", err)
	}
	// Close the first read before the second: one statement at a time on the shared
	// connection, the same discipline the paging reads follow.
	_ = rows.Close()
	if row.Time, err = parseTime(at); err != nil {
		return EvidenceRow{}, false, fmt.Errorf("storage: lookup evidence: %w", err)
	}
	if row.StoredAt, err = parseTime(stored); err != nil {
		return EvidenceRow{}, false, fmt.Errorf("storage: lookup evidence: %w", err)
	}
	row.Entities, err = s.evidenceEntities(ctx, row.ID)
	if err != nil {
		return EvidenceRow{}, false, err
	}
	return row, true, nil
}

// evidenceEntities reads one record's typed values, in the order the row was written.
func (s *Store) evidenceEntities(ctx context.Context, id string) ([]EvidenceEntityRow, error) {
	ents, err := s.db.QueryContext(ctx, `
		SELECT type, value FROM evidence_entities WHERE evidence_id = ? ORDER BY type, value`, id)
	if err != nil {
		return nil, fmt.Errorf("storage: lookup evidence: %w", err)
	}
	defer func() { _ = ents.Close() }()
	var out []EvidenceEntityRow
	for ents.Next() {
		var e EvidenceEntityRow
		if err := ents.Scan(&e.Type, &e.Value); err != nil {
			return nil, fmt.Errorf("storage: lookup evidence: %w", err)
		}
		out = append(out, e)
	}
	if err := ents.Err(); err != nil {
		return nil, fmt.Errorf("storage: lookup evidence: %w", err)
	}
	return out, nil
}

// deleteEvidenceEntities removes one side of each selected pair: the typed values a
// record carried, so no row is left orphaned when its parent goes.
func deleteEvidenceEntities(ctx context.Context, tx *sql.Tx, ids []string) error {
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `DELETE FROM evidence_entities WHERE evidence_id = ?`, id); err != nil {
			return fmt.Errorf("storage: prune evidence: %w", err)
		}
	}
	return nil
}

// deleteEvidenceRows removes the other side of each selected pair, after its entities.
func deleteEvidenceRows(ctx context.Context, tx *sql.Tx, ids []string) error {
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `DELETE FROM evidence WHERE id = ?`, id); err != nil {
			return fmt.Errorf("storage: prune evidence: %w", err)
		}
	}
	return nil
}

// dueEvidenceIDs selects the bounded batch a prune pass will remove, oldest first. The
// read is closed before it returns, so the deletes that follow run one statement at a
// time on the shared connection, the same discipline the paging reads follow.
func dueEvidenceIDs(ctx context.Context, tx *sql.Tx, cutoff time.Time, batch int) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id FROM evidence WHERE stored_at < ? ORDER BY stored_at, id LIMIT ?`,
		formatTime(cutoff), batch)
	if err != nil {
		return nil, fmt.Errorf("storage: prune evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("storage: prune evidence: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: prune evidence: %w", err)
	}
	return ids, nil
}

// PruneEvidence removes up to batch evidence records older than cutoff by stored_at,
// oldest first, with their entities in the same transaction: neither side of the pair is
// ever left orphaned. The prune key is this product's clock, not the source's, so a
// source with a broken or hostile clock cannot extend how long its records are kept.
//
// The due ids are selected first and the two deletes name exactly those ids, so the
// entity delete is bounded by the same batch the record delete is - it never widens into
// an orphan sweep of the whole table.
func (s *Store) PruneEvidence(ctx context.Context, cutoff time.Time, batch int) (PruneResult, error) {
	if batch < 1 {
		return PruneResult{}, ErrNoRetentionBatch
	}
	if err := s.checkReady(); err != nil {
		return PruneResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	started := time.Now()
	res := PruneResult{Target: TargetEvidence, Cutoff: cutoff.UTC(), PrunedAt: s.nowUTC()}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("storage: prune evidence: %w", err)
	}
	defer rollbackTx(tx)

	// The bounded batch, chosen before anything is deleted so both deletes name the same
	// ids. stored_at, id is the same order every other pass prunes by.
	ids, err := dueEvidenceIDs(ctx, tx, res.Cutoff, batch)
	if err != nil {
		return res, err
	}

	if err := deleteEvidenceEntities(ctx, tx, ids); err != nil {
		return res, err
	}
	if err := deleteEvidenceRows(ctx, tx, ids); err != nil {
		return res, err
	}
	// The ids were selected inside this transaction, so what was selected is what was
	// removed: the count is the batch, not a second read of it.
	res.Deletions = len(ids)
	if res.OldestRetained, err = oldestEvidence(ctx, tx); err != nil {
		return res, err
	}
	res.More = res.Deletions == batch
	res.Duration = time.Since(started)
	if err := insertPrune(ctx, tx, res, "pruned", ""); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("storage: prune evidence: %w", err)
	}
	return res, nil
}

// oldestEvidence reads the oldest stored_at the evidence table still keeps. The boundary
// is this product's clock, not the source's, so the number says where the window cut.
func oldestEvidence(ctx context.Context, q queryer) (*time.Time, error) {
	return oldestAt(ctx, q, `SELECT stored_at FROM evidence ORDER BY stored_at LIMIT 1`, TargetEvidence)
}
