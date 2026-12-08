package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Idempotent record states. A claim is written before the mutation; Complete marks it durable.
const (
	IdempotentClaimed  = 0
	IdempotentComplete = 1
)

// IdempotentRecord is one stored result: the status and body the first call produced, the
// hash of the body that call sent, and whether the effect finished.
type IdempotentRecord struct {
	Status   int
	Body     []byte
	BodyHash string
	State    int
}

// GetIdempotent returns a previously stored result, or found=false when the key is new.
func (s *Store) GetIdempotent(ctx context.Context, id string) (IdempotentRecord, bool, error) {
	if err := s.checkReady(); err != nil {
		return IdempotentRecord{}, false, err
	}
	var rec IdempotentRecord
	err := s.db.QueryRowContext(ctx,
		`SELECT status, body, body_hash, state FROM idempotency WHERE id = ?`, id).
		Scan(&rec.Status, &rec.Body, &rec.BodyHash, &rec.State)
	if errors.Is(err, sql.ErrNoRows) {
		return IdempotentRecord{}, false, nil
	}
	if err != nil {
		return IdempotentRecord{}, false, fmt.Errorf("storage: read idempotency: %w", err)
	}
	return rec, true, nil
}

// ClaimIdempotent inserts the claim row for a key before the mutation runs. It reports whether
// this caller created the claim; a concurrent or earlier claim loses the insert race and is
// returned by GetIdempotent for the caller to refuse or replay.
func (s *Store) ClaimIdempotent(ctx context.Context, id, tokenID, route, method, bodyHash string) (bool, error) {
	if err := s.checkReady(); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO idempotency (id, token_id, route, method, status, body, body_hash, state, created_at)
		VALUES (?, ?, ?, ?, 0, x'', ?, ?, ?)`,
		id, tokenID, route, method, bodyHash, IdempotentClaimed, formatTime(s.nowUTC()))
	if err != nil {
		return false, fmt.Errorf("storage: claim idempotency: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: claim idempotency: %w", err)
	}
	return n == 1, nil
}

// CompleteIdempotent stores the result on a claim. Only a claim can complete, so a later
// attempt cannot overwrite the first result.
func (s *Store) CompleteIdempotent(ctx context.Context, id string, status int, body []byte) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE idempotency SET status = ?, body = ?, state = ?
		WHERE id = ? AND state = ?`,
		status, body, IdempotentComplete, id, IdempotentClaimed)
	if err != nil {
		return fmt.Errorf("storage: complete idempotency: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("storage: complete idempotency: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("storage: complete idempotency: no open claim for %q", id)
	}
	return nil
}

// DeleteIdempotent drops a claim whose mutation did not happen (a 4xx refusal), so a
// corrected retry is not blocked by a claim that describes nothing.
func (s *Store) DeleteIdempotent(ctx context.Context, id string) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM idempotency WHERE id = ? AND state = ?`,
		id, IdempotentClaimed); err != nil {
		return fmt.Errorf("storage: delete idempotency: %w", err)
	}
	return nil
}
