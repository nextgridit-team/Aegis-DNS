package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// IdempotentRecord is one stored result: the status and body the first call produced.
type IdempotentRecord struct {
	Status int
	Body   []byte
}

// GetIdempotent returns a previously stored result, or found=false when the key is new.
func (s *Store) GetIdempotent(ctx context.Context, id string) (IdempotentRecord, bool, error) {
	if err := s.checkReady(); err != nil {
		return IdempotentRecord{}, false, err
	}
	var rec IdempotentRecord
	err := s.db.QueryRowContext(ctx, `SELECT status, body FROM idempotency WHERE id = ?`, id).
		Scan(&rec.Status, &rec.Body)
	if errors.Is(err, sql.ErrNoRows) {
		return IdempotentRecord{}, false, nil
	}
	if err != nil {
		return IdempotentRecord{}, false, fmt.Errorf("storage: read idempotency: %w", err)
	}
	return rec, true, nil
}

// PutIdempotent records the first result for a key. A concurrent duplicate loses the insert
// race and is ignored: the caller already has the original response.
func (s *Store) PutIdempotent(ctx context.Context, id, tokenID, route, method string, status int, body []byte) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO idempotency (id, token_id, route, method, status, body, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, tokenID, route, method, status, body, formatTime(s.nowUTC()))
	if err != nil {
		return fmt.Errorf("storage: write idempotency: %w", err)
	}
	return nil
}
