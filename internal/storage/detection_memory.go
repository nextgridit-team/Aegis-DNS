package storage

// What detectors learned and need again after a restart. A pass changes it in the transaction
// that moves the read position; see CommitFindingPass.

import (
	"context"
	"database/sql"
	"fmt"
)

// MemoryRow is one thing a detector remembers. The store does not read the value.
type MemoryRow struct {
	Detector string
	Key      string
	// Value replaces what is stored under the key. A nil value removes it.
	Value []byte
}

// DetectionMemory returns everything one detector stored, in key order.
func (s *Store) DetectionMemory(ctx context.Context, detector string) ([]MemoryRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT key, value FROM detection_memory WHERE detector = ? ORDER BY key`, detector)
	if err != nil {
		return nil, fmt.Errorf("storage: detection memory: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []MemoryRow
	for rows.Next() {
		m := MemoryRow{Detector: detector}
		if err := rows.Scan(&m.Key, &m.Value); err != nil {
			return nil, fmt.Errorf("storage: detection memory: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: detection memory: %w", err)
	}
	return out, nil
}

// writeMemory applies one pass's changes.
func writeMemory(ctx context.Context, tx *sql.Tx, changes []MemoryRow) error {
	for _, m := range changes {
		var err error
		if m.Value == nil {
			_, err = tx.ExecContext(ctx, `DELETE FROM detection_memory WHERE detector = ? AND key = ?`, m.Detector, m.Key)
		} else {
			_, err = tx.ExecContext(ctx, `
				INSERT INTO detection_memory (detector, key, value) VALUES (?, ?, ?)
				ON CONFLICT(detector, key) DO UPDATE SET value = excluded.value`, m.Detector, m.Key, m.Value)
		}
		if err != nil {
			return fmt.Errorf("storage: write detection memory: %w", err)
		}
	}
	return nil
}
