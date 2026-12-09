package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Outcome values recorded on a feed_syncs row.
const (
	// OutcomeOK is a fetch whose bytes were applied.
	OutcomeOK = "ok"
	// OutcomeUnchanged is a fetch whose digest matched the previous successful one. No row
	// is written for it: it changed nothing, so there is nothing to record.
	OutcomeUnchanged = "unchanged"
	// OutcomeFetchError is a fetch that produced no usable body (a 0-byte response, a
	// transport failure). It must never touch the feed's entries.
	OutcomeFetchError = "fetch_error"
)

// Entry is one normalized entry as stored: the intelligence package's Entry without the
// provenance fields the compiler does not read.
type Entry struct {
	Pattern      string
	Match        string
	Action       string
	Sink         string
	SourceSerial string
}

// SyncInput is one fetch's result, handed to storage by the ingest layer after the bytes
// have been parsed. Storage never fetches and never parses: it records.
type SyncInput struct {
	StartedAt  time.Time
	FinishedAt time.Time
	HTTPStatus int
	Bytes      int64
	// Digest identifies the bytes. It is what makes a re-sync idempotent, so an empty digest
	// is refused rather than silently treated as "different".
	Digest string
	Serial string
	// Entries is the complete current set the source published. An empty set is valid: the
	// source now publishes nothing, and the feed's stored entries become empty.
	Entries []Entry
	// ETag and LastModified are the conditional-request validators this response carried, so
	// the next fetch can ask whether anything changed before transferring anything.
	ETag         string
	LastModified string
	DropCount    uint64
	// Detail records what the adapter could not honour but did not drop - a redirect flattened
	// to NXDOMAIN, an unknown modifier - so the answer's difference from the list is in the sync
	// row rather than only in a log (criterion 8).
	Detail string
	// GenerationID is recorded if the ingest layer published one; storage does not own
	// generations and never reads this back to make a decision.
	GenerationID string
}

// SyncResult reports what a sync did, in rows written rather than in state compared.
type SyncResult struct {
	// Unchanged is true when the digest matched the last successful sync: nothing was
	// written, no sync row was added, and no generation was produced.
	Unchanged bool
	// SyncID is the feed_syncs row this sync wrote, zero when Unchanged.
	SyncID int64
	// EntriesWritten counts rows inserted or updated.
	EntriesWritten int
	// EntriesDeleted counts rows removed because the source no longer publishes them.
	EntriesDeleted int
}

// ApplySync records a successful fetch and reconciles the feed's entries with it.
//
// Idempotence is by digest: if the digest matches the last successful sync, this returns
// Unchanged having written nothing at all. Otherwise the entry set is reconciled row by
// row — an entry whose fields are unchanged is not rewritten, so `updated_at` remains the
// mark of the last real change. The whole sync is one transaction: a failure part-way
// leaves the previous entries in place.
//
// Duplicate (pattern, match) keys inside one document are accepted, not refused:
// real-world hosts files repeat a name (a list concatenated from several sources, or one
// name listed once per upstream), and a sync that rejects a list because it repeats itself
// would make the source permanently unsyncable. The first occurrence in document order is
// kept; a later duplicate that disagrees on action/sink/source_serial is ignored, because
// within one source the earlier statement is the one the list author made first and a
// stable winner matters more than which copy wins. The compiler already deduplicates rules
// by (pattern, match) with feed precedence, so this is the same key the store must accept.
func (s *Store) ApplySync(ctx context.Context, feedID int64, in SyncInput) (SyncResult, error) {
	if err := s.checkReady(); err != nil {
		return SyncResult{}, err
	}
	if in.Digest == "" {
		return SyncResult{}, errors.New("storage: ApplySync requires a digest")
	}
	finished := in.FinishedAt
	if finished.IsZero() {
		finished = s.nowUTC()
	}
	started := in.StartedAt
	if started.IsZero() {
		started = finished
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SyncResult{}, fmt.Errorf("storage: begin sync: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var lastDigest string
	err = tx.QueryRowContext(ctx,
		`SELECT digest FROM feed_syncs WHERE feed_id = ? AND outcome = ? ORDER BY id DESC LIMIT 1`,
		feedID, OutcomeOK).Scan(&lastDigest)
	switch {
	case err == nil && lastDigest == in.Digest:
		return SyncResult{Unchanged: true}, nil
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return SyncResult{}, fmt.Errorf("storage: read last sync: %w", err)
	}

	written, deleted, err := s.reconcileEntries(ctx, tx, feedID, in.Entries, finished)
	if err != nil {
		return SyncResult{}, err
	}

	res, err := tx.ExecContext(ctx, `
		INSERT INTO feed_syncs (feed_id, started_at, finished_at, outcome, http_status, bytes,
		                        digest, serial, entry_count, drop_count, generation_id,
		                        etag, last_modified, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		feedID, formatTime(started), formatTime(finished), OutcomeOK, in.HTTPStatus, in.Bytes,
		in.Digest, in.Serial, len(in.Entries), int64(in.DropCount), nullString(in.GenerationID),
		in.ETag, in.LastModified, in.Detail)
	if err != nil {
		return SyncResult{}, fmt.Errorf("storage: record sync: %w", err)
	}
	syncID, err := res.LastInsertId()
	if err != nil {
		return SyncResult{}, fmt.Errorf("storage: record sync: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE feeds SET updated_at = ? WHERE id = ?`,
		formatTime(finished), feedID); err != nil {
		return SyncResult{}, fmt.Errorf("storage: touch feed: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return SyncResult{}, fmt.Errorf("storage: commit sync: %w", err)
	}
	return SyncResult{SyncID: syncID, EntriesWritten: written, EntriesDeleted: deleted}, nil
}

// reconcileEntries makes the stored set equal to want, touching only rows that differ. It
// returns the number of rows written and removed, which is what the idempotence and
// incremental tests assert on.
func (s *Store) reconcileEntries(ctx context.Context, tx *sql.Tx, feedID int64, want []Entry, at time.Time) (written, deleted int, err error) {
	type key struct{ pattern, match string }
	existing := make(map[key]Entry, len(want))
	rows, err := tx.QueryContext(ctx,
		`SELECT pattern, match, action, sink, source_serial FROM entries WHERE feed_id = ?`, feedID)
	if err != nil {
		return 0, 0, fmt.Errorf("storage: read entries: %w", err)
	}
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.Pattern, &e.Match, &e.Action, &e.Sink, &e.SourceSerial); err != nil {
			_ = rows.Close()
			return 0, 0, fmt.Errorf("storage: read entries: %w", err)
		}
		existing[key{e.Pattern, e.Match}] = e
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, 0, fmt.Errorf("storage: read entries: %w", err)
	}
	_ = rows.Close()

	// Collapse duplicate keys within the document before writing. The stored set is defined
	// by (pattern, match), so a repeated key is the same row and cannot be inserted twice;
	// see the comment on ApplySync for why the first occurrence wins.
	seen := make(map[key]struct{}, len(want))
	for _, e := range want {
		k := key{e.Pattern, e.Match}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		old, seenExisting := existing[k]
		if seenExisting {
			delete(existing, k)
			if old.Action == e.Action && old.Sink == e.Sink && old.SourceSerial == e.SourceSerial {
				// Unchanged: not rewritten, so updated_at keeps marking the last real change.
				continue
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE entries SET action = ?, sink = ?, source_serial = ?, updated_at = ?
				WHERE feed_id = ? AND pattern = ? AND match = ?`,
				e.Action, e.Sink, e.SourceSerial, formatTime(at), feedID, e.Pattern, e.Match); err != nil {
				return written, deleted, fmt.Errorf("storage: update entry %q: %w", e.Pattern, err)
			}
			written++
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO entries (feed_id, pattern, match, action, sink, source_serial, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			feedID, e.Pattern, e.Match, e.Action, e.Sink, e.SourceSerial, formatTime(at)); err != nil {
			return written, deleted, fmt.Errorf("storage: insert entry %q: %w", e.Pattern, err)
		}
		written++
	}

	for k := range existing {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM entries WHERE feed_id = ? AND pattern = ? AND match = ?`,
			feedID, k.pattern, k.match); err != nil {
			return written, deleted, fmt.Errorf("storage: delete entry %q: %w", k.pattern, err)
		}
		deleted++
	}
	return written, deleted, nil
}

// Failure is a fetch that produced nothing usable. Recording it must not touch the feed's
// entries: a bad fetch that deleted a good feed would be the worst failure in this package.
type Failure struct {
	StartedAt  time.Time
	FinishedAt time.Time
	Outcome    string
	HTTPStatus int
	Bytes      int64
	Digest     string
	Serial     string
	Detail     string
}

// RecordSyncFailure records a failed fetch. It writes one feed_syncs row and changes no
// entry, so the previous good data keeps serving until a good fetch replaces it.
func (s *Store) RecordSyncFailure(ctx context.Context, feedID int64, f Failure) (int64, error) {
	if err := s.checkReady(); err != nil {
		return 0, err
	}
	outcome := f.Outcome
	if outcome == "" {
		outcome = OutcomeFetchError
	}
	finished := f.FinishedAt
	if finished.IsZero() {
		finished = s.nowUTC()
	}
	started := f.StartedAt
	if started.IsZero() {
		started = finished
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO feed_syncs (feed_id, started_at, finished_at, outcome, http_status, bytes,
		                        digest, serial, entry_count, drop_count, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)`,
		feedID, formatTime(started), formatTime(finished), outcome, f.HTTPStatus, f.Bytes,
		f.Digest, f.Serial, f.Detail)
	if err != nil {
		return 0, fmt.Errorf("storage: record sync failure: %w", err)
	}
	return res.LastInsertId()
}

// SyncConditions returns the validators from the feed's last successful fetch, so the next
// one can be conditional. Empty strings mean "no conditional request possible".
func (s *Store) SyncConditions(ctx context.Context, feedID int64) (etag, lastModified string, err error) {
	if err := s.checkReady(); err != nil {
		return "", "", err
	}
	err = s.db.QueryRowContext(ctx,
		`SELECT etag, last_modified FROM feed_syncs WHERE feed_id = ? AND outcome = ?
		 ORDER BY id DESC LIMIT 1`, feedID, OutcomeOK).Scan(&etag, &lastModified)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("storage: sync conditions: %w", err)
	}
	return etag, lastModified, nil
}

// LastSuccessfulSync returns the feed's most recent successful sync, which is the only row
// freshness may be computed from: a failed sync is not fresh data, and a refused one is not
// evidence of anything (D58).
func (s *Store) LastSuccessfulSync(ctx context.Context, feedID int64) (SyncRecord, error) {
	if err := s.checkReady(); err != nil {
		return SyncRecord{}, err
	}
	return s.lastSyncWhere(ctx, feedID, OutcomeOK)
}

// SyncRecord is one row of a feed's history.
type SyncRecord struct {
	ID         int64
	FeedID     int64
	StartedAt  time.Time
	FinishedAt time.Time
	Outcome    string
	HTTPStatus int
	Bytes      int64
	Digest     string
	Serial     string
	EntryCount int
	DropCount  int
	Detail     string
}

// LastSync returns the feed's most recent sync of any outcome. The freshness rule reads it;
// storage does not decide staleness.
func (s *Store) LastSync(ctx context.Context, feedID int64) (SyncRecord, error) {
	if err := s.checkReady(); err != nil {
		return SyncRecord{}, err
	}
	return s.lastSyncWhere(ctx, feedID, "")
}

// lastSyncWhere reads the newest sync row, optionally filtered to one outcome.
func (s *Store) lastSyncWhere(ctx context.Context, feedID int64, outcome string) (SyncRecord, error) {
	var (
		rec      SyncRecord
		finished sql.NullString
		started  string
	)
	query := `SELECT id, feed_id, started_at, finished_at, outcome, http_status, bytes, digest,
		       serial, entry_count, drop_count, detail
		FROM feed_syncs WHERE feed_id = ?`
	args := []any{feedID}
	if outcome != "" {
		query += ` AND outcome = ?`
		args = append(args, outcome)
	}
	err := s.db.QueryRowContext(ctx, query+` ORDER BY id DESC LIMIT 1`, args...).
		Scan(&rec.ID, &rec.FeedID, &started, &finished, &rec.Outcome, &rec.HTTPStatus,
			&rec.Bytes, &rec.Digest, &rec.Serial, &rec.EntryCount, &rec.DropCount, &rec.Detail)
	if err != nil {
		return SyncRecord{}, err
	}
	if rec.StartedAt, err = parseTime(started); err != nil {
		return SyncRecord{}, err
	}
	if finished.Valid {
		if rec.FinishedAt, err = parseTime(finished.String); err != nil {
			return SyncRecord{}, err
		}
	}
	return rec, nil
}

// Entries returns a feed's stored entries in pattern order.
func (s *Store) Entries(ctx context.Context, feedID int64) ([]Entry, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT pattern, match, action, sink, source_serial FROM entries
		 WHERE feed_id = ? ORDER BY pattern, match`, feedID)
	if err != nil {
		return nil, fmt.Errorf("storage: entries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.Pattern, &e.Match, &e.Action, &e.Sink, &e.SourceSerial); err != nil {
			return nil, fmt.Errorf("storage: entries: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func nullString(v string) any {
	if v == "" {
		return nil
	}
	return v
}
