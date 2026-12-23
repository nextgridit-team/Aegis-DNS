package storage

// Marks: findings an operator expects.
//
// A mark covers one detector, client and domain, up to one severity, until it expires. The
// detection pass reads it inside the transaction that merges findings, so a repeat is either a
// finding or counted on the mark, and never neither. A mark is made from a finding, because what
// it covers is what somebody has seen.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// MaxFindingMarks bounds how many marks the store holds. A new one is refused at the limit:
// dropping an old one would bring back a finding nobody asked about.
const MaxFindingMarks = 1000

var (
	// ErrNoFindingMark is returned when the id names no mark.
	ErrNoFindingMark = errors.New("storage: no such finding mark")
	// ErrTooManyFindingMarks is returned when MaxFindingMarks are held.
	ErrTooManyFindingMarks = errors.New("storage: too many finding marks")
	// ErrNewerFinding is returned when the finding to mark is closed and another one with the
	// same detector, client and domain is live. That one shows what is happening now.
	ErrNewerFinding = errors.New("storage: a newer finding with the same detector, client and domain is live")
	// ErrFindingWithoutClient is returned for a finding that names no client: a mark on it
	// would cover every unbound client.
	ErrFindingWithoutClient = errors.New("storage: the finding names no client")
)

// FindingMark is one mark as the store holds it.
type FindingMark struct {
	ID string `json:"id"`
	// FindingID is the finding the mark was made from. It may have been pruned since.
	FindingID string `json:"finding_id"`
	Detector  string `json:"detector"`
	ClientID  string `json:"client_id"`
	ClientTag string `json:"client_tag"`
	Domain    string `json:"domain"`
	// Severity is the highest severity the mark covers.
	Severity  string    `json:"severity"`
	Note      string    `json:"note"`
	MarkedAt  time.Time `json:"marked_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Repeats counts the detection passes that would have opened a finding.
	Repeats      int        `json:"repeats"`
	LastRepeatAt *time.Time `json:"last_repeat_at,omitempty"`
}

const markColumns = `id, finding_id, detector, client_id, client_tag, domain, severity, note,
       marked_at, expires_at, repeats, last_repeat_at`

// MarkFindingExpected stores a mark for a finding's detector, client and domain, up to its
// severity, and closes the finding when it is live. The id, note and times are the caller's. A
// second mark for the same key replaces the first and keeps its id and its count. It reports
// whether it closed the finding.
func (s *Store) MarkFindingExpected(ctx context.Context, m FindingMark) (FindingMark, bool, error) {
	if err := s.checkReady(); err != nil {
		return FindingMark{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return FindingMark{}, false, fmt.Errorf("storage: mark finding: %w", err)
	}
	defer rollbackTx(tx)
	f, err := markable(ctx, tx, m.FindingID)
	if err != nil {
		return FindingMark{}, false, err
	}
	m.Detector, m.ClientID, m.ClientTag, m.Domain, m.Severity = f.Detector, f.ClientID, f.ClientTag, f.Domain, f.Severity
	if err := writeMark(ctx, tx, m); err != nil {
		return FindingMark{}, false, err
	}
	live := f.Status != FindingClosed
	if live {
		q, args, err := findingStatusUpdate(f.ID, FindingClosed, m.MarkedAt)
		if err != nil {
			return FindingMark{}, false, err
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return FindingMark{}, false, fmt.Errorf("storage: close marked finding: %w", err)
		}
	}
	stored, err := markFor(ctx, tx, f)
	if err != nil {
		return FindingMark{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return FindingMark{}, false, fmt.Errorf("storage: mark finding: %w", err)
	}
	return stored, live, nil
}

// markable reads the finding to mark and refuses one a mark may not be made from.
func markable(ctx context.Context, tx *sql.Tx, id string) (FindingRow, error) {
	f, err := scanFinding(tx.QueryRowContext(ctx, `SELECT `+findingColumns+` FROM findings WHERE id = ?`, id))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return FindingRow{}, ErrNoFinding
	case err != nil:
		return FindingRow{}, err
	case f.ClientID == "":
		return FindingRow{}, ErrFindingWithoutClient
	}
	live, err := liveFinding(ctx, tx, f)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return FindingRow{}, err
	}
	if err == nil && live.ID != f.ID {
		return FindingRow{}, ErrNewerFinding
	}
	return f, nil
}

// writeMark inserts a mark or replaces the one with its key. Times are kept in whole seconds, so
// that their text sorts in time order.
func writeMark(ctx context.Context, tx *sql.Tx, m FindingMark) error {
	var others int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM finding_marks WHERE NOT (client_id = ? AND detector = ? AND domain = ?)`,
		m.ClientID, m.Detector, m.Domain).Scan(&others); err != nil {
		return fmt.Errorf("storage: count finding marks: %w", err)
	}
	if others >= MaxFindingMarks {
		return ErrTooManyFindingMarks
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO finding_marks (id, finding_id, detector, client_id, client_tag, domain, severity,
		                           note, marked_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (client_id, detector, domain) DO UPDATE SET
		       finding_id = excluded.finding_id, client_tag = excluded.client_tag,
		       severity = excluded.severity, note = excluded.note,
		       marked_at = excluded.marked_at, expires_at = excluded.expires_at`,
		m.ID, m.FindingID, m.Detector, m.ClientID, m.ClientTag, m.Domain, m.Severity, m.Note,
		wholeSecond(m.MarkedAt), wholeSecond(m.ExpiresAt)); err != nil {
		return fmt.Errorf("storage: write finding mark: %w", err)
	}
	return nil
}

func wholeSecond(t time.Time) string { return formatTime(t.Truncate(time.Second)) }

// markFor reads the mark with a finding's key.
func markFor(ctx context.Context, tx *sql.Tx, f FindingRow) (FindingMark, error) {
	return scanMark(tx.QueryRowContext(ctx, `SELECT `+markColumns+` FROM finding_marks
		WHERE client_id = ? AND detector = ? AND domain = ?`, f.ClientID, f.Detector, f.Domain))
}

// countExpected counts a proposal on the mark that covers it, and reports whether one does. A
// mark that has expired or was made at a lower severity covers nothing.
func countExpected(ctx context.Context, tx *sql.Tx, r FindingRow, at time.Time) (bool, error) {
	m, err := markFor(ctx, tx, r)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !at.Before(m.ExpiresAt) || severityRank[r.Severity] > severityRank[m.Severity] {
		return false, nil
	}
	last := r.LastSeen
	if m.LastRepeatAt != nil && m.LastRepeatAt.After(last) {
		last = *m.LastRepeatAt
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE finding_marks SET repeats = repeats + 1, last_repeat_at = ? WHERE id = ?`,
		formatTime(last), m.ID); err != nil {
		return false, fmt.Errorf("storage: count expected finding: %w", err)
	}
	return true, nil
}

// ListFindingMarks pages the marks valid at a moment, newest first.
func (s *Store) ListFindingMarks(ctx context.Context, at time.Time, cursor string, limit int) ([]FindingMark, error) {
	q, args := `WHERE expires_at > ?`, []any{wholeSecond(at)}
	if marked, id, ok := splitCursor(cursor); ok {
		q += ` AND (marked_at < ? OR (marked_at = ? AND id < ?))`
		args = append(args, marked, marked, id)
	}
	return s.marks(ctx, q+` ORDER BY marked_at DESC, id DESC LIMIT ?`, append(args, clampLimit(limit))...)
}

// FindingMarkCursor is the listing cursor for a mark.
func FindingMarkCursor(m FindingMark) string { return Cursor(formatTime(m.MarkedAt), m.ID) }

// ExpiredFindingMarks returns the marks that had expired at a moment, a page at most.
func (s *Store) ExpiredFindingMarks(ctx context.Context, at time.Time) ([]FindingMark, error) {
	return s.marks(ctx, `WHERE expires_at <= ? ORDER BY expires_at, id LIMIT ?`, wholeSecond(at), clampLimit(0))
}

func (s *Store) marks(ctx context.Context, where string, args ...any) ([]FindingMark, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+markColumns+` FROM finding_marks `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list finding marks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []FindingMark
	for rows.Next() {
		m, err := scanMark(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// RemoveFindingMark deletes a mark. The next repeat opens a finding again.
func (s *Store) RemoveFindingMark(ctx context.Context, id string) error {
	n, err := s.deleteMark(ctx, `DELETE FROM finding_marks WHERE id = ?`, id)
	if err == nil && n == 0 {
		return ErrNoFindingMark
	}
	return err
}

// DropExpiredFindingMark deletes a mark that had expired at a moment. One that was renewed
// since it was read stays.
func (s *Store) DropExpiredFindingMark(ctx context.Context, id string, at time.Time) error {
	_, err := s.deleteMark(ctx, `DELETE FROM finding_marks WHERE id = ? AND expires_at <= ?`, id, wholeSecond(at))
	return err
}

func (s *Store) deleteMark(ctx context.Context, q string, args ...any) (int64, error) {
	if err := s.checkReady(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, fmt.Errorf("storage: delete finding mark: %w", err)
	}
	return res.RowsAffected()
}

func scanMark(row interface{ Scan(dest ...any) error }) (FindingMark, error) {
	var (
		m               FindingMark
		marked, expires string
		last            sql.NullString
	)
	err := row.Scan(&m.ID, &m.FindingID, &m.Detector, &m.ClientID, &m.ClientTag, &m.Domain,
		&m.Severity, &m.Note, &marked, &expires, &m.Repeats, &last)
	if err != nil {
		return FindingMark{}, fmt.Errorf("storage: scan finding mark: %w", err)
	}
	if m.MarkedAt, err = parseTime(marked); err != nil {
		return FindingMark{}, err
	}
	if m.ExpiresAt, err = parseTime(expires); err != nil {
		return FindingMark{}, err
	}
	if last.Valid {
		t, err := parseTime(last.String)
		if err != nil {
			return FindingMark{}, err
		}
		m.LastRepeatAt = &t
	}
	return m, nil
}
