package storage

// Findings as storage sees them: the rows a detection pass merges and an operator triages.
// The file holds the reads the route table names, the status change the lifecycle allows,
// and the write of one new finding. What a detection pass writes, the merge into a live
// finding and the close of a quiet one, is in findings_pass.go.
//
// Two rules from docs/design/detection.md shape the reads:
//
//   - A closed finding is immutable history. The status change refuses it here as well as in
//     the service layer, so no second caller path can reopen what the design says is a
//     record, not a state.
//   - evidence_rows_retained is computed at read time from the oldest query-log row, because
//     it is a fact about the query log when the finding is read, not a stamp a later prune
//     could silently outdate. A finding whose window precedes the oldest retained row says
//     so, and the measured values it keeps are still the values it measured.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Coverage values. Partial is a finding measured over a period in which records were dropped,
// so its numbers are lower bounds.
const (
	CoverageComplete = "complete"
	CoveragePartial  = "partial"
)

// Finding statuses. Open is the state a finding is born in; acknowledged is an operator's
// "seen"; closed is terminal, and only a quiet interval or an operator reaches it.
const (
	FindingOpen         = "open"
	FindingAcknowledged = "acknowledged"
	FindingClosed       = "closed"
)

// Close reasons. Quiet is the interval closing a finding whose behaviour stopped; operator
// is the triage route. Empty is a finding that has not closed.
const (
	CloseReasonQuiet    = "quiet"
	CloseReasonOperator = "operator"
)

// ErrNoFinding is returned when the id names no finding.
var ErrNoFinding = errors.New("storage: no such finding")

// ErrFindingClosed is returned when a status change names a finding that is already closed.
// A closed finding is immutable history: reopening is not an operation.
var ErrFindingClosed = errors.New("storage: the finding is closed and cannot change status")

// FindingEvidence is one measured value with the threshold it crossed. The detector names
// the metric; the value and threshold are numbers the detector measured, and the comparator
// is how the value crossed. A finding with no evidence entries carries an empty array, never
// a missing field.
type FindingEvidence struct {
	Metric     string  `json:"metric"`
	Value      float64 `json:"value"`
	Threshold  float64 `json:"threshold"`
	Comparator string  `json:"comparator"`
	// Examples quotes at most a few of the values measured, for a measurement a number alone
	// does not let an operator judge. They are parts of query names: outside data.
	Examples []string `json:"examples,omitempty"`
}

// FindingRow is one finding as the store holds it. Evidence is the JSON array the row
// carries, decoded; EvidenceRowsRetained is computed at read time (see the file comment) and
// ignored on write.
type FindingRow struct {
	ID                   string            `json:"id"`
	Detector             string            `json:"detector"`
	DetectorVersion      string            `json:"detector_version"`
	ClientID             string            `json:"client_id"`
	ClientTag            string            `json:"client_tag"`
	Domain               string            `json:"domain"`
	WindowSeconds        int               `json:"window_seconds"`
	FirstSeen            time.Time         `json:"first_seen"`
	LastSeen             time.Time         `json:"last_seen"`
	Occurrences          int               `json:"occurrences"`
	Severity             string            `json:"severity"`
	Confidence           string            `json:"confidence"`
	Status               string            `json:"status"`
	Evidence             []FindingEvidence `json:"evidence"`
	Coverage             string            `json:"coverage"`
	EvidenceRowsRetained bool              `json:"evidence_rows_retained"`
	OpenedAt             time.Time         `json:"opened_at"`
	ClosedAt             *time.Time        `json:"closed_at,omitempty"`
	CloseReason          string            `json:"close_reason,omitempty"`
}

// FindingFilter narrows a findings listing. Empty fields filter nothing; Since and Until
// bound the behaviour window by last_seen, because a listing is triage over what is
// happening now, not over when a finding was first opened. Cursor is the keyset cursor of
// the previous page.
type FindingFilter struct {
	Detector string
	ClientID string
	Status   string
	Domain   string
	Severity string
	Since    time.Time
	Until    time.Time
	Cursor   string
	Limit    int
}

// FindingCursor is the listing cursor for a row: its keyset position, so the page after it
// starts below without skipping or repeating. The format lives beside the row it encodes so
// the two cannot drift.
func FindingCursor(r FindingRow) string { return Cursor(formatTime(r.LastSeen), r.ID) }

// findingColumns is the read list every findings query shares. The last expression computes
// evidence_rows_retained: the query log still holds rows in the finding's window when the
// finding's last observation is at or after the oldest row the log kept. An empty log has no
// rows in any window, which reads as not retained.
const findingColumns = `id, detector, detector_version, client_id, client_tag, domain,
       window_seconds, first_seen, last_seen, occurrences, severity, confidence, status,
       evidence, coverage,
       CASE WHEN (SELECT MIN(at) FROM query_log) IS NOT NULL
                 AND last_seen >= (SELECT MIN(at) FROM query_log)
            THEN 1 ELSE 0 END,
       opened_at, closed_at, close_reason`

// ListFindings pages findings newest behaviour first: (last_seen DESC, id DESC). The cursor
// is the last row of the previous page in the same two columns, so a page boundary is stable
// while a pass merges repeats. Filters are conjuncts in the same statement.
func (s *Store) ListFindings(ctx context.Context, f FindingFilter) ([]FindingRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	limit := clampLimit(f.Limit)
	q, args := findingQuery(f, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []FindingRow
	for rows.Next() {
		r, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// findingQuery builds the listing statement: the columns, the filters the request named, the
// keyset order and the page bound. Every fragment of the statement is a literal; only the
// arguments vary, so the store never interpolates a caller's string into the SQL.
func findingQuery(f FindingFilter, limit int) (string, []any) {
	var b strings.Builder
	b.WriteString(`SELECT ` + findingColumns + ` FROM findings WHERE 1=1`)
	args := []any{}
	if f.Detector != "" {
		b.WriteString(` AND detector = ?`)
		args = append(args, f.Detector)
	}
	if f.ClientID != "" {
		b.WriteString(` AND client_id = ?`)
		args = append(args, f.ClientID)
	}
	if f.Status != "" {
		b.WriteString(` AND status = ?`)
		args = append(args, f.Status)
	}
	if f.Domain != "" {
		b.WriteString(` AND domain = ?`)
		args = append(args, f.Domain)
	}
	if f.Severity != "" {
		b.WriteString(` AND severity = ?`)
		args = append(args, f.Severity)
	}
	if !f.Since.IsZero() {
		b.WriteString(` AND last_seen >= ?`)
		args = append(args, formatTime(f.Since))
	}
	if !f.Until.IsZero() {
		b.WriteString(` AND last_seen < ?`)
		args = append(args, formatTime(f.Until))
	}
	if at, id, ok := splitCursor(f.Cursor); ok {
		b.WriteString(` AND (last_seen < ? OR (last_seen = ? AND id < ?))`)
		args = append(args, at, at, id)
	}
	b.WriteString(` ORDER BY last_seen DESC, id DESC LIMIT ?`)
	args = append(args, limit)
	return b.String(), args
}

// GetFinding returns one finding by id.
func (s *Store) GetFinding(ctx context.Context, id string) (FindingRow, error) {
	if err := s.checkReady(); err != nil {
		return FindingRow{}, err
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+findingColumns+` FROM findings WHERE id = ?`, id)
	r, err := scanFinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return FindingRow{}, ErrNoFinding
	}
	return r, err
}

// SetFindingStatus moves a finding to acknowledged or closed. The target status is the
// caller's; the store refuses what the lifecycle refuses: a closed finding changes nothing.
// Closing stamps closed_at and the operator close reason; acknowledging stamps nothing,
// because the transition's record is the audit entry, not a column.
//
// The row is read back inside the same call, so the answer is the row as it stands after the
// change rather than the caller's guess at it.
func (s *Store) SetFindingStatus(ctx context.Context, id, status string, at time.Time) (FindingRow, error) {
	if err := s.checkReady(); err != nil {
		return FindingRow{}, err
	}
	q, args, err := findingStatusUpdate(id, status, at)
	if err != nil {
		return FindingRow{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return FindingRow{}, fmt.Errorf("storage: set finding status: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return FindingRow{}, fmt.Errorf("storage: set finding status: %w", err)
	}
	if n == 0 {
		// Either the id names nothing, or it names a finding the lifecycle has finished.
		return FindingRow{}, s.whyStatusUntouched(ctx, id)
	}
	return s.GetFinding(ctx, id)
}

// findingStatusUpdate is the statement that moves a finding to its next lifecycle state. The
// WHERE clause excludes closed findings because a closed finding is history: the update
// touches nothing, and the caller is told which refusal applies.
func findingStatusUpdate(id, status string, at time.Time) (string, []any, error) {
	switch status {
	case FindingClosed:
		return `UPDATE findings SET status = 'closed', closed_at = ?, close_reason = ?
			     WHERE id = ? AND status <> 'closed'`,
			[]any{formatTime(at), CloseReasonOperator, id}, nil
	case FindingAcknowledged:
		return `UPDATE findings SET status = 'acknowledged' WHERE id = ? AND status <> 'closed'`,
			[]any{id}, nil
	default:
		return "", nil, fmt.Errorf("storage: set finding status: %q is not a status a finding may be set to", status)
	}
}

// whyStatusUntouched names the refusal behind an update that changed no row: a missing id or
// a finding the lifecycle has already finished.
func (s *Store) whyStatusUntouched(ctx context.Context, id string) error {
	if _, err := s.GetFinding(ctx, id); errors.Is(err, ErrNoFinding) {
		return ErrNoFinding
	} else if err != nil {
		return err
	}
	return ErrFindingClosed
}

// CreateFinding stores a finding as a pass opened it. The id, the detector's identity and the
// lifecycle's open state are the caller's; the store adds nothing, because a finding is a
// detector's statement and the store is where it is kept, not where it is judged. A
// duplicate id is refused by the primary key.
func (s *Store) CreateFinding(ctx context.Context, r FindingRow) (FindingRow, error) {
	if err := s.checkReady(); err != nil {
		return FindingRow{}, err
	}
	if err := insertFinding(ctx, s.db, r); err != nil {
		return FindingRow{}, err
	}
	return s.GetFinding(ctx, r.ID)
}

func insertFinding(ctx context.Context, db execer, r FindingRow) error {
	evidence, err := encodeEvidence(r.Evidence)
	if err != nil {
		return err
	}
	var closedAt any
	if r.ClosedAt != nil {
		closedAt = formatTime(*r.ClosedAt)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO findings (id, detector, detector_version, client_id, client_tag, domain,
		                      window_seconds, first_seen, last_seen, occurrences, severity,
		                      confidence, status, evidence, coverage, opened_at, closed_at,
		                      close_reason)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.Detector, r.DetectorVersion, r.ClientID, r.ClientTag, r.Domain,
		r.WindowSeconds, formatTime(r.FirstSeen), formatTime(r.LastSeen), r.Occurrences,
		r.Severity, r.Confidence, r.Status, evidence, r.Coverage, formatTime(r.OpenedAt),
		closedAt, r.CloseReason); err != nil {
		return fmt.Errorf("storage: create finding: %w", err)
	}
	return nil
}

// scanFinding decodes one row. It takes the QueryRow subset so single-row reads and listing
// scans share it.
func scanFinding(row interface{ Scan(dest ...any) error }) (FindingRow, error) {
	var (
		r         FindingRow
		firstSeen string
		lastSeen  string
		evidence  string
		retained  int
		openedAt  string
		closedAt  sql.NullString
	)
	err := row.Scan(&r.ID, &r.Detector, &r.DetectorVersion, &r.ClientID, &r.ClientTag,
		&r.Domain, &r.WindowSeconds, &firstSeen, &lastSeen, &r.Occurrences, &r.Severity,
		&r.Confidence, &r.Status, &evidence, &r.Coverage, &retained, &openedAt, &closedAt,
		&r.CloseReason)
	if err != nil {
		return FindingRow{}, fmt.Errorf("storage: scan finding: %w", err)
	}
	if r.FirstSeen, err = parseTime(firstSeen); err != nil {
		return FindingRow{}, fmt.Errorf("storage: scan finding: %w", err)
	}
	if r.LastSeen, err = parseTime(lastSeen); err != nil {
		return FindingRow{}, fmt.Errorf("storage: scan finding: %w", err)
	}
	if r.OpenedAt, err = parseTime(openedAt); err != nil {
		return FindingRow{}, fmt.Errorf("storage: scan finding: %w", err)
	}
	if closedAt.Valid {
		t, err := parseTime(closedAt.String)
		if err != nil {
			return FindingRow{}, fmt.Errorf("storage: scan finding: %w", err)
		}
		r.ClosedAt = &t
	}
	r.EvidenceRowsRetained = retained == 1
	r.Evidence = []FindingEvidence{}
	if evidence != "" {
		if err := json.Unmarshal([]byte(evidence), &r.Evidence); err != nil {
			return FindingRow{}, fmt.Errorf("storage: scan finding: evidence: %w", err)
		}
	}
	return r, nil
}
