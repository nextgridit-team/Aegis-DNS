package storage

// The write a detection pass makes: its findings, the findings that went quiet, and its read
// position, in one transaction. Either all of it lands or none does, so a pass that fails reads
// the same rows again and neither loses nor doubles a finding.
//
// A finding is keyed by detector, client and domain, and at most one per key is live. The
// passes run one after another and the store serialises its writers, which is what keeps that
// true without a constraint in the schema.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// FindingPass is what one detection pass commits.
type FindingPass struct {
	// Cursor is the newest query-log row the pass read. Zero is a pass that read nothing,
	// which leaves the position alone.
	Cursor int64
	// At is when the pass ran: the opening and closing time of the findings it changes.
	At time.Time
	// Raised are the findings the pass proposes, one per key, each with an id of its own. The
	// id is used only when no live finding has the key.
	Raised []FindingRow
	// QuietBefore closes live findings last seen before it, ahead of the merge, so behaviour
	// that resumes after a pause opens a new finding. A zero time closes nothing.
	QuietBefore time.Time
	// Memory is what detectors learned in the pass and need again after a restart.
	Memory []MemoryRow
}

// CommitFindingPass stores one pass. A pass whose rows are already behind the stored position
// was committed before, by a commit whose answer was lost, and changes nothing.
func (s *Store) CommitFindingPass(ctx context.Context, p FindingPass) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: commit finding pass: %w", err)
	}
	defer rollbackTx(tx)
	if p.Cursor > 0 {
		done, err := detectionCursor(ctx, tx)
		if err != nil {
			return err
		}
		if done >= p.Cursor {
			return nil
		}
	}
	if err := applyFindingPass(ctx, tx, p); err != nil {
		return err
	}
	if p.Cursor > 0 {
		if err := advanceDetectionCursor(ctx, tx, p.Cursor, p.At); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: commit finding pass: %w", err)
	}
	return nil
}

func applyFindingPass(ctx context.Context, tx *sql.Tx, p FindingPass) error {
	if err := closeQuietFindings(ctx, tx, p.QuietBefore, p.At); err != nil {
		return err
	}
	for _, r := range p.Raised {
		if err := mergeFinding(ctx, tx, r, p.At); err != nil {
			return err
		}
	}
	return writeMemory(ctx, tx, p.Memory)
}

// closeQuietFindings ends the live findings whose behaviour was last seen before a moment.
func closeQuietFindings(ctx context.Context, tx *sql.Tx, before, at time.Time) error {
	if before.IsZero() {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE findings SET status = 'closed', closed_at = ?, close_reason = ?
		WHERE status IN ('open', 'acknowledged') AND last_seen < ?`,
		formatTime(at), CloseReasonQuiet, formatTime(before)); err != nil {
		return fmt.Errorf("storage: close quiet findings: %w", err)
	}
	return nil
}

// mergeFinding folds one proposal into the live finding with its key, or opens it. With no live
// finding, a proposal an operator marked as expected is counted on the mark instead.
//
// The time span grows and the severity never falls, so an operator who arrives late still sees
// how bad it got. The evidence is the latest, and so is everything that describes it:
// confidence, coverage, window, detector version and client tag. An acknowledged finding stays
// acknowledged.
func mergeFinding(ctx context.Context, tx *sql.Tx, r FindingRow, at time.Time) error {
	live, err := liveFinding(ctx, tx, r)
	if errors.Is(err, sql.ErrNoRows) {
		if expected, err := countExpected(ctx, tx, r, at); err != nil || expected {
			return err
		}
		r.Occurrences, r.Status, r.OpenedAt, r.ClosedAt, r.CloseReason = 1, FindingOpen, at, nil, ""
		return insertFinding(ctx, tx, r)
	}
	if err != nil {
		return err
	}
	if live.FirstSeen.Before(r.FirstSeen) {
		r.FirstSeen = live.FirstSeen
	}
	if live.LastSeen.After(r.LastSeen) {
		r.LastSeen = live.LastSeen
	}
	if severityRank[live.Severity] > severityRank[r.Severity] {
		r.Severity = live.Severity
	}
	evidence, err := encodeEvidence(r.Evidence)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE findings SET detector_version = ?, client_tag = ?, window_seconds = ?,
		       first_seen = ?, last_seen = ?, occurrences = occurrences + 1, severity = ?,
		       confidence = ?, evidence = ?, coverage = ?
		WHERE id = ?`,
		r.DetectorVersion, r.ClientTag, r.WindowSeconds, formatTime(r.FirstSeen),
		formatTime(r.LastSeen), r.Severity, r.Confidence, evidence, r.Coverage, live.ID); err != nil {
		return fmt.Errorf("storage: merge finding: %w", err)
	}
	return nil
}

var severityRank = map[string]int{"low": 1, "medium": 2, "high": 3}

// liveFinding reads what a merge needs of the live finding with r's key.
func liveFinding(ctx context.Context, tx *sql.Tx, r FindingRow) (FindingRow, error) {
	var live FindingRow
	var first, last string
	err := tx.QueryRowContext(ctx, `
		SELECT id, first_seen, last_seen, severity FROM findings
		WHERE client_id = ? AND detector = ? AND domain = ? AND status IN ('open', 'acknowledged')
		ORDER BY last_seen DESC LIMIT 1`, r.ClientID, r.Detector, r.Domain).
		Scan(&live.ID, &first, &last, &live.Severity)
	if err != nil {
		return FindingRow{}, fmt.Errorf("storage: live finding: %w", err)
	}
	if live.FirstSeen, err = parseTime(first); err != nil {
		return FindingRow{}, err
	}
	live.LastSeen, err = parseTime(last)
	return live, err
}

// encodeEvidence renders the evidence column. No evidence is an empty array, never null.
func encodeEvidence(e []FindingEvidence) (string, error) {
	if len(e) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("storage: finding evidence: %w", err)
	}
	return string(b), nil
}
