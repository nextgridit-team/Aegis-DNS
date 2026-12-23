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

// FindingPassResult is what one committed pass changed: the findings it opened, the live
// findings it merged repeats into, and the findings the quiet interval closed. It is the
// pass's own report of its transaction — what a caller announces on the event bus — and a
// pass that changed nothing reports empty slices, not the same findings again. A pass whose
// rows were already behind the stored position was committed before and reports nothing:
// its findings were announced by the commit that first made them.
type FindingPassResult struct {
	Opened  []FindingRow
	Updated []FindingUpdate
	Closed  []string
}

// FindingUpdate is one merged repeat, as the pass reports it: which live finding grew, how
// many occurrences it now carries, the severity that stands after the merge and the newest
// behaviour it spans. These are the fields a finding.updated event carries, and no others:
// the finding's own row keeps everything the merge kept.
type FindingUpdate struct {
	ID          string
	Occurrences int
	Severity    string
	LastSeen    time.Time
}

// CommitFindingPass stores one pass. A pass whose rows are already behind the stored position
// was committed before, by a commit whose answer was lost, and changes nothing.
func (s *Store) CommitFindingPass(ctx context.Context, p FindingPass) (FindingPassResult, error) {
	if err := s.checkReady(); err != nil {
		return FindingPassResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return FindingPassResult{}, fmt.Errorf("storage: commit finding pass: %w", err)
	}
	defer rollbackTx(tx)
	if p.Cursor > 0 {
		done, err := detectionCursor(ctx, tx)
		if err != nil {
			return FindingPassResult{}, err
		}
		if done >= p.Cursor {
			return FindingPassResult{}, nil
		}
	}
	res, err := applyFindingPass(ctx, tx, p)
	if err != nil {
		return FindingPassResult{}, err
	}
	if p.Cursor > 0 {
		if err := advanceDetectionCursor(ctx, tx, p.Cursor, p.At); err != nil {
			return FindingPassResult{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return FindingPassResult{}, fmt.Errorf("storage: commit finding pass: %w", err)
	}
	return res, nil
}

func applyFindingPass(ctx context.Context, tx *sql.Tx, p FindingPass) (FindingPassResult, error) {
	var res FindingPassResult
	closed, err := closeQuietFindings(ctx, tx, p.QuietBefore, p.At)
	if err != nil {
		return FindingPassResult{}, err
	}
	res.Closed = closed
	for _, r := range p.Raised {
		opened, updated, err := mergeFinding(ctx, tx, r, p.At)
		if err != nil {
			return FindingPassResult{}, err
		}
		if opened.ID != "" {
			res.Opened = append(res.Opened, opened)
			continue
		}
		if updated.ID != "" {
			res.Updated = append(res.Updated, updated)
		}
	}
	if err := writeMemory(ctx, tx, p.Memory); err != nil {
		return FindingPassResult{}, err
	}
	return res, nil
}

// closeQuietFindings ends the live findings whose behaviour was last seen before a moment,
// and names the ids it ended. The ids are read and then closed in the same transaction the
// pass holds, so a caller that announces them names exactly the findings this pass ended.
func closeQuietFindings(ctx context.Context, tx *sql.Tx, before, at time.Time) ([]string, error) {
	if before.IsZero() {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT id FROM findings
		WHERE status IN ('open', 'acknowledged') AND last_seen < ?`, formatTime(before))
	if err != nil {
		return nil, fmt.Errorf("storage: close quiet findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("storage: close quiet findings: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: close quiet findings: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE findings SET status = 'closed', closed_at = ?, close_reason = ?
		WHERE id IN (SELECT id FROM findings
		WHERE status IN ('open', 'acknowledged') AND last_seen < ?)`,
		formatTime(at), CloseReasonQuiet, formatTime(before)); err != nil {
		return nil, fmt.Errorf("storage: close quiet findings: %w", err)
	}
	return ids, nil
}

// mergeFinding folds one proposal into the live finding with its key, or opens it. The
// return names what the store did: the row it opened, or the update that landed on the
// live finding — exactly the report a pass's announcement carries. With no live finding, a
// proposal an operator marked as expected is counted on the mark instead, and neither an
// open nor an update is reported.
//
// The time span grows and the severity never falls, so an operator who arrives late still sees
// how bad it got. The evidence is the latest, and so is everything that describes it:
// confidence, coverage, window, detector version and client tag. An acknowledged finding stays
// acknowledged.
func mergeFinding(ctx context.Context, tx *sql.Tx, r FindingRow, at time.Time) (opened FindingRow, updated FindingUpdate, err error) {
	live, err := liveFinding(ctx, tx, r)
	if errors.Is(err, sql.ErrNoRows) {
		return openFinding(ctx, tx, r, at)
	}
	if err != nil {
		return FindingRow{}, FindingUpdate{}, err
	}
	return foldIntoLive(ctx, tx, live, r)
}

// openFinding opens the first finding for its key — unless an operator's expected mark covers
// the proposal, in which case it is counted on the mark and nothing is reported.
func openFinding(ctx context.Context, tx *sql.Tx, r FindingRow, at time.Time) (FindingRow, FindingUpdate, error) {
	expected, err := countExpected(ctx, tx, r, at)
	if err != nil {
		return FindingRow{}, FindingUpdate{}, err
	}
	if expected {
		return FindingRow{}, FindingUpdate{}, nil
	}
	r.Occurrences, r.Status, r.OpenedAt, r.ClosedAt, r.CloseReason = 1, FindingOpen, at, nil, ""
	if err := insertFinding(ctx, tx, r); err != nil {
		return FindingRow{}, FindingUpdate{}, err
	}
	return r, FindingUpdate{}, nil
}

// foldIntoLive merges the proposal into the live finding and reports the update that landed.
func foldIntoLive(ctx context.Context, tx *sql.Tx, live, r FindingRow) (FindingRow, FindingUpdate, error) {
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
		return FindingRow{}, FindingUpdate{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE findings SET detector_version = ?, client_tag = ?, window_seconds = ?,
		       first_seen = ?, last_seen = ?, occurrences = occurrences + 1, severity = ?,
		       confidence = ?, evidence = ?, coverage = ?
		WHERE id = ?`,
		r.DetectorVersion, r.ClientTag, r.WindowSeconds, formatTime(r.FirstSeen),
		formatTime(r.LastSeen), r.Severity, r.Confidence, evidence, r.Coverage, live.ID); err != nil {
		return FindingRow{}, FindingUpdate{}, fmt.Errorf("storage: merge finding: %w", err)
	}
	return FindingRow{}, FindingUpdate{
		ID:          live.ID,
		Occurrences: live.Occurrences + 1,
		Severity:    r.Severity,
		LastSeen:    r.LastSeen,
	}, nil
}

var severityRank = map[string]int{"low": 1, "medium": 2, "high": 3}

// liveFinding reads what a merge needs of the live finding with r's key, including how many
// occurrences it already carries: the update the pass reports is the count after the merge,
// and the row only holds the count before it.
func liveFinding(ctx context.Context, tx *sql.Tx, r FindingRow) (FindingRow, error) {
	var live FindingRow
	var first, last string
	err := tx.QueryRowContext(ctx, `
		SELECT id, first_seen, last_seen, severity, occurrences FROM findings
		WHERE client_id = ? AND detector = ? AND domain = ? AND status IN ('open', 'acknowledged')
		ORDER BY last_seen DESC LIMIT 1`, r.ClientID, r.Detector, r.Domain).
		Scan(&live.ID, &first, &last, &live.Severity, &live.Occurrences)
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
