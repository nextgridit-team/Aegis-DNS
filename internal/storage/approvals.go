package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Approval states.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalRejected = "rejected"
	ApprovalExpired  = "expired"
)

// ApprovalRow is one pending or decided human decision on a mutating request.
type ApprovalRow struct {
	ID               string
	Action           string
	ObjectType       string
	ObjectID         string
	RequestedBy      string
	RequestedByToken string
	RequestedAt      time.Time
	ExpiresAt        time.Time
	State            string
	DecidedBy        string
	DecidedAt        *time.Time
	Reason           string
}

// ErrNoSuchApproval is returned when an id names no approval.
var ErrNoSuchApproval = errors.New("storage: no such approval")

// CreateApproval inserts a pending approval.
func (s *Store) CreateApproval(ctx context.Context, a ApprovalRow) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	if a.ID == "" || a.Action == "" || a.ObjectID == "" || a.RequestedBy == "" || a.State == "" {
		return errors.New("storage: approval id, action, object, requester and state are required")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO approvals (id, action, object_type, object_id, requested_by, requested_by_token,
		                       requested_at, expires_at, state, decided_by, decided_at, reason)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, '')`,
		a.ID, a.Action, a.ObjectType, a.ObjectID, a.RequestedBy, a.RequestedByToken,
		formatTime(a.RequestedAt), formatTime(a.ExpiresAt), a.State)
	if err != nil {
		return fmt.Errorf("storage: create approval: %w", err)
	}
	return nil
}

const approvalSelect = `SELECT id, action, object_type, object_id, requested_by, requested_by_token,
	requested_at, expires_at, state, COALESCE(decided_by, ''), decided_at, COALESCE(reason, '')
	FROM approvals`

func scanApproval(row interface{ Scan(...any) error }) (ApprovalRow, error) {
	var a ApprovalRow
	var reqAt, expAt string
	var decidedAt sql.NullString
	if err := row.Scan(&a.ID, &a.Action, &a.ObjectType, &a.ObjectID, &a.RequestedBy,
		&a.RequestedByToken, &reqAt, &expAt, &a.State, &a.DecidedBy, &decidedAt, &a.Reason); err != nil {
		return ApprovalRow{}, err
	}
	a.RequestedAt, _ = parseTime(reqAt)
	a.ExpiresAt, _ = parseTime(expAt)
	if decidedAt.Valid {
		t, _ := parseTime(decidedAt.String)
		a.DecidedAt = &t
	}
	return a, nil
}

// GetApproval reads one approval.
func (s *Store) GetApproval(ctx context.Context, id string) (ApprovalRow, error) {
	if err := s.checkReady(); err != nil {
		return ApprovalRow{}, err
	}
	a, err := scanApproval(s.db.QueryRowContext(ctx, approvalSelect+` WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ApprovalRow{}, ErrNoSuchApproval
	}
	if err != nil {
		return ApprovalRow{}, fmt.Errorf("storage: read approval: %w", err)
	}
	return a, nil
}

// ListApprovals pages approvals, newest first, optionally filtered by state.
func (s *Store) ListApprovals(ctx context.Context, state, cursor string, limit int) ([]ApprovalRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	q := approvalSelect + ` WHERE 1 = 1`
	args := []any{}
	if state != "" {
		q += ` AND state = ?`
		args = append(args, state)
	}
	if cursor != "" {
		q += ` AND id < ?`
		args = append(args, cursor)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list approvals: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ApprovalRow
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: list approvals: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DecideApproval atomically moves a pending approval to a decided state. It reports whether
// this call was the one that decided it, so two racing admins cannot both activate.
func (s *Store) DecideApproval(ctx context.Context, id, state, decidedBy string, decidedAt time.Time, reason string) (bool, error) {
	if err := s.checkReady(); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE approvals SET state = ?, decided_by = ?, decided_at = ?, reason = ?
		WHERE id = ? AND state = ?`,
		state, decidedBy, formatTime(decidedAt), reason, id, ApprovalPending)
	if err != nil {
		return false, fmt.Errorf("storage: decide approval: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: decide approval: %w", err)
	}
	return n == 1, nil
}

// ExpireApprovals marks pending approvals past their deadline as expired and returns their ids,
// so the service can close the policies they guard. Expiry is lazy: it runs on read, and no
// background timer is required.
func (s *Store) ExpireApprovals(ctx context.Context, now time.Time) ([]string, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM approvals WHERE state = ? AND expires_at <= ?`,
		ApprovalPending, formatTime(now))
	if err != nil {
		return nil, fmt.Errorf("storage: expire approvals: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("storage: expire approvals: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("storage: expire approvals: %w", err)
	}
	_ = rows.Close()
	for _, id := range ids {
		if _, err := s.db.ExecContext(ctx, `UPDATE approvals SET state = ? WHERE id = ? AND state = ?`,
			ApprovalExpired, id, ApprovalPending); err != nil {
			return nil, fmt.Errorf("storage: expire approval %s: %w", id, err)
		}
	}
	return ids, nil
}

// SetPolicyState changes only a policy's lifecycle state, without minting a version. Activation
// and rejection are transitions on the row the approval guards, not new authored content.
func (s *Store) SetPolicyState(ctx context.Context, id, state string) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE policies SET state = ?, updated_at = ? WHERE id = ?`,
		state, formatTime(s.nowUTC()), id)
	if err != nil {
		return fmt.Errorf("storage: set policy state: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("storage: set policy state: %w", err)
	}
	if n != 1 {
		return ErrNoSuchPolicy
	}
	return nil
}
