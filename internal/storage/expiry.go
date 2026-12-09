package storage

// Expiry as storage sees it: which temporary rows have passed their deadline and not been
// notified, and the two durable markers that make the sweep's two acts distinct: the
// announcement goes on the bus once (expired_announced_at), the publication that makes the
// expiry reach the resolver may be retried every tick (expired_notified_at). Nothing here can
// write a policy's lifecycle state — `state` has exactly one writer, SetPolicyState.

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// ExpiredPolicy is one temporary policy that has passed its deadline: what the sweep needs and
// nothing else. It is deliberately not a PolicyRow — the sweep must not be able to read, and
// therefore must not be tempted to write, the lifecycle state.
type ExpiredPolicy struct {
	ID        string
	Name      string
	ExpiresAt time.Time
	// Generation is the generation this policy's enforcement state was last stamped with, 0
	// when no publish or policy test has stamped it. A publish stamps the policies that are
	// active when it runs; a policy test stamps the one it exercised with the probe's
	// generation; the create and approve paths write 0. The field is not the live rule table's
	// generation, and 0 does not mean the policy is unenforced — the rules it contributed can
	// already be applied.
	Generation uint64
	// IncidentID is the incident the temporary policy answered, empty for a policy created
	// without one. policy.expired carries it so the end of an incident block is attributable
	// to the incident that opened it.
	IncidentID string
	// Announced is true once policy.expired has been put on the bus for this row. The row is
	// still returned while it is unpublished: the announcement must not repeat, the publication
	// must.
	Announced bool
}

// ExpiredPolicies lists temporary policies past their deadline that have not been notified yet.
// "Temporary" is structural: a row with expires_at set. The deadline is a read filter here for
// the same reason it is one in ActivePolicies — expiry is not a state transition, and this query
// must not imply otherwise. A row whose announcement is already stamped is still returned: the
// publication is what removes it, and that may take many ticks.
func (s *Store) ExpiredPolicies(ctx context.Context, now time.Time) ([]ExpiredPolicy, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, expires_at, enforcement_generation, incident_id, expired_announced_at FROM policies
		WHERE expires_at IS NOT NULL AND expires_at <= ? AND expired_notified_at IS NULL
		ORDER BY expires_at, id`, formatTime(now))
	if err != nil {
		return nil, fmt.Errorf("storage: expired policies: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ExpiredPolicy
	for rows.Next() {
		var p ExpiredPolicy
		var expires string
		var announced sql.NullString
		if err := rows.Scan(&p.ID, &p.Name, &expires, &p.Generation, &p.IncidentID, &announced); err != nil {
			return nil, fmt.Errorf("storage: expired policies: %w", err)
		}
		if p.ExpiresAt, err = parseTime(expires); err != nil {
			return nil, fmt.Errorf("storage: expired policies: %w", err)
		}
		p.Announced = announced.Valid
		out = append(out, p)
	}
	return out, rows.Err()
}

// MarkExpiredAnnounced records that one policy's expiry has been put on the bus. It is
// conditional on the marker still being NULL, so two sweeps racing over the same row produce
// one announcement and one winner; the loser sees false and emits nothing.
//
// It writes exactly one column, and that column is not `state`. It does not remove the row from
// ExpiredPolicies: the transition is complete only when MarkExpiredNotified succeeds.
func (s *Store) MarkExpiredAnnounced(ctx context.Context, id string, at time.Time) (bool, error) {
	if err := s.checkReady(); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE policies SET expired_announced_at = ?
		WHERE id = ? AND expired_announced_at IS NULL`, formatTime(at), id)
	if err != nil {
		return false, fmt.Errorf("storage: mark expired announced: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: mark expired announced: %w", err)
	}
	return n == 1, nil
}

// MarkExpiredNotified records that one policy's expiry has been published to the data plane. It
// is the marker that removes the row from ExpiredPolicies, and it is conditional on the marker
// still being NULL, so two sweeps racing over the same row produce one marker and one winner;
// the loser sees false and counts nothing.
//
// It writes exactly one column, and that column is not `state`.
func (s *Store) MarkExpiredNotified(ctx context.Context, id string, at time.Time) (bool, error) {
	if err := s.checkReady(); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE policies SET expired_notified_at = ?
		WHERE id = ? AND expired_notified_at IS NULL`, formatTime(at), id)
	if err != nil {
		return false, fmt.Errorf("storage: mark expired notified: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: mark expired notified: %w", err)
	}
	return n == 1, nil
}
