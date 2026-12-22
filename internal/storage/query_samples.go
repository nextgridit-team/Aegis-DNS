package storage

// The preview window's read, split from the query log's paging reads (management.go) because
// it answers a different question. The paging reads answer "the newest recorded queries";
// this one answers "the window's shape" — its groups and how many queries each stands for —
// which is what an impact preview replays.

import (
	"context"
	"fmt"
	"time"
)

// SampleRow is one aggregated group of recorded queries in a window: every query that
// shared this (name, qtype, client) identity. Hits is how many queries the group stands
// for, so a replay of the window counts queries, not groups.
type SampleRow struct {
	Name      string
	QType     uint16
	ClientID  string
	ClientTag string
	Hits      int64
}

// MaxSampleGroups is the ceiling QuerySamples enforces on one call regardless of what the
// caller asks for. It is a guard, not a window bound: it sits far above every caller's
// documented bound so it never binds in practice, and it exists so a limit that has
// overflowed or been derived from a row count cannot turn a windowed read into a
// materialisation of the whole table.
const MaxSampleGroups = 1 << 20

// QuerySamples aggregates recorded queries by (name, qtype, client) since a bound, for a
// preview window. The bound is the caller's and is honoured as given: storage does not
// decide what "recent" means, and the paging clamp that used to sit here capped this read
// at 500 groups, silently understating every impact number built on it. A zero or negative
// limit reads as 50, the same floor the paging reads use; MaxSampleGroups is the one
// ceiling storage adds of its own.
//
// Truncated is true when the window held more groups than the limit returned, so the
// caller's counts are lower bounds and it must say so. The groups kept are the largest by
// query count: a truncated window still carries the traffic that matters most to an impact
// estimate.
func (s *Store) QuerySamples(ctx context.Context, since time.Time, limit int) ([]SampleRow, bool, error) {
	if err := s.checkReady(); err != nil {
		return nil, false, err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > MaxSampleGroups {
		limit = MaxSampleGroups
	}
	// One row beyond the bound is the truncation probe: it costs nothing when the window
	// fits and is the only honest way to say that it did not.
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, qtype, client_id, client_tag, COUNT(*) AS hits
		FROM query_log WHERE at >= ?
		GROUP BY name, qtype, client_id, client_tag
		ORDER BY hits DESC LIMIT ?`, formatTime(since), limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("storage: query samples: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]SampleRow, 0, min(limit, 1024))
	for rows.Next() {
		var r SampleRow
		if err := rows.Scan(&r.Name, &r.QType, &r.ClientID, &r.ClientTag, &r.Hits); err != nil {
			return nil, false, fmt.Errorf("storage: query samples: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("storage: query samples: %w", err)
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}
