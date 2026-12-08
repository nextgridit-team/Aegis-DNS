package app

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// QueryService reads the recorded query log — the evidence a policy preview reasons over.
type QueryService interface {
	// ListQueries [read] [scope: read] pages recorded queries newest-first.
	ListQueries(ctx context.Context, f QueryFilter) (QueryPage, error)
	// GetQuery [read] [scope: read] returns one recorded query.
	GetQuery(ctx context.Context, id int64) (QueryEntry, error)
	// Stats [read] [scope: read] aggregates counts over a window (contract 1.0.63): how
	// much traffic, how much was blocked, which names carried it, and how much telemetry
	// the ingest path shed. The aggregation lives here and nowhere else, so REST and MCP
	// read the same numbers by construction.
	Stats(ctx context.Context, f StatsFilter) (Stats, error)
}

// QueryFilter narrows a query-log read.
type QueryFilter struct {
	Since    time.Time `json:"since,omitempty"`
	Until    time.Time `json:"until,omitempty"`
	ClientID string    `json:"client_id,omitempty"`
	Name     string    `json:"name,omitempty"`
	Action   string    `json:"action,omitempty"`
	Rcode    *int      `json:"rcode,omitempty"`
	Cursor   string    `json:"cursor,omitempty"`
	Limit    int       `json:"limit,omitempty"`
}

// StatsFilter bounds an aggregation window. Window is the shorthand an agent uses when it has
// no explicit bounds: it defaults to 15 minutes and is clamped to [1m, 24h]. From/To win when
// both are set. The answer always states the window it used, so the numbers are interpretable.
type StatsFilter struct {
	From     time.Time     `json:"from,omitempty"`
	To       time.Time     `json:"to,omitempty"`
	ClientID string        `json:"client_id,omitempty"`
	Window   time.Duration `json:"window,omitempty"`
}

// NameCount is one name and how often the window saw it (1.0.63).
type NameCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// Stats is the aggregate summary (1.0.63: additive). TopBlocked is capped at StatsTopNames
// and ordered count descending then name ascending, so two runs over the same rows agree.
type Stats struct {
	Total         int64       `json:"total"`
	Blocked       int64       `json:"blocked"`
	CacheHitPct   float64     `json:"cache_hit_pct"`
	Dropped       int64       `json:"dropped"`
	WindowSeconds int         `json:"window_seconds"`
	TopBlocked    []NameCount `json:"top_blocked"`
	// VerifyAnswered, VerifyFailed and VerifyDropped are the policy-probe channel's counters,
	// reported beside Dropped because they answer the same kind of question about a different
	// handoff. VerifyAnswered counts probes that produced an observation; VerifyFailed counts
	// probes that produced none (no resolver, no answer in time, a refusal, a deadline that passed
	// before the engine answered); VerifyDropped counts answers that arrived and could not be used
	// (a stale id, a record this build cannot read). Answered and Failed are exclusive, and
	// VerifyDropped is exclusive with Failed too - a probe whose answers arrived is filed as having
	// had one - so it moves beside Answered and never beside VerifyFailed. All three come from the
	// probe client rather than from the resolver, so
	// they are this process's view of the channel, not the resolver's own counters. Without them
	// "no policy was ever probed" and "no policy could be probed" are the same visible state — a
	// policy that never becomes verified — and an operator has no way to tell which one.
	VerifyAnswered int64 `json:"verify_answered"`
	VerifyFailed   int64 `json:"verify_failed"`
	VerifyDropped  int64 `json:"verify_dropped"`
}

// The window Stats honours. Stated as constants because a default an agent cannot read is a
// default it will guess at.
const (
	// DefaultStatsWindow is the window when the caller names none.
	DefaultStatsWindow = 15 * time.Minute
	// MinStatsWindow and MaxStatsWindow clamp whatever the caller asks for. MaxStatsWindow
	// binds the explicit From/To path too, not only the Window shorthand: a span wider than
	// 24h is served as its last 24h (since = until-24h), because the aggregate scans
	// query_log. Documented on the wire (stats from/to) and in the contract, since a caller
	// who gets 24h of rows for a 7-day request has to be able to read that from something
	// other than the answer.
	MinStatsWindow = time.Minute
	MaxStatsWindow = 24 * time.Hour
	// StatsTopNames caps TopBlocked.
	StatsTopNames = 10
)

// QueryEntry is one recorded query as the API renders it.
type QueryEntry struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	ClientID   string    `json:"client_id"`
	ClientTag  string    `json:"client_tag,omitempty"`
	Name       string    `json:"name"`
	QType      uint16    `json:"qtype"`
	Rcode      int       `json:"rcode"`
	Action     string    `json:"action,omitempty"`
	RuleID     string    `json:"rule_id,omitempty"`
	Generation uint64    `json:"generation,omitempty"`
	Upstream   string    `json:"upstream,omitempty"`
	ElapsedUS  int64     `json:"elapsed_us"`
}

// QueryPage is one page of the query log.
type QueryPage struct {
	Queries []QueryEntry `json:"queries"`
	Next    string       `json:"next,omitempty"`
}

type queryService struct{ base }

func (s *queryService) ListQueries(ctx context.Context, f QueryFilter) (QueryPage, error) {
	if _, err := s.authorize(ctx, op{action: "query.list", objectType: "query", need: ScopeRead}); err != nil {
		return QueryPage{}, err
	}
	limit := s.limit(f.Limit)
	rows, err := s.deps.Queries.ListQueries(ctx, f.Cursor, limit*4+1)
	if err != nil {
		return QueryPage{}, Internal(err.Error())
	}
	page := QueryPage{Queries: []QueryEntry{}}
	for _, row := range rows {
		if !f.Since.IsZero() && row.At.Before(f.Since) {
			continue
		}
		if !f.Until.IsZero() && !row.At.Before(f.Until) {
			continue
		}
		if f.ClientID != "" && row.ClientID != f.ClientID {
			continue
		}
		if f.Name != "" && !strings.EqualFold(strings.TrimSuffix(row.Name, "."), strings.TrimSuffix(f.Name, ".")) {
			continue
		}
		if f.Action != "" && row.Action != f.Action {
			continue
		}
		if f.Rcode != nil && row.Rcode != *f.Rcode {
			continue
		}
		page.Queries = append(page.Queries, toQueryEntry(row))
		if len(page.Queries) == limit {
			break
		}
	}
	if len(page.Queries) == limit {
		page.Next = itoa(page.Queries[len(page.Queries)-1].ID)
	}
	return page, nil
}

func (s *queryService) GetQuery(ctx context.Context, id int64) (QueryEntry, error) {
	if _, err := s.authorize(ctx, op{action: "query.get", objectType: "query", objectID: itoa(id), need: ScopeRead}); err != nil {
		return QueryEntry{}, err
	}
	row, err := s.deps.Queries.GetQuery(ctx, id)
	if errors.Is(err, storage.ErrNoQuery) {
		return QueryEntry{}, NotFound("query", itoa(id))
	}
	if err != nil {
		return QueryEntry{}, Internal(err.Error())
	}
	return toQueryEntry(row), nil
}

func (s *queryService) Stats(ctx context.Context, f StatsFilter) (Stats, error) {
	if _, err := s.authorize(ctx, op{action: "query.stats", objectType: "query", need: ScopeRead}); err != nil {
		return Stats{}, err
	}
	now := s.now()
	until := now
	since := now.Add(-DefaultStatsWindow)
	switch {
	case !f.From.IsZero() && !f.To.IsZero():
		since, until = f.From, f.To
	case !f.From.IsZero():
		since = f.From
	case !f.To.IsZero():
		until = f.To
	}
	// A negative or reversed window is refused rather than silently reversed into a
	// plausible-looking answer (contrast: Window is clamped, because a clamp is a range
	// rule and a reversed bound is a mistake).
	if until.Before(since) {
		return Stats{}, Invalid("to", "must not be before from")
	}
	if f.Window != 0 || (f.From.IsZero() && f.To.IsZero()) {
		if f.From.IsZero() && f.To.IsZero() {
			// The shorthand path: no explicit bounds, so the window decides.
			w := f.Window
			if w == 0 {
				w = DefaultStatsWindow
			}
			if w < MinStatsWindow {
				w = MinStatsWindow
			}
			if w > MaxStatsWindow {
				w = MaxStatsWindow
			}
			since, until = now.Add(-w), now
		}
	}
	if until.Sub(since) > MaxStatsWindow {
		since = until.Add(-MaxStatsWindow)
	}

	agg, err := s.deps.Queries.QueryStats(ctx, since, until, f.ClientID, StatsTopNames)
	if err != nil {
		return Stats{}, Internal(err.Error())
	}
	out := Stats{
		Total:         agg.Total,
		Blocked:       agg.Blocked,
		WindowSeconds: int(until.Sub(since).Seconds()),
		TopBlocked:    make([]NameCount, 0, len(agg.TopBlocked)),
	}
	if agg.Total > 0 {
		out.CacheHitPct = math.Round(float64(agg.NoUpstream)/float64(agg.Total)*1000) / 10
	}
	for _, nc := range agg.TopBlocked {
		out.TopBlocked = append(out.TopBlocked, NameCount{Name: nc.Name, Count: nc.Count})
	}
	if s.deps.QueryLogDropped != nil {
		out.Dropped = s.deps.QueryLogDropped()
	}
	if s.deps.VerifyCounters != nil {
		out.VerifyAnswered, out.VerifyFailed, out.VerifyDropped = s.deps.VerifyCounters()
	}
	return out, nil
}

func toQueryEntry(row storage.QueryRow) QueryEntry {
	return QueryEntry{
		ID: row.ID, At: row.At, ClientID: row.ClientID, ClientTag: row.ClientTag,
		Name: row.Name, QType: row.QType, Rcode: row.Rcode, Action: row.Action,
		RuleID: row.RuleID, Generation: row.Generation, Upstream: row.Upstream,
		ElapsedUS: row.ElapsedUS,
	}
}
