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
	// DomainClients [read] [scope: read] lists the clients that contacted one domain
	// inside a window (contract 1.0.76): who asked, when they first and last asked, and
	// how much of their traffic was allowed versus blocked. Same shape on REST and MCP.
	DomainClients(ctx context.Context, f DomainClientsFilter) (DomainClients, error)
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
// ClientID and ClientTag narrow every count to one client — by the binding's id or by its
// tag, the spelling an operator knows a client by; an empty filter counts every client, and a
// filter that recorded nothing answers zeros rather than everyone's traffic.
type StatsFilter struct {
	From      time.Time     `json:"from,omitempty"`
	To        time.Time     `json:"to,omitempty"`
	ClientID  string        `json:"client_id,omitempty"`
	ClientTag string        `json:"client_tag,omitempty"`
	Window    time.Duration `json:"window,omitempty"`
}

// NameCount is one name and how often the window saw it (1.0.63).
type NameCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// DomainClientsFilter bounds a per-domain client read. Domain is the name to answer for;
// it is normalized (lowercased, trailing dot dropped) and validated here, so both faces
// accept the same spellings and refuse the same mistakes. Subdomains widens the match to
// names one or more labels under the domain, at label boundaries only. Window is the same
// shorthand Stats honours, with the same default and clamp.
type DomainClientsFilter struct {
	Domain     string        `json:"domain,omitempty"`
	Subdomains bool          `json:"subdomains,omitempty"`
	Window     time.Duration `json:"window,omitempty"`
}

// DomainClient is one client's traffic to the domain inside the window (1.0.76). ClientTag
// is the tag on the client's most recent query in the window - not a greatest-of aggregation -
// and an empty ClientID aggregates the queries from sources no binding matched.
type DomainClient struct {
	ClientID  string    `json:"client_id"`
	ClientTag string    `json:"client_tag,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Queries   int64     `json:"queries"`
	Allowed   int64     `json:"allowed"`
	Blocked   int64     `json:"blocked"`
}

// DomainClients is the per-domain answer (1.0.76: additive). Clients is capped at
// DomainClientsMaxClients and ordered by most recent activity first, then client id, so
// two runs over the same rows agree. Truncated says the cap cut clients off: the caller
// knows to narrow the window rather than to read the list as everyone. A domain nobody
// contacted is an empty list over the stated window, not an error.
type DomainClients struct {
	Domain            string         `json:"domain"`
	IncludeSubdomains bool           `json:"include_subdomains"`
	WindowSeconds     int            `json:"window_seconds"`
	Clients           []DomainClient `json:"clients"`
	Truncated         bool           `json:"truncated"`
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
	// probes that produced none (no resolver, no answer in time, a refusal); VerifyDropped counts
	// answers that arrived and could not be used (a stale id, a record this build cannot read).
	// Answered and Failed are exclusive, and VerifyDropped is exclusive with Failed too - a probe
	// whose answers arrived is filed as having had one - so it moves beside Answered and never
	// beside VerifyFailed. All three come from the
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
	// DomainClientsMaxClients caps the per-domain client list (1.0.76). A cap an agent
	// cannot read is a cap it will mistake for the whole answer, so the answer carries
	// `truncated` beside it.
	DomainClientsMaxClients = 200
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

	agg, err := s.deps.Queries.QueryStats(ctx, storage.QueryStatsFilter{
		Since: since, Until: until, ClientID: f.ClientID, ClientTag: f.ClientTag, Top: StatsTopNames,
	})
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

// DomainClients answers "who is being affected by this domain" over a window. The domain is
// normalized and validated here rather than in either face, so the REST path parameter, the
// MCP argument and the stored spelling all meet on one form: lowercase, no trailing dot, a
// syntactically plausible name (letters, digits, hyphens, underscores; labels 1-63; total
// <= 253). A domain that fails that is refused as 422 with the field named, on both faces.
//
// The window is the same shorthand Stats honours — default 15m, clamped to [1m, 24h] — so
// the two reads of the same incident cannot disagree about what "recent" means.
//
// Truncation: the store is asked for one row past the cap; a full cap+1 answer is reported
// truncated and shortened to the cap, so a caller can always tell "everyone" from "the
// first two hundred".
func (s *queryService) DomainClients(ctx context.Context, f DomainClientsFilter) (DomainClients, error) {
	if _, err := s.authorize(ctx, op{action: "query.domain_clients", objectType: "query", need: ScopeRead}); err != nil {
		return DomainClients{}, err
	}
	domain, err := normalizeDomain(f.Domain)
	if err != nil {
		return DomainClients{}, err
	}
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
	now := s.now()
	since := now.Add(-w)
	rows, err := s.deps.Queries.DomainClients(ctx, storage.DomainClientsFilter{
		Domain: domain, Subdomains: f.Subdomains, Since: since, Until: now, Limit: DomainClientsMaxClients + 1,
	})
	if err != nil {
		return DomainClients{}, Internal(err.Error())
	}
	out := DomainClients{
		Domain:            domain,
		IncludeSubdomains: f.Subdomains,
		WindowSeconds:     int(w.Seconds()),
		Clients:           make([]DomainClient, 0, min(len(rows), DomainClientsMaxClients)),
	}
	for _, row := range rows {
		if len(out.Clients) == DomainClientsMaxClients {
			out.Truncated = true
			break
		}
		out.Clients = append(out.Clients, DomainClient{
			ClientID: row.ClientID, ClientTag: row.ClientTag,
			FirstSeen: row.FirstAt, LastSeen: row.LastAt,
			Queries: row.Queries, Allowed: row.Allowed, Blocked: row.Blocked,
		})
	}
	return out, nil
}

// normalizeDomain brings a caller's domain to the stored spelling and refuses what cannot be
// a name: it lowercases, drops one trailing dot, and checks the LDH shape (labels of 1-63
// letters/digits/hyphens/underscores, dot-separated, 253 bytes total, at least one label).
// The same rules the policy pattern compiler applies, so a domain accepted for a rule is
// accepted here and vice versa.
func normalizeDomain(in string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(in))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", Invalid("domain", "a domain is required")
	}
	if len(d) > 253 {
		return "", Invalid("domain", "must be at most 253 characters")
	}
	for _, label := range strings.Split(d, ".") {
		if !validLabel(label) {
			return "", Invalid("domain", "each label must be 1-63 letters, digits, hyphens or underscores")
		}
	}
	return d, nil
}

// validLabel is one dot-separated part of a domain: 1-63 characters from the LDH set plus
// underscore, the characters a name can carry in the query log and a zone file alike.
func validLabel(label string) bool {
	if l := len(label); l < 1 || l > 63 {
		return false
	}
	for _, r := range label {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

func toQueryEntry(row storage.QueryRow) QueryEntry {
	return QueryEntry{
		ID: row.ID, At: row.At, ClientID: row.ClientID, ClientTag: row.ClientTag,
		Name: row.Name, QType: row.QType, Rcode: row.Rcode, Action: row.Action,
		RuleID: row.RuleID, Generation: row.Generation, Upstream: row.Upstream,
		ElapsedUS: row.ElapsedUS,
	}
}
