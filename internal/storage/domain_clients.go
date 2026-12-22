package storage

// The per-domain client aggregation. It is its own file for the same reason record_queries.go
// is: one query, one caller (the management plane's domain-clients read), and a name-boundary
// rule that deserves to be stated where the SQL that implements it lives.

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ClientActivity is one client's traffic to one domain inside a window. It is the row shape of
// the domain-clients aggregation: the client, the tag on its most recent matching row, when it
// was first and last seen, and how much of that traffic was allowed versus blocked. "Blocked"
// is every action that is not allow, the same reading QueryStats and PreviewPolicy use.
type ClientActivity struct {
	ClientID  string
	ClientTag string
	FirstAt   time.Time
	LastAt    time.Time
	Queries   int64
	Allowed   int64
	Blocked   int64
}

// DomainClientsFilter is one grouped read of the query log: the domain to answer for, whether
// names under it count (at label boundaries), the rows' time bounds, and the client cap. A
// struct rather than a longer argument list: the read is one question with five parts, not six
// independent parameters, and a caller names each part where it builds the filter.
type DomainClientsFilter struct {
	Domain     string
	Subdomains bool
	Since      time.Time
	Until      time.Time
	Limit      int
}

// DomainClients answers "which clients contacted this domain" over [since, until), newest
// activity first. The domain is matched exactly; with subdomains it also counts names one or
// more labels under it, at label boundaries only, so ads.example.test does not count for
// example.test and notexample.test does not either. The bare domain always counts: the domain
// itself is the question, the names under it are the extension. The tag reported is the tag on
// the client's most recent matching row, not an aggregate over the group: a binding renamed
// inside the window answers with the name it presented last.
//
// The window bounds are the caller's, as in QueryStats: storage does not decide what "recent"
// means. LIMIT is the caller's cap plus the one extra row the service uses to detect
// truncation, so a cap that cuts clients off is reported rather than silently shortened.
//
// Matching is over the recorded name, which the data plane stores lowercase without a trailing
// dot; callers must normalize the domain the same way before asking. LIKE's own wildcards are
// escaped, so a domain containing %, _ or \ is matched literally rather than read as a pattern.
//
// Cost, stated as what the statement does rather than what an index name suggests: the exact
// arm seeks query_log_name (name = ? AND the window); the subdomain arm's %.domain LIKE has no
// literal prefix to seek, so the planner walks a window-bounded index instead — the same cost
// class as QueryStats over the same window. The plan is pinned by
// TestDomainClientsQueryPlanIsPinned, not asserted here in prose.
func (s *Store) DomainClients(ctx context.Context, f DomainClientsFilter) ([]ClientActivity, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	until := f.Until
	if until.IsZero() {
		until = s.nowUTC()
	}
	limit := f.Limit
	if limit < 1 {
		limit = 10
	}
	query, args := domainClientsSQL(f, until, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: domain clients: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]ClientActivity, 0, limit)
	for rows.Next() {
		var (
			row     ClientActivity
			firstAt string
			lastAt  string
		)
		if err := rows.Scan(&row.ClientID, &row.ClientTag, &firstAt, &lastAt, &row.Queries,
			&row.Allowed, &row.Blocked); err != nil {
			return nil, fmt.Errorf("storage: domain clients scan: %w", err)
		}
		first, err := parseTime(firstAt)
		if err != nil {
			return nil, err
		}
		last, err := parseTime(lastAt)
		if err != nil {
			return nil, err
		}
		row.FirstAt, row.LastAt = first, last
		out = append(out, row)
	}
	return out, rows.Err()
}

// domainClientsSQL builds the one grouped statement the domain-clients read runs, with its
// arguments. It is kept apart from DomainClients so the plan test can explain exactly what the
// read executes, instead of restating the SQL by hand and drifting.
//
// client_tag is a correlated subquery, not MAX: MAX over text is the lexicographically largest
// tag in the group, but the answer an operator needs mid-incident is the tag the client
// presented last, so the subquery takes the tag from the client's most recent matching row
// (at DESC, id DESC - the id tiebreak makes "most recent" deterministic for rows that share a
// timestamp). The subquery repeats the name and window predicates because it must rank the
// same rows the group aggregates.
func domainClientsSQL(f DomainClientsFilter, until time.Time, limit int) (string, []any) {
	match := `name = ?`
	matchArgs := []any{f.Domain}
	if f.Subdomains {
		match = `(name = ? OR name LIKE ? ESCAPE '\')`
		matchArgs = []any{f.Domain, "%." + escapeLike(f.Domain)}
	}
	window := `at >= ? AND at < ?`
	windowArgs := []any{formatTime(f.Since), formatTime(until)}
	// Arguments appear in statement order: the select-list subquery's copies of the match and
	// window arguments first, then the WHERE's, then LIMIT.
	args := make([]any, 0, 2*len(matchArgs)+2*len(windowArgs)+1)
	args = append(args, matchArgs...)
	args = append(args, windowArgs...)
	args = append(args, matchArgs...)
	args = append(args, windowArgs...)
	args = append(args, limit)
	query := `
		SELECT client_id,
		       (SELECT q2.client_tag FROM query_log q2
		         WHERE q2.client_id = query_log.client_id AND ` + match + ` AND ` + window + `
		         ORDER BY q2.at DESC, q2.id DESC LIMIT 1),
		       MIN(at), MAX(at), COUNT(*),
		       COALESCE(SUM(CASE WHEN action = 'allow' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN action <> 'allow' THEN 1 ELSE 0 END), 0)
		FROM query_log
		WHERE ` + match + ` AND ` + window + `
		GROUP BY client_id
		ORDER BY MAX(at) DESC, client_id ASC
		LIMIT ?`
	return query, args
}

// escapeLike neutralizes LIKE's own metacharacters so a domain is matched literally. % and _
// are wildcards in a LIKE pattern, and \ is the escape character itself, so all three are
// prefixed with \ before the pattern is built; the statement declares ESCAPE '\'.
func escapeLike(domain string) string {
	var b strings.Builder
	for _, r := range domain {
		switch r {
		case '%', '_', '\\':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
