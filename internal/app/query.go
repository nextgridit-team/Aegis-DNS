package app

import (
	"context"
	"errors"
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

func toQueryEntry(row storage.QueryRow) QueryEntry {
	return QueryEntry{
		ID: row.ID, At: row.At, ClientID: row.ClientID, ClientTag: row.ClientTag,
		Name: row.Name, QType: row.QType, Rcode: row.Rcode, Action: row.Action,
		RuleID: row.RuleID, Generation: row.Generation, Upstream: row.Upstream,
		ElapsedUS: row.ElapsedUS,
	}
}
