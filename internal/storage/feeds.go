package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Format names a source's on-wire shape. Storage records it; the adapter that parses it is
// internal/intelligence's.
type Format string

const (
	// FormatHosts is the hosts-file shape.
	FormatHosts Format = "hosts"
)

// Feed is a registered source. It carries what the licence gate needs to have been
// satisfied and what the freshness rule needs to compute staleness — nothing else.
type Feed struct {
	ID           int64
	Name         string
	Format       Format
	URL          string
	License      string
	TermsURL     string
	AckBy        string
	AckAt        *time.Time
	Class        string
	Enabled      bool
	RefreshEvery time.Duration
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// LicenseOperatorSupplied is the reserved licence value for a source the operator put on
// this host. A local feed still declares a licence — "no attribution" is not a licence — and
// naming the operator's own bytes explicitly is what keeps the field meaningful for both
// kinds of source (D56).
const LicenseOperatorSupplied = "operator-supplied"

// NewFeed is a feed as supplied by a caller that has not been stored yet.
type NewFeed struct {
	Name         string
	Format       Format
	URL          string
	License      string
	TermsURL     string
	AckBy        string
	Class        string
	RefreshEvery time.Duration
}

// FeedNameTakenError refuses a feed whose name the feeds table already holds. A feed's name is
// its operator-facing key: entries, syncs and refusals all name it, so two feeds cannot share
// one, and the refusal names the held name instead of reporting a storage failure.
type FeedNameTakenError struct {
	Name string
}

func (e *FeedNameTakenError) Error() string {
	return fmt.Sprintf("storage: feed name %q is already registered", e.Name)
}

// LicenseError refuses a feed whose third-party content has no recorded licence. It names
// the field that is missing so the operator has one thing to supply, not a message to
// interpret.
type LicenseError struct {
	FeedName string
	URL      string
	Field    string
}

func (e *LicenseError) Error() string {
	return fmt.Sprintf("storage: feed %q from %s: %s is required before any bytes are fetched; "+
		"a third-party feed may not be imported without a recorded licence, terms URL and "+
		"acknowledging operator", e.FeedName, e.URL, e.Field)
}

// Field names the missing licence field, for a caller that renders its own message.
func (e *LicenseError) Missing() string { return e.Field }

// isRemote reports whether a source URL names something off this host. A local path — a
// fixture, an operator's file — is not third-party content and carries no licence
// obligation.
func isRemote(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		// An unparsable URL cannot be shown to be local, so it is treated as remote: the
		// gate's refusal is the direction that cannot import blindly.
		return true
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

// validate is the licence gate. It runs before any storage work and before the caller can
// fetch, which is the whole point: an unattributed feed is refused while there is still
// nothing to unwind.
//
// It applies to EVERY feed, local ones included (D56): the gate keeps unattributed
// third-party content out of the product, and a file dropped on the host is exactly how
// unattributed content arrives — local describes the transport, not the provenance. So
// license and ack_by are always required; a local feed declares
// LicenseOperatorSupplied. terms_url is required only for a remote source, because a terms
// URL is a property of third-party distribution rather than of the operator's own bytes.
func (n NewFeed) validate() error {
	if strings.TrimSpace(n.Name) == "" {
		return errors.New("storage: feed name is required")
	}
	if n.Format == "" {
		return errors.New("storage: feed format is required")
	}
	if strings.TrimSpace(n.URL) == "" {
		return errors.New("storage: feed source URL is required")
	}
	if n.RefreshEvery <= 0 {
		return errors.New("storage: feed refresh interval must be positive")
	}
	required := []struct {
		name  string
		value string
	}{
		{"license", n.License},
	}
	if isRemote(n.URL) {
		required = append(required, struct {
			name  string
			value string
		}{"terms_url", n.TermsURL})
	}
	required = append(required, struct {
		name  string
		value string
	}{"ack_by", n.AckBy})
	for _, f := range required {
		if strings.TrimSpace(f.value) == "" {
			return &LicenseError{FeedName: n.Name, URL: n.URL, Field: f.name}
		}
	}
	return nil
}

// Fetcher is the ingest layer's fetch, injected here only so the ordering guarantee is a
// property of one function rather than of a caller's discipline: a refused feed hands
// nothing to a fetcher, and a test can prove it by passing one that panics. Storage never
// constructs a Fetcher, never parses what it returns, and never performs IO of its own.
type Fetcher interface {
	Fetch(ctx context.Context, url string) ([]byte, error)
}

// RegisterFeed is CreateFeed followed by one optional fetch, in the only order that may
// happen: gate, row, bytes. The bytes come back for the caller's adapter — storage does not
// parse them — and the sync loop that consumes them is the ingest slab's, not this one's.
//
// The row is committed before the fetch, and that is the rule rather than an accident (D57):
// registration is the operator asserting a source and its provenance, and syncing is a
// separate act with its own outcome. So a first fetch that fails leaves a registered feed
// with no sync record — and a feed with NO sync record is never_synced, which is its own
// state: not fresh, not stale, and never rendered as either. Freshness (2 × refresh_every
// for a warning, 24 h for a critical phishing/malware feed) applies only once a first sync
// exists.
func (s *Store) RegisterFeed(ctx context.Context, n NewFeed, f Fetcher) (Feed, []byte, error) {
	feed, err := s.CreateFeed(ctx, n)
	if err != nil {
		return Feed{}, nil, err
	}
	if f == nil {
		return feed, nil, nil
	}
	body, err := f.Fetch(ctx, feed.URL)
	if err != nil {
		return feed, nil, fmt.Errorf("storage: fetch %s: %w", feed.URL, err)
	}
	return feed, body, nil
}

// ErrFeedNameTaken is returned by CreateFeed when a feed already carries that name. The name
// is a natural key, so a second feed under it is a collision the caller made: storage names
// the collision itself instead of handing back the engine's constraint text, which is a fact
// about this schema rather than about the request.
var ErrFeedNameTaken = errors.New("storage: feed name already registered")

// CreateFeed validates and stores a feed. Validation is the first statement: a refused feed
// costs no transaction, no row and no fetch.
func (s *Store) CreateFeed(ctx context.Context, n NewFeed) (Feed, error) {
	if err := n.validate(); err != nil {
		return Feed{}, err
	}
	if err := s.checkReady(); err != nil {
		return Feed{}, err
	}
	now := s.nowUTC()
	var ackAt any
	if strings.TrimSpace(n.AckBy) != "" {
		ackAt = formatTime(now)
	}
	// The INSERT names the one conflict it absorbs - a second feed under the same name - so a
	// CHECK refusal on the licence columns still surfaces as its own error, and a name
	// collision is reported by name instead of as a unique-constraint failure.
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO feeds (name, format, source_url, license, terms_url, ack_by, ack_at,
		                   class, enabled, refresh_every, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
		ON CONFLICT(name) DO NOTHING`,
		n.Name, string(n.Format), n.URL, n.License, n.TermsURL, n.AckBy, ackAt,
		n.Class, int64(n.RefreshEvery/time.Second), formatTime(now), formatTime(now))
	if err != nil {
		// The name is the one column with a unique index; a second feed cannot take a name
		// the table already holds. Report that as what it is, so the API can refuse the
		// duplicate with the conflict an operator resolves by choosing another name.
		if strings.Contains(err.Error(), "UNIQUE constraint failed: feeds.name") {
			return Feed{}, &FeedNameTakenError{Name: n.Name}
		}
		return Feed{}, fmt.Errorf("storage: create feed %q: %w", n.Name, err)
	}
	if inserted, err := res.RowsAffected(); err != nil {
		return Feed{}, fmt.Errorf("storage: create feed %q: %w", n.Name, err)
	} else if inserted == 0 {
		return Feed{}, fmt.Errorf("storage: create feed %q: %w", n.Name, ErrFeedNameTaken)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Feed{}, fmt.Errorf("storage: create feed %q: %w", n.Name, err)
	}
	return s.GetFeed(ctx, id)
}

// ErrNoFeed is returned by GetFeed for an id that names no feed.
var ErrNoFeed = errors.New("storage: no such feed")

// GetFeed reads one feed.
func (s *Store) GetFeed(ctx context.Context, id int64) (Feed, error) {
	if err := s.checkReady(); err != nil {
		return Feed{}, err
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, format, source_url, license, terms_url, ack_by, ack_at, class,
		       enabled, refresh_every, created_at, updated_at
		FROM feeds WHERE id = ?`, id)
	f, err := scanFeed(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Feed{}, ErrNoFeed
	}
	return f, err
}

// ListFeeds returns every feed in name order.
func (s *Store) ListFeeds(ctx context.Context) ([]Feed, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, format, source_url, license, terms_url, ack_by, ack_at, class,
		       enabled, refresh_every, created_at, updated_at
		FROM feeds ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("storage: list feeds: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Feed
	for rows.Next() {
		f, err := scanFeed(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// DeleteFeed unregisters a feed. Its sync history and entries are removed by the foreign
// key's ON DELETE CASCADE; the published generation keeps serving until the next compile,
// which is the only place a feed's rules can leave the set.
func (s *Store) DeleteFeed(ctx context.Context, id int64) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM feeds WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("storage: delete feed %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoFeed
	}
	return nil
}

type scanner interface{ Scan(...any) error }

func scanFeed(sc scanner) (Feed, error) {
	var (
		err      error
		f        Feed
		format   string
		ackAt    sql.NullString
		enabled  int64
		refreshS int64
		created  string
		updated  string
	)
	if err := sc.Scan(&f.ID, &f.Name, &format, &f.URL, &f.License, &f.TermsURL, &f.AckBy,
		&ackAt, &f.Class, &enabled, &refreshS, &created, &updated); err != nil {
		return Feed{}, err
	}
	f.Format = Format(format)
	f.Enabled = enabled != 0
	f.RefreshEvery = time.Duration(refreshS) * time.Second
	if f.CreatedAt, err = parseTime(created); err != nil {
		return Feed{}, err
	}
	if f.UpdatedAt, err = parseTime(updated); err != nil {
		return Feed{}, err
	}
	if ackAt.Valid {
		t, err := parseTime(ackAt.String)
		if err != nil {
			return Feed{}, err
		}
		f.AckAt = &t
	}
	return f, nil
}
