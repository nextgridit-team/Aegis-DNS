// Package storage owns feed definitions, sync records, normalized entries and the
// row-level facts the freshness rule needs — and nothing else.
//
// The boundary is D53's and it is enforced by a test rather than by habit: storage is not
// reachable from the answer path. The data plane reads a published snapshot file, so
// internal/dns, internal/policy and the shipped binary never link this package, and no
// query can wait on SQLite. Compiled generations and snapshots stay with the policy
// pipeline; storage records at most that a sync produced a generation id.
package storage

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite" // the SQLite driver: pure Go, no cgo
)

//go:embed migrations/*.sql
var migrations embed.FS

// dsnPragmas are set on every connection: WAL so a reader never blocks the ingest writer,
// a busy timeout so a concurrent sync waits rather than failing, and foreign keys so an
// orphaned entry cannot outlive its feed.
const dsnPragmas = "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"

// Store is the SQLite-backed ownership of feed state. It is not a cache and not a
// read-through to the data plane: nothing in the answer path may hold one of these.
type Store struct {
	db    *sql.DB
	now   func() time.Time
	mu    sync.Mutex
	ready bool
}

// Option configures a Store.
type Option func(*Store)

// WithClock replaces the clock storage stamps rows with. Tests use it to assert a time
// boundary without sleeping; the ingest path never needs it.
func WithClock(now func() time.Time) Option {
	return func(s *Store) { s.now = now }
}

// Open opens the database at path. A path of ":memory:" gives each connection its own
// empty database, so tests that need a shared one use a file in t.TempDir().
func Open(ctx context.Context, path string, opts ...Option) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+dsnPragmas)
	if err != nil {
		return nil, fmt.Errorf("storage: open %s: %w", path, err)
	}
	// One writer: SQLite serialises writes anyway, and a pool larger than this turns
	// concurrent syncs into lock errors under busy_timeout rather than queueing them.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, now: func() time.Time { return time.Now().UTC() }}
	for _, opt := range opts {
		opt(s)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: ping %s: %w", path, err)
	}
	return s, nil
}

// Close releases the database.
func (s *Store) Close() error { return s.db.Close() }

// Migrate brings the schema up to head. Running it twice is a no-op: goose records what
// has been applied, so a start-up call is safe on every boot.
func (s *Store) Migrate(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	goose.SetBaseFS(migrations)
	if err := goose.SetDialect("sqlite3"); err != nil {
		return fmt.Errorf("storage: migrate: %w", err)
	}
	if err := goose.UpContext(ctx, s.db, "migrations"); err != nil {
		return fmt.Errorf("storage: migrate: %w", err)
	}
	s.ready = true
	return nil
}

// DB exposes the handle for tests and for diagnostics. Callers outside this package have
// no business with it, but a test that counts rows written has no other honest way.
func (s *Store) DB() *sql.DB { return s.db }

// nowUTC is the single place storage reads the clock, so an injected clock covers every
// stamp at once.
func (s *Store) nowUTC() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// ErrNotMigrated guards the one mistake that would otherwise look like an empty database.
var ErrNotMigrated = errors.New("storage: Migrate has not run")

func (s *Store) checkReady() error {
	if !s.ready {
		return ErrNotMigrated
	}
	return nil
}

// formatTime and parseTime keep one encoding in the database: RFC 3339 in UTC, which sorts
// lexicographically and survives a human reading the file with sqlite3.
func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTime(v string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}, fmt.Errorf("storage: parse time %q: %w", v, err)
	}
	return t.UTC(), nil
}
