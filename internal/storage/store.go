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
	"io/fs"
	"os"
	"strconv"
	"strings"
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
	return open(ctx, path, "file:"+path+dsnPragmas, opts...)
}

// OpenReadOnly opens an existing database for reading and nothing else. It is what `store
// check` uses: a check must not change the file it describes, and an operator's first
// instinct is to check a backup before trusting it, possibly on a read-only medium.
//
// The open states which of two shapes it took:
//
//   - When no non-empty `-wal` sits beside the file (a backup made by `VACUUM INTO`, or a
//     database at rest after a checkpoint), it opens with `immutable=1`. SQLite then reads
//     only the main file and creates neither `-shm` nor `-wal`; the file's bytes and mtime
//     are untouched, and a read-only directory is enough.
//   - When a non-empty `-wal` is present, the log is part of the database and has to be
//     read, so `immutable=1` would silently ignore it. It opens with `mode=ro` instead:
//     content is never written, but SQLite may create the `-shm` index beside a log it
//     reads, so a live log on a read-only directory is refused rather than answered from a
//     stale snapshot.
func OpenReadOnly(ctx context.Context, path string) (*Store, error) {
	dsn := "file:" + path + "?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)"
	if !hasLiveLog(path) {
		dsn += "&immutable=1"
	}
	return open(ctx, path, dsn)
}

// openSnapshot opens a source for the one operation that copies it: VACUUM INTO reads a
// consistent snapshot through any pending log. It is read-only but not query_only, because
// VACUUM INTO is refused on a query-only connection; when no log is pending the immutable
// flag keeps the source file and its directory untouched.
func openSnapshot(ctx context.Context, path string) (*Store, error) {
	dsn := "file:" + path + "?mode=ro&_pragma=busy_timeout(5000)"
	if !hasLiveLog(path) {
		dsn += "&immutable=1"
	}
	return open(ctx, path, dsn)
}

// hasLiveLog reports whether a non-empty write-ahead log sits beside path. An empty `-wal`
// holds no frames, so immutable access loses nothing by ignoring it.
func hasLiveLog(path string) bool {
	fi, err := os.Stat(path + "-wal")
	return err == nil && fi.Size() > 0
}

func open(ctx context.Context, path, dsn string, opts ...Option) (*Store, error) {
	db, err := sql.Open("sqlite", dsn)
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
//
// A database written by a newer release is refused before goose is asked to run. goose's
// `Up` reports `no migrations to run. current version: 10` for a version it does not know and
// returns success, so this build would serve — and write — a store whose shape it does not
// understand. The refusal names both versions, because the fix is to start the release that
// wrote the store or to restore a copy taken before it was upgraded.
func (s *Store) Migrate(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	goose.SetBaseFS(migrations)
	if err := goose.SetDialect("sqlite3"); err != nil {
		return fmt.Errorf("storage: migrate: %w", err)
	}
	head, err := headVersion()
	if err != nil {
		return fmt.Errorf("storage: migrate: %w", err)
	}
	current, err := schemaVersion(ctx, s.db)
	if err != nil {
		return fmt.Errorf("storage: migrate: %w", err)
	}
	if current > head {
		return fmt.Errorf("storage: migrate: the database is at schema version %d and this build's head is %d; "+
			"the store was written by a newer release — start that release, or restore a backup taken before the upgrade",
			current, head)
	}
	if err := goose.UpContext(ctx, s.db, "migrations"); err != nil {
		return fmt.Errorf("storage: migrate: %w", err)
	}
	s.ready = true
	return nil
}

// headVersion is the highest migration this binary carries, read from the embedded files
// rather than written down twice: a constant beside the files drifts the first time a
// migration is added without it.
func headVersion() (int64, error) {
	entries, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return 0, fmt.Errorf("read embedded migrations: %w", err)
	}
	var head int64
	for _, e := range entries {
		name := e.Name()
		i := strings.IndexByte(name, '_')
		if i <= 0 {
			continue
		}
		v, err := strconv.ParseInt(name[:i], 10, 64)
		if err != nil {
			continue
		}
		if v > head {
			head = v
		}
	}
	if head == 0 {
		return 0, errors.New("no embedded migrations found")
	}
	return head, nil
}

// schemaVersion is the highest applied goose version, or 0 when the version table does not
// exist yet — a store this build is about to create. It reads sqlite_master first because
// goose's own GetDBVersion creates the version table as a side effect of asking.
func schemaVersion(ctx context.Context, db *sql.DB) (int64, error) {
	var present int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'goose_db_version'`).Scan(&present); err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	if present == 0 {
		return 0, nil
	}
	var version int64
	if err := db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied = 1`).Scan(&version); err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	return version, nil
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
