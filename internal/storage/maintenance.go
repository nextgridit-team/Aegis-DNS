package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// The offline calls. They exist for the one situation the API cannot serve: an installation
// with no admin credential left, where the only way back in is to empty the credential table
// while nothing is writing to it. They are reached through `aegisctl store ...`, which runs
// inside the management image — the images carry no shell and no SQLite binary, so the
// package that owns the schema is the only thing that can open the file on the operator's
// behalf.
//
// Two facts about the file shape everything here. The database runs in WAL mode, so it is
// three files at rest: `aegis.db`, `aegis.db-wal` and `aegis.db-shm`. And a copy taken with
// `cp` reads the main file only — a committed transaction still sitting in the log is then
// absent from the copy, which is a restore that silently loses its last writes. So a backup
// here is made by SQLite (`VACUUM INTO`), never by the filesystem, and a purge checkpoints
// the log back into the main file before it reports success.

// Checkpoint folds the write-ahead log into the database file and truncates it to zero. After
// one that succeeds the main file is complete on its own, which is what makes an offline copy
// of it a restore rather than a gamble.
func (s *Store) Checkpoint(ctx context.Context) error {
	var busy, log, checkpointed int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &log, &checkpointed); err != nil {
		return fmt.Errorf("storage: checkpoint: %w", err)
	}
	// A non-zero busy count means another connection still holds a read lock: the log was not
	// folded in, and saying "done" here would be the lie this call exists to avoid.
	if busy != 0 {
		return fmt.Errorf("storage: checkpoint: %d frames left in the log, the database is in use, stop the daemon first", log)
	}
	return nil
}

// BackupTo writes a self-contained copy of the database to path and returns its size. The copy
// is made by `VACUUM INTO`, which reads one consistent snapshot through any pending log and
// writes a single file with no -wal and no -shm beside it; taking the file with `cp` instead
// would copy the main file while a committed transaction was still in the log.
//
// It refuses an existing path: a backup that silently overwrote the previous one is a recovery
// with one fewer copy than the operator believes they have. The copy is created 0600, and a
// copy that cannot be made 0600 is removed rather than left behind.
func (s *Store) BackupTo(ctx context.Context, path string) (int64, error) {
	if path == "" {
		return 0, errors.New("storage: backup: no destination path")
	}
	if _, err := os.Stat(path); err == nil {
		return 0, fmt.Errorf("storage: backup: %s already exists", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("storage: backup: %w", err)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return 0, fmt.Errorf("storage: backup: %w", err)
		}
	}
	// Checkpoint first so the log is empty while the copy is made: the snapshot VACUUM INTO
	// takes would be correct without this, and the empty log is the state an operator can see
	// for themselves afterwards (`ls` shows one file, not three).
	if err := s.Checkpoint(ctx); err != nil {
		return 0, err
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, path); err != nil {
		return 0, fmt.Errorf("storage: backup to %s: %w", path, err)
	}
	// The copy holds every credential digest, the audit chain and the policy set, so it is
	// written 0600 before it is reported. VACUUM INTO creates the file with the process
	// umask (0644 in the shipped image), and a backup only the owner should read must not
	// depend on the operator's umask being right. If the mode cannot be set the copy is
	// removed rather than left behind as a file nobody was told about.
	if err := os.Chmod(path, 0o600); err != nil {
		_ = os.Remove(path)
		return 0, fmt.Errorf("storage: backup to %s: %w", path, err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return 0, fmt.Errorf("storage: backup to %s: %w", path, err)
	}
	return fi.Size(), nil
}

// PurgeLogNotFolded reports that the credential rows were deleted and committed, but the
// write-ahead log could not be folded into the main file afterwards. The deletion is a fact;
// the log is not. A caller that only sees an error would tell an operator nothing was
// removed, so the count travels with the error.
type PurgeLogNotFolded struct {
	Deleted int
	Err     error
}

func (e *PurgeLogNotFolded) Error() string {
	return fmt.Sprintf("storage: purge credentials: deleted %d rows, but the log was not folded into the main file: %v; "+
		"the deletion is in the log and will be lost if the log is discarded", e.Deleted, e.Err)
}

func (e *PurgeLogNotFolded) Unwrap() error { return e.Err }

// PurgeTokens deletes every credential row and returns how many went, then checkpoints so the
// deletion is in the main file rather than pending in the log. It is the one write in this
// package that removes rows instead of appending them, and it removes rows from `tokens` and
// nothing else: policies, feeds, the query log and the audit chain are untouched, so the
// record of who held which credential survives the credentials themselves.
//
// The checkpoint runs first as a precondition, not only afterwards. If another connection
// holds a read snapshot the log cannot be folded, and the old order deleted the rows and
// then reported the checkpoint failure: the operator was told the purge failed while it had
// half happened. Asking the same question before the delete removes the common case — a
// database that is already busy is refused before anything is deleted.
//
// It is a precondition, not an invariant. A reader can take its snapshot at the end of the
// log between the two calls, and then the delete commits while the checkpoint that follows
// it cannot fold: the rows are gone from the table and still modelled in the log. That
// outcome is reported rather than hidden — PurgeLogNotFolded carries the count, `aegisctl
// store purge-credentials` prints `deleted` beside `log_folded: false`, and one further run
// folds the log.
//
// Nothing else in the schema references `tokens`, so this is one statement with no cascade to
// reason about.
func (s *Store) PurgeTokens(ctx context.Context) (int, error) {
	if err := s.Checkpoint(ctx); err != nil {
		return 0, fmt.Errorf("storage: purge credentials: nothing deleted: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM tokens`)
	if err != nil {
		return 0, fmt.Errorf("storage: purge credentials: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("storage: purge credentials: %w", err)
	}
	if err := s.Checkpoint(ctx); err != nil {
		return int(n), &PurgeLogNotFolded{Deleted: int(n), Err: err}
	}
	return int(n), nil
}

// Integrity is SQLite's own verdict on a database file plus the row counts that tell an
// operator whether the store they are looking at is the one they meant to look at. It is what
// `aegisctl store check` prints, and it is the check to run on a backup before restoring from
// it.
type Integrity struct {
	Verdict  string `json:"integrity"`
	Tokens   int64  `json:"tokens"`
	Policies int64  `json:"policies"`
	Queries  int64  `json:"queries"`
	Audit    int64  `json:"audit"`
}

// Integrity runs SQLite's integrity check and counts the four tables an operator judges a
// recovery by. It does not migrate and does not write: a backup is checked as it is, so the
// answer describes the file that was copied rather than the file that would be convenient.
func (s *Store) Integrity(ctx context.Context) (Integrity, error) {
	var out Integrity
	if err := s.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&out.Verdict); err != nil {
		return Integrity{}, fmt.Errorf("storage: integrity check: %w", err)
	}
	for _, c := range []struct {
		table string
		into  *int64
	}{
		{"tokens", &out.Tokens},
		{"policies", &out.Policies},
		{"query_log", &out.Queries},
		{"audit_log", &out.Audit},
	} {
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+c.table).Scan(c.into); err != nil {
			return Integrity{}, fmt.Errorf("storage: count %s: %w", c.table, err)
		}
	}
	return out, nil
}

// RestoreFrom replaces the database at dbPath with the contents of src and returns the verdict
// it read out of src on the way. src is normally a backup taken by BackupTo; it may also be a
// file an operator carried off the host, and that file may still have a live `-wal` beside it.
//
// It checks the source before it destroys anything: a recovery that discovers the backup is
// damaged after the live file is gone has traded one broken store for another.
//
// The bytes written are made by SQLite from the same connection the check read through
// (`VACUUM INTO` a temporary name in the destination directory), not by `os.Open` and
// `io.Copy` of the main file. Copying the main file alone while the source has a pending log
// produces a file that passed its integrity check and has no schema, because every row it
// counted was in the log. VACUUM INTO reads one consistent snapshot through that log and
// writes a single self-contained file; the source is read-only throughout, so the operator's
// backup is not modified either.
//
// The replaced database's `-wal` and `-shm`, then the rename. That order is the safe one: a
// crash after the rename and before removing the old log would leave an old log beside a new
// main file, and SQLite would replay it, bringing the old database back with an
// `integrity_check` that says ok. A crash after removing the log and before the rename leaves
// the old main file without its log — the old database, possibly missing its last writes, but
// never a mixture of two databases. The directory is fsynced after the rename so the entry
// change is durable.
func RestoreFrom(ctx context.Context, src, dbPath string) (Integrity, error) {
	// Stat before Open. Opening a path that does not exist does not fail: SQLite creates the
	// file, the integrity check then passes on an empty database, and the restore would
	// replace a live store with nothing — from a typo. It also leaves a stray file at the
	// mistyped path for the next operator to find and believe in.
	if _, err := os.Stat(src); err != nil {
		return Integrity{}, fmt.Errorf("storage: restore: %w", err)
	}
	srcStore, err := openSnapshot(ctx, src)
	if err != nil {
		return Integrity{}, fmt.Errorf("storage: restore: %w", err)
	}
	defer func() { _ = srcStore.Close() }()
	facts, err := srcStore.Integrity(ctx)
	if err != nil {
		return Integrity{}, err
	}
	if facts.Verdict != "ok" {
		return facts, fmt.Errorf("storage: restore: %s failed its integrity check: %s", src, facts.Verdict)
	}

	tmp := dbPath + ".restore"
	// VACUUM INTO refuses to overwrite, so a temp left by an interrupted restore is removed
	// first. It holds the same secret the destination will, so it is created 0600 below.
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return facts, fmt.Errorf("storage: restore: %w", err)
	}
	if _, err := srcStore.db.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		_ = os.Remove(tmp)
		return facts, fmt.Errorf("storage: restore: %w", err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return facts, fmt.Errorf("storage: restore: %w", err)
	}
	// Sync the new file before anything points at it: a rename that survives a power cut
	// while the bytes it points at did not is an empty database with a plausible name.
	if f, err := os.OpenFile(tmp, os.O_RDWR, 0); err != nil {
		_ = os.Remove(tmp)
		return facts, fmt.Errorf("storage: restore: %w", err)
	} else {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return facts, fmt.Errorf("storage: restore: %w", err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp)
			return facts, fmt.Errorf("storage: restore: %w", err)
		}
	}
	// Sidecars first, rename second. See the comment above: an old log must never be in a
	// position to be replayed over the new main file.
	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Remove(sidecar); err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(tmp)
			return facts, fmt.Errorf("storage: restore: %s: %w", sidecar, err)
		}
	}
	if err := os.Rename(tmp, dbPath); err != nil {
		_ = os.Remove(tmp)
		return facts, fmt.Errorf("storage: restore: %w", err)
	}
	if err := syncDir(filepath.Dir(dbPath)); err != nil {
		return facts, fmt.Errorf("storage: restore: %w", err)
	}
	return facts, nil
}

// syncDir flushes a directory entry change. EINVAL means the filesystem does not support the
// call, which is not a failure of the rename that already happened.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) {
		return err
	}
	return nil
}
