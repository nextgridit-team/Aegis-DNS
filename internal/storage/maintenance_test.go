package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
)

// maintenanceStore is a migrated store plus the path of its file, which the maintenance tests
// need: every claim here is about the file on disk, not about a handle.
func maintenanceStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "aegis.db")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return s, path
}

func mustToken(t *testing.T, s *Store, id, agent string) {
	t.Helper()
	if _, err := s.CreateToken(context.Background(), Token{
		ID: id, AgentID: agent, Prefix: "pfx-" + id, SecretHash: "hash-" + id, Scopes: []string{"admin"},
	}); err != nil {
		t.Fatalf("CreateToken %s: %v", id, err)
	}
}

// plainCopy copies one file, the way `cp` would: the main database file and nothing beside it.
func plainCopy(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatalf("open %s: %v", from, err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(to)
	if err != nil {
		t.Fatalf("create %s: %v", to, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy %s: %v", from, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close %s: %v", to, err)
	}
}

// verifyFile opens a database file read of its own and returns the store, so a claim about a
// backup is made against the backup rather than against the source it came from.
func verifyFile(t *testing.T, path string) (Integrity, *Store) {
	t.Helper()
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open %s: %v", path, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	facts, err := s.Integrity(context.Background())
	if err != nil {
		t.Fatalf("Integrity %s: %v", path, err)
	}
	return facts, s
}

// TestPurgeCredentialsEmptiesOnlyTheCredentialTable is the recovery in miniature: the rows go,
// the record of who held them stays, and the deletion is in the main file afterwards rather
// than pending in the log.
func TestPurgeCredentialsEmptiesOnlyTheCredentialTable(t *testing.T) {
	s, path := maintenanceStore(t)
	ctx := context.Background()
	mustToken(t, s, "tok-a", "admin-a")
	mustToken(t, s, "tok-b", "admin-b")
	if _, err := s.CreatePolicy(ctx, PolicyRow{
		ID: "pol-1", Name: "pol-1", Mode: "enforce", Priority: 10, State: "active", Version: 1,
		RulesJSON: "[]", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}
	if _, err := s.RecordQuery(ctx, QueryRow{
		At: time.Now().UTC(), ClientTag: "lab", Name: "kept.example.com", QType: 1, Rcode: 0,
	}); err != nil {
		t.Fatalf("RecordQuery: %v", err)
	}
	if _, err := s.AppendAudit(ctx, audit.Entry{
		ID: "aud-1", At: time.Now().UTC(), ActorID: "admin-a", ActorKind: "agent",
		Transport: "rest", Action: "token.issue", ObjectType: "token", ObjectID: "tok-a",
		Outcome: "allowed",
	}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}

	deleted, err := s.PurgeTokens(ctx)
	if err != nil {
		t.Fatalf("PurgeTokens: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted = %d, want 2", deleted)
	}
	facts, err := s.Integrity(ctx)
	if err != nil {
		t.Fatalf("Integrity: %v", err)
	}
	if facts.Tokens != 0 {
		t.Fatalf("tokens after purge = %d, want 0", facts.Tokens)
	}
	if facts.Policies != 1 || facts.Queries != 1 || facts.Audit != 1 {
		t.Fatalf("purge took more than the credentials: %+v", facts)
	}

	// The point of the checkpoint: a copy of the main file alone now carries the deletion. A
	// purge that left the delete in the log would let the next restore bring the credentials
	// back, which is the failure this whole path exists to avoid.
	copied := filepath.Join(t.TempDir(), "after-purge.db")
	plainCopy(t, path, copied)
	if got, _ := verifyFile(t, copied); got.Tokens != 0 {
		t.Fatalf("a copy of the main file still holds %d credentials: the delete was still in the log", got.Tokens)
	}

	// Idempotent, like revocation: running it twice is not an error and the second run says so.
	deleted, err = s.PurgeTokens(ctx)
	if err != nil {
		t.Fatalf("second PurgeTokens: %v", err)
	}
	if deleted != 0 {
		t.Fatalf("second purge deleted = %d, want 0", deleted)
	}
}

// TestBackupSurvivesAPendingLog is why the backup is taken by SQLite and not by `cp`. With the
// log holding committed frames, a copy of the main file alone is a database that lost its last
// writes; the same moment's backup is a complete one.
func TestBackupSurvivesAPendingLog(t *testing.T) {
	s, path := maintenanceStore(t)
	ctx := context.Background()
	// Checkpoint first, so the main file is a complete database holding zero credentials;
	// everything written after this point lives in the log until something folds it in.
	if err := s.Checkpoint(ctx); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	mustToken(t, s, "tok-a", "admin-a")
	mustToken(t, s, "tok-b", "admin-b")

	dir := t.TempDir()
	// The naive copy an operator makes when the log is not in the picture.
	naive := filepath.Join(dir, "cp.db")
	plainCopy(t, path, naive)
	if got, _ := verifyFile(t, naive); got.Tokens != 0 {
		t.Fatalf("the plain copy saw %d credentials; the test proves nothing unless the log holds them", got.Tokens)
	}

	backup := filepath.Join(dir, "state-backup", "aegis.db")
	size, err := s.BackupTo(ctx, backup)
	if err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	if size <= 0 {
		t.Fatalf("backup size = %d", size)
	}
	// The copy is one file. A restore that needs a -wal beside it is a restore with two
	// chances to take one of them.
	for _, sidecar := range []string{backup + "-wal", backup + "-shm"} {
		if _, err := os.Stat(sidecar); err == nil {
			t.Fatalf("the backup left %s beside it", filepath.Base(sidecar))
		}
	}
	facts, _ := verifyFile(t, backup)
	if facts.Verdict != "ok" {
		t.Fatalf("backup integrity = %q, want ok", facts.Verdict)
	}
	if facts.Tokens != 2 {
		t.Fatalf("backup holds %d credentials, want the 2 that were pending in the log", facts.Tokens)
	}

	// Overwriting an existing backup is refused: a recovery with one fewer copy than the
	// operator believes they have is worse than a command that stops.
	if _, err := s.BackupTo(ctx, backup); err == nil {
		t.Fatal("a second backup to the same path overwrote the first")
	}
}

// TestRestorePutsTheCopyBackAndDropsTheOldLog is the other half of a backup: the restore. The
// credential rows come back exactly as they were at the copy, and the replaced database's log
// is gone — a log left behind would be replayed over a file it never wrote.
func TestRestorePutsTheCopyBackAndDropsTheOldLog(t *testing.T) {
	s, path := maintenanceStore(t)
	ctx := context.Background()
	mustToken(t, s, "tok-a", "admin-a")
	mustToken(t, s, "tok-b", "admin-b")
	backup := filepath.Join(t.TempDir(), "aegis-backup.db")
	if _, err := s.BackupTo(ctx, backup); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	if _, err := s.PurgeTokens(ctx); err != nil {
		t.Fatalf("PurgeTokens: %v", err)
	}
	if got, err := s.CountTokens(ctx); err != nil || got != 0 {
		t.Fatalf("after purge: tokens=%d err=%v", got, err)
	}

	// Close the handle first: a restore replaces the file, and the point is what the next
	// process to open it sees.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	facts, err := RestoreFrom(ctx, backup, path)
	if err != nil {
		t.Fatalf("RestoreFrom: %v", err)
	}
	if facts.Tokens != 2 {
		t.Fatalf("restored copy reports %d credentials, want 2", facts.Tokens)
	}
	for _, sidecar := range []string{path + "-wal", path + "-shm"} {
		if _, err := os.Stat(sidecar); err == nil {
			t.Fatalf("%s survived the restore", filepath.Base(sidecar))
		}
	}
	restored, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open restored: %v", err)
	}
	defer func() { _ = restored.Close() }()
	// Migrate is what marks a freshly opened handle ready for the repository calls, and a
	// restore does not change the schema, so running it here is the same no-op a daemon
	// start does before it serves.
	facts, err = restored.Integrity(ctx)
	if err != nil {
		t.Fatalf("Integrity after restore: %v", err)
	}
	if facts.Verdict != "ok" || facts.Tokens != 2 {
		t.Fatalf("restored store: %+v, want integrity ok with 2 credentials", facts)
	}
}

// TestRestoreCopiesWhatItChecked covers the source shapes a restore is handed. A source with a
// live `-wal` used to pass the integrity check (which reads through the log) and then be
// copied as its main file alone, producing a store with no schema and none of the rows the
// check counted. Every shape must restore the two credentials the check reported.
func TestRestoreCopiesWhatItChecked(t *testing.T) {
	ctx := context.Background()
	// One store supplies three source shapes, taken at the same moment: two credentials
	// pending in the log.
	s, path := maintenanceStore(t)
	if err := s.Checkpoint(ctx); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	mustToken(t, s, "tok-a", "admin-a")
	mustToken(t, s, "tok-b", "admin-b")
	if !hasLiveLog(path) {
		t.Fatalf("the test proves nothing without a non-empty -wal beside %s", filepath.Base(path))
	}

	dir := t.TempDir()
	// 1. A main file plus a non-empty log, the shape of a file carried off the host.
	carried := filepath.Join(dir, "carried.db")
	plainCopy(t, path, carried)
	plainCopy(t, path+"-wal", carried+"-wal")
	// 2. A bare main file with no sidecars: a checkpoint folds the log first, so the main
	// file is complete on its own.
	if err := s.Checkpoint(ctx); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	bare := filepath.Join(dir, "bare.db")
	plainCopy(t, path, bare)
	// 3. A copy made by SQLite, the shape BackupTo produces.
	vacuum := filepath.Join(dir, "vacuum.db")
	if _, err := s.BackupTo(ctx, vacuum); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}

	for _, tc := range []struct {
		name string
		src  string
	}{
		{"pending log", carried},
		{"bare main file", bare},
		{"vacuum copy", vacuum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "aegis.db")
			facts, err := RestoreFrom(ctx, tc.src, target)
			if err != nil {
				t.Fatalf("RestoreFrom: %v", err)
			}
			if facts.Verdict != "ok" || facts.Tokens != 2 {
				t.Fatalf("restore reported %+v, want ok with 2 credentials", facts)
			}
			got, restored := verifyFile(t, target)
			if got.Verdict != "ok" || got.Tokens != 2 {
				t.Fatalf("restored store: %+v, want ok with the 2 credentials the check counted", got)
			}
			_ = restored.Close()
		})
	}
}

// TestRestoreLeavesTheSourceUntouched: restoring from an operator's backup is a read. Neither
// its bytes nor its mtime may change, and no sidecar may be created beside it.
func TestRestoreLeavesTheSourceUntouched(t *testing.T) {
	ctx := context.Background()
	s, _ := maintenanceStore(t)
	mustToken(t, s, "tok-a", "admin-a")
	backup := filepath.Join(t.TempDir(), "aegis-backup.db")
	if _, err := s.BackupTo(ctx, backup); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	before, err := os.Stat(backup)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	beforeBytes, err := os.ReadFile(backup)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}

	target := filepath.Join(t.TempDir(), "aegis.db")
	if _, err := RestoreFrom(ctx, backup, target); err != nil {
		t.Fatalf("RestoreFrom: %v", err)
	}

	after, err := os.Stat(backup)
	if err != nil {
		t.Fatalf("stat backup after restore: %v", err)
	}
	afterBytes, err := os.ReadFile(backup)
	if err != nil {
		t.Fatalf("read backup after restore: %v", err)
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || string(afterBytes) != string(beforeBytes) {
		t.Fatalf("the restore modified its source: %d bytes -> %d bytes, mtime %s -> %s",
			before.Size(), after.Size(), before.ModTime(), after.ModTime())
	}
	for _, sidecar := range []string{backup + "-wal", backup + "-shm"} {
		if _, err := os.Stat(sidecar); err == nil {
			t.Fatalf("the restore left %s beside its source", filepath.Base(sidecar))
		}
	}
}

// TestRestoreRemovesSidecarsBeforeTheRename is the crash ordering. The check is made to fail
// by putting a non-empty directory where the replaced log belongs: the restore must stop
// before the rename, leaving the old main file exactly as it was. The reverse order renames
// first and then fails, so the new file sits beside the old log — the state a crash in that
// window would leave, replayed on the next start.
func TestRestoreRemovesSidecarsBeforeTheRename(t *testing.T) {
	ctx := context.Background()
	s, path := maintenanceStore(t)
	mustToken(t, s, "tok-a", "admin-a")
	backup := filepath.Join(t.TempDir(), "aegis-backup.db")
	if _, err := s.BackupTo(ctx, backup); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// A closed store may leave a log behind; clear it, then make removing the log impossible.
	for _, sidecar := range []string{path + "-wal", path + "-shm"} {
		if err := os.Remove(sidecar); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("clear %s: %v", sidecar, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(path+"-wal", "not-empty"), 0o700); err != nil {
		t.Fatalf("make the sidecar removal fail: %v", err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat live store: %v", err)
	}

	if _, err := RestoreFrom(ctx, backup, path); err == nil {
		t.Fatal("the restore replaced the database although it could not remove the old log")
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat live store after the refusal: %v", err)
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("the live file was replaced before the sidecars were removed: %d bytes -> %d bytes",
			before.Size(), after.Size())
	}
}

// TestCheckDoesNotTouchTheFile: checking a backup is the first thing an operator does with one,
// possibly in a directory they cannot write. The read must not create `-shm`/`-wal`, change a
// byte or an mtime, and must succeed with the directory mounted read-only.
func TestCheckDoesNotTouchTheFile(t *testing.T) {
	ctx := context.Background()
	s, _ := maintenanceStore(t)
	mustToken(t, s, "tok-a", "admin-a")
	dir := t.TempDir()
	backup := filepath.Join(dir, "aegis-backup.db")
	if _, err := s.BackupTo(ctx, backup); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	before, err := os.Stat(backup)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	beforeBytes, err := os.ReadFile(backup)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}

	readOnly, err := OpenReadOnly(ctx, backup)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	facts, err := readOnly.Integrity(ctx)
	if err != nil {
		t.Fatalf("Integrity: %v", err)
	}
	if err := readOnly.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if facts.Verdict != "ok" || facts.Tokens != 1 {
		t.Fatalf("check reported %+v, want ok with 1 credential", facts)
	}
	after, err := os.Stat(backup)
	if err != nil {
		t.Fatalf("stat backup after check: %v", err)
	}
	afterBytes, err := os.ReadFile(backup)
	if err != nil {
		t.Fatalf("read backup after check: %v", err)
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || string(afterBytes) != string(beforeBytes) {
		t.Fatalf("the check modified the file it reported on: %d bytes -> %d bytes, mtime %s -> %s",
			before.Size(), after.Size(), before.ModTime(), after.ModTime())
	}
	for _, sidecar := range []string{backup + "-wal", backup + "-shm"} {
		if _, err := os.Stat(sidecar); err == nil {
			t.Fatalf("the check created %s", filepath.Base(sidecar))
		}
	}

	// And the same read on a directory with no write permission: what a backup on a
	// read-only mount looks like.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	ro, err := OpenReadOnly(ctx, backup)
	if err != nil {
		t.Fatalf("OpenReadOnly in a read-only directory: %v", err)
	}
	defer func() { _ = ro.Close() }()
	if _, err := ro.Integrity(ctx); err != nil {
		t.Fatalf("Integrity in a read-only directory: %v", err)
	}
}

// TestPurgeRefusesBeforeItDeletes: with a reader holding a snapshot the log cannot be folded.
// The purge must find that out before the delete, so a refused purge leaves every credential
// where it was rather than deleting them and reporting only the checkpoint failure.
func TestPurgeRefusesBeforeItDeletes(t *testing.T) {
	ctx := context.Background()
	s, path := maintenanceStore(t)
	mustToken(t, s, "tok-a", "admin-a")
	mustToken(t, s, "tok-b", "admin-b")

	reader, err := OpenReadOnly(ctx, path)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer func() { _ = reader.Close() }()
	tx, err := reader.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	var held int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tokens`).Scan(&held); err != nil {
		t.Fatalf("hold a read snapshot: %v", err)
	}
	if held != 2 {
		t.Fatalf("reader sees %d credentials, want 2", held)
	}

	deleted, err := s.PurgeTokens(ctx)
	if err == nil {
		t.Fatal("purge succeeded while a reader held the log open")
	}
	if deleted != 0 {
		t.Fatalf("purge deleted %d credentials and then failed; a refused purge must delete nothing", deleted)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close reader: %v", err)
	}

	if facts, err := s.Integrity(ctx); err != nil || facts.Tokens != 2 {
		t.Fatalf("after the refused purge: %+v, %v; want the 2 credentials still there", facts, err)
	}
	if deleted, err := s.PurgeTokens(ctx); err != nil || deleted != 2 {
		t.Fatalf("purge after the reader left: deleted=%d err=%v, want 2", deleted, err)
	}
}

// TestRestoreRefusesAMissingCopy covers the typo. Opening a path that does not exist does not
// fail — SQLite creates the file — so a restore given the wrong --from would otherwise take its
// integrity verdict from an empty database and replace the live store with nothing, leaving a
// stray file where the operator mistyped.
func TestRestoreRefusesAMissingCopy(t *testing.T) {
	s, path := maintenanceStore(t)
	ctx := context.Background()
	mustToken(t, s, "tok-a", "admin-a")
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat live store: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "aegis-backup-20261209.db")
	if _, err := RestoreFrom(ctx, missing, path); err == nil {
		t.Fatal("restore from a path that does not exist was accepted")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused restore created %s anyway", filepath.Base(missing))
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat live store after the refusal: %v", err)
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("the live store changed: %d bytes -> %d bytes", before.Size(), after.Size())
	}
}

// TestBackupIsReadableOnlyByItsOwner is the guard on the copy's mode. A backup holds every
// credential digest and the whole audit chain; a file that VACUUM INTO creates with the process
// umask is a file any local user can read, and a recovery procedure that says "copy it somewhere
// safe" is not a permission model.
func TestBackupIsReadableOnlyByItsOwner(t *testing.T) {
	s, _ := maintenanceStore(t)
	mustToken(t, s, "tok-a", "admin-a")
	dest := filepath.Join(t.TempDir(), "aegis-backup.db")
	if _, err := s.BackupTo(context.Background(), dest); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	fi, err := os.Stat(dest)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Fatalf("backup mode = %o, want 600: the copy carries the credential table", mode)
	}
}

// TestRestoreRefusesACorruptCopyAndLeavesTheLiveStoreAlone is the refusal both verbs depend on.
// A truncated copy must be refused before the live file is touched, with a message that names
// the copy, and the replace must leave nothing behind — no half-written .restore, no changed
// bytes, no changed mtime.
func TestRestoreRefusesACorruptCopyAndLeavesTheLiveStoreAlone(t *testing.T) {
	s, path := maintenanceStore(t)
	ctx := context.Background()
	for _, id := range []string{"tok-a", "tok-b", "tok-c"} {
		mustToken(t, s, id, "admin-"+id)
	}
	// Real stores have pages of rows, not three rows on one page: a copy is damaged by a torn
	// page in the middle of a table, so the fixture has enough rows to have a middle.
	if _, err := s.DB().ExecContext(ctx, `CREATE TABLE filler (id INTEGER PRIMARY KEY, v BLOB)`); err != nil {
		t.Fatalf("create filler: %v", err)
	}
	blob := bytes.Repeat([]byte("aegis"), 100)
	for i := 0; i < 400; i++ {
		if _, err := s.DB().ExecContext(ctx, `INSERT INTO filler (v) VALUES (?)`, blob); err != nil {
			t.Fatalf("insert filler row: %v", err)
		}
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// A good backup first, then the copy an operator finds after a half-finished transfer.
	good := filepath.Join(t.TempDir(), "good.db")
	backupSource, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := backupSource.BackupTo(ctx, good); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	_ = backupSource.Close()
	corrupt := corruptCopyThatFailsIntegrity(t, good)

	// The check refuses it on its own, so an operator learns before the restore.
	checked, err := OpenReadOnly(ctx, corrupt)
	if err != nil {
		t.Fatalf("the copy should still open so the check can report on it: %v", err)
	}
	defer func() { _ = checked.Close() }()
	if facts, err := checked.Integrity(ctx); err == nil && facts.Verdict == "ok" {
		t.Fatal("store check passed a copy whose pages are damaged")
	}

	before, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat live: %v", err)
	}
	beforeSum := fileSHA(t, path)

	_, err = RestoreFrom(ctx, corrupt, path)
	if err == nil {
		t.Fatal("restore accepted a truncated backup")
	}
	// The message has to say what was wrong with the copy. A restore that fails later, in
	// VACUUM or in the rename, tells the operator nothing about the file they were handed,
	// and the temp file it leaves is the one they will try next.
	if !strings.Contains(err.Error(), "failed its integrity check") || !strings.Contains(err.Error(), corrupt) {
		t.Fatalf("restore refused the copy without saying why: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat live after the refusal: %v", err)
	}
	if !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
		t.Fatalf("the live store was touched by a refused restore: %d bytes -> %d bytes", before.Size(), after.Size())
	}
	if fileSHA(t, path) != beforeSum {
		t.Fatal("the live store's bytes changed under a refused restore")
	}
	if _, err := os.Stat(path + ".restore"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused restore left %s beside the live store", filepath.Base(path)+".restore")
	}

	// And the live store still opens, with its credentials where they were: "untouched" means
	// usable, not merely identical.
	live, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open the live store after the refusal: %v", err)
	}
	defer func() { _ = live.Close() }()
	facts, err := live.Integrity(ctx)
	if err != nil {
		t.Fatalf("integrity of the live store after the refusal: %v", err)
	}
	if facts.Tokens != 3 {
		t.Fatalf("live store holds %d credentials after a refused restore, want 3", facts.Tokens)
	}
}

// fileSHA is the file's digest, read the way an operator checks a copy with sha256sum.
func fileSHA(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

// corruptCopyThatFailsIntegrity writes a copy of src whose pages are damaged but which SQLite
// still opens, which is the case that separates a verdict check from a ping: a truncated file
// fails at open, while a store with a torn page opens, reports, and would otherwise be served.
// The offset is found by experiment rather than chosen, because free pages are not damaged by
// writing over them.
func corruptCopyThatFailsIntegrity(t *testing.T, src string) string {
	t.Helper()
	ctx := context.Background()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	dest := filepath.Join(t.TempDir(), "corrupt.db")
	for off := int64(12288); off+1024 < int64(len(data)); off += 4096 {
		damaged := append([]byte(nil), data...)
		for i := off + 32; i < off+1024; i++ {
			damaged[i] = 0xFF
		}
		if err := os.WriteFile(dest, damaged, 0o600); err != nil {
			t.Fatalf("write %s: %v", dest, err)
		}
		ro, err := OpenReadOnly(ctx, dest)
		if err != nil {
			continue // this offset broke the header or a page the opener needs
		}
		facts, err := ro.Integrity(ctx)
		_ = ro.Close()
		if err == nil && facts.Verdict != "ok" {
			return dest
		}
	}
	t.Fatalf("could not damage a copy of %s in a way its checker reports", src)
	return ""
}
