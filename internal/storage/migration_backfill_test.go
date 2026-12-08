package storage

// The backfill proof for 00008. The migration adds `expired_announced_at`, and a database that
// upgrades carries rows the pre-00008 sweep already handled: announced on the bus, then stamped
// `expired_notified_at`. Without the backfill those rows keep `announced NULL / notified set` for
// ever, which is the exact pair the new code leaves behind when an announcement was lost — a
// monitoring query reading the two together would call every historical expiry an active failure
// that never resolves.
//
// The test seeds the row at the version the migration is written against (00007), runs the real
// migration, and reads the column back. Nothing is fabricated with an UPDATE of its own.

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
)

func TestExpiryAnnouncedBackfill(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "aegis.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	// Stop where a deployment stands when 00008 first runs: the schema has the notified marker
	// and no announcement marker.
	goose.SetBaseFS(migrations)
	if err := goose.SetDialect("sqlite3"); err != nil {
		t.Fatalf("dialect: %v", err)
	}
	if err := goose.UpToContext(ctx, s.db, "migrations", 7); err != nil {
		t.Fatalf("migrate to 00007: %v", err)
	}

	expired := formatTime(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC))
	notifiedAt := formatTime(time.Date(2026, 12, 1, 9, 0, 30, 0, time.UTC))
	// One row the old sweep handled: the event was published, then the notified stamp was
	// written. Under the old ordering announced precedes notified, so this row was announced.
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO policies (id, name, mode, rules_json, state, created_at, updated_at,
		                      expires_at, expired_notified_at)
		VALUES ('pol-old', 'old', 'enforce', '[]', 'active', ?, ?, ?, ?)`,
		expired, expired, expired, notifiedAt); err != nil {
		t.Fatalf("seed the pre-upgrade expiry: %v", err)
	}
	// One row past its deadline that the old sweep never reached: nothing to backfill.
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO policies (id, name, mode, rules_json, state, created_at, updated_at, expires_at)
		VALUES ('pol-due', 'due', 'enforce', '[]', 'active', ?, ?, ?)`,
		expired, expired, expired); err != nil {
		t.Fatalf("seed the unhandled expiry: %v", err)
	}

	// The migration under test, through the normal path (which also marks the store ready).
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate to head: %v", err)
	}

	var announced, notified sql.NullString
	if err := s.db.QueryRowContext(ctx, `
		SELECT expired_announced_at, expired_notified_at FROM policies WHERE id = 'pol-old'`).
		Scan(&announced, &notified); err != nil {
		t.Fatalf("read the backfilled row: %v", err)
	}
	if !notified.Valid || notified.String != notifiedAt {
		t.Fatalf("the notified stamp moved: %v, want %s", notified, notifiedAt)
	}
	if !announced.Valid {
		t.Fatalf("the pre-upgrade expiry still reads announced NULL with notified set: the " +
			"backfill did not run, and every monitoring query over the pair reports a failure " +
			"that can never clear")
	}
	if announced.String != notifiedAt {
		t.Fatalf("announced = %q, want the notified stamp %q: a pre-upgrade row was announced "+
			"before it was notified, and the notified stamp is the latest time it could have been",
			announced.String, notifiedAt)
	}

	// The unhandled row keeps both markers NULL and is still due, so the sweep announces it on
	// the first tick after the upgrade like any other expiry.
	if err := s.db.QueryRowContext(ctx, `
		SELECT expired_announced_at, expired_notified_at FROM policies WHERE id = 'pol-due'`).
		Scan(&announced, &notified); err != nil {
		t.Fatalf("read the unhandled row: %v", err)
	}
	if announced.Valid || notified.Valid {
		t.Fatalf("the backfill stamped a row the old sweep never handled: announced=%v notified=%v",
			announced, notified)
	}
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	due, err := s.ExpiredPolicies(ctx, now)
	if err != nil {
		t.Fatalf("ExpiredPolicies: %v", err)
	}
	if len(due) != 1 || due[0].ID != "pol-due" || due[0].Announced {
		t.Fatalf("due = %+v, want exactly [pol-due] with Announced false: the backfilled row is "+
			"finished by its notified stamp and the unhandled one is not finished at all", due)
	}
}

// TestAnnouncedIsNotTheCompletionPredicate is the "still due" caveat beside the backfill. A row
// can carry expired_notified_at while the publication never succeeded — the earliest sweep build
// announced and stamped without republishing — and such a row is still due: the expiry never
// reached the resolver. The migration
// cannot tell it from a published one (the stamp carries no provenance) and deliberately does not
// clear the stamp, so what must hold is that `expired_announced_at` is never read as "done": the
// due query keys on `expired_notified_at` alone, and an announced row whose publication is still
// pending stays in it.
func TestAnnouncedIsNotTheCompletionPredicate(t *testing.T) {
	ctx := context.Background()
	s, _ := testStore(t)
	past := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO policies (id, name, mode, rules_json, state, created_at, updated_at,
		                      expires_at, expired_announced_at)
		VALUES ('pol-announced', 'a', 'enforce', '[]', 'active', ?, ?, ?, ?)`,
		formatTime(past), formatTime(past), formatTime(past), formatTime(past)); err != nil {
		t.Fatalf("seed: %v", err)
	}
	due, err := s.ExpiredPolicies(ctx, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ExpiredPolicies: %v", err)
	}
	if len(due) != 1 || due[0].ID != "pol-announced" || !due[0].Announced {
		t.Fatalf("due = %+v, want [pol-announced] announced=true: an announcement is not a "+
			"publication, and the due query must not read the announcement marker as completion",
			due)
	}
}
