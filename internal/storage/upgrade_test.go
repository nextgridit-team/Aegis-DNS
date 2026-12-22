package storage

// Tests for the two cross-version facts an upgrade depends on: a store written by an older
// release is carried forward without loss, and a store written by a newer one is refused
// instead of being served. Both drive the real migration files, and both build the old shape
// with goose itself rather than with a hand-copied schema that would drift from the history.

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
)

// storeAtMigration opens a fresh store and brings the schema to exactly version v, as the
// release that shipped v would have left it. It returns a Store whose ready flag is set, so
// the repository's own writes can author the state the upgrade has to carry.
func storeAtMigration(t *testing.T, v int64) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "aegis.db")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	goose.SetBaseFS(migrations)
	if err := goose.SetDialect("sqlite3"); err != nil {
		t.Fatalf("SetDialect: %v", err)
	}
	if err := goose.UpToContext(context.Background(), s.db, "migrations", v); err != nil {
		t.Fatalf("UpTo %d: %v", v, err)
	}
	got, err := schemaVersion(context.Background(), s.db)
	if err != nil {
		t.Fatalf("schemaVersion: %v", err)
	}
	if got != v {
		t.Fatalf("schema version = %d, want %d", got, v)
	}
	// The build that wrote a v8 store had no newer tables; Migrate is what sets this in a
	// real start, and these tests are standing in for that build's process.
	s.ready = true
	return s, path
}

// authorState writes the four things an operator would have on a store before an upgrade: a
// credential, a policy, a feed and a run of audit entries that form a chain.
func authorState(t *testing.T, s *Store) (tokens, policies, feeds, auditEntries int) {
	t.Helper()
	ctx := context.Background()
	for _, tok := range []Token{
		{ID: "tok-old-a", AgentID: "old-a", Prefix: "pfx-old-a", SecretHash: "hash-old-a", Scopes: []string{"admin"}},
		{ID: "tok-old-b", AgentID: "old-b", Prefix: "pfx-old-b", SecretHash: "hash-old-b", Scopes: []string{"read"}},
	} {
		if _, err := s.CreateToken(ctx, tok); err != nil {
			t.Fatalf("CreateToken: %v", err)
		}
	}
	now := time.Now().UTC()
	if _, err := s.DB().ExecContext(ctx, `
		INSERT INTO policies (id, name, mode, priority, rules_json, state, version,
		                      created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"pol_old", "old-block", "enforce", 10, `[{"pattern":"old.synthetic.test","match":"subdomains","action":"nxdomain","source":"manual"}]`,
		"active", 1, "old-admin", formatTime(now), formatTime(now)); err != nil {
		t.Fatalf("insert policy: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `
		INSERT INTO feeds (name, format, source_url, license, terms_url, ack_by, ack_at, class,
		                   enabled, refresh_every, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"old-feed", "hosts", "http://127.0.0.1:1/hosts", "CC0", "https://example.com/terms",
		"agent:old", nil, "malware", 1, 86400, formatTime(now), formatTime(now)); err != nil {
		t.Fatalf("insert feed: %v", err)
	}
	for i := 0; i < 3; i++ {
		// Appended with the shape the v8 build wrote: the current AppendAudit reads the
		// anchor table, which does not exist yet, so this is the old build's write made
		// explicitly rather than through today's code.
		e := audit.Entry{
			ID: "aud_old_" + string(rune('a'+i)), At: now.Add(time.Duration(i) * time.Second),
			ActorID: "old-admin", ActorKind: "agent", Transport: "http", Action: "policy.create",
			ObjectType: "policy", ObjectID: "pol_old", Outcome: "allowed",
		}
		var prev audit.Hash
		var havePrev bool
		var lastSeq int64
		var lastHash string
		err := s.DB().QueryRowContext(ctx, `SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`).
			Scan(&lastSeq, &lastHash)
		if err == nil {
			prev, havePrev = audit.Hash(lastHash), true
		} else if err != sql.ErrNoRows {
			t.Fatalf("read audit head: %v", err)
		}
		e.Seq = lastSeq + 1
		if havePrev {
			p := prev
			e.PrevHash = &p
		}
		e.Hash = audit.ComputeHash(prev, e)
		var prevHash string
		if e.PrevHash != nil {
			prevHash = string(*e.PrevHash)
		}
		if _, err := s.DB().ExecContext(ctx, `
			INSERT INTO audit_log (seq, id, at, actor_id, actor_kind, transport, action,
			                       object_type, object_id, outcome, prev_hash, hash)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			e.Seq, e.ID, formatTime(e.At), e.ActorID, e.ActorKind, e.Transport, e.Action,
			e.ObjectType, e.ObjectID, e.Outcome, prevHash, string(e.Hash)); err != nil {
			t.Fatalf("insert audit row: %v", err)
		}
	}
	facts, err := s.Integrity(ctx)
	if err != nil {
		t.Fatalf("Integrity: %v", err)
	}
	return int(facts.Tokens), int(facts.Policies), 1, int(facts.Audit)
}

// TestAnOlderStoreIsMigratedWithoutLoss is the upgrade rehearsal at the layer that performs it.
// A store left at migration 9 — the head before the webhook tables existed — is opened by the
// current build; goose must take it to head, every row must survive, the audit chain must still
// verify, and the tables migration 10 adds must be usable afterwards.
func TestAnOlderStoreIsMigratedWithoutLoss(t *testing.T) {
	ctx := context.Background()
	old, path := storeAtMigration(t, 9)
	tokens, policies, feeds, auditCount := authorState(t, old)
	before, err := old.AuditRange(ctx, "", "")
	if err != nil {
		t.Fatalf("AuditRange before: %v", err)
	}
	if err := old.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cur, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = cur.Close() }()
	if err := cur.Migrate(ctx); err != nil {
		t.Fatalf("Migrate an 8 store: %v", err)
	}
	version, err := schemaVersion(ctx, cur.db)
	if err != nil {
		t.Fatalf("schemaVersion: %v", err)
	}
	if version != 14 {
		t.Fatalf("schema version after upgrade = %d, want 14", version)
	}
	facts, err := cur.Integrity(ctx)
	if err != nil {
		t.Fatalf("Integrity: %v", err)
	}
	if int(facts.Tokens) != tokens || int(facts.Policies) != policies || int(facts.Audit) != auditCount {
		t.Fatalf("after upgrade tokens/policies/audit = %d/%d/%d, want %d/%d/%d",
			facts.Tokens, facts.Policies, facts.Audit, tokens, policies, auditCount)
	}
	var feedCount int
	if err := cur.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM feeds`).Scan(&feedCount); err != nil {
		t.Fatalf("count feeds: %v", err)
	}
	if feedCount != feeds {
		t.Fatalf("feeds after upgrade = %d, want %d", feedCount, feeds)
	}

	// The chain is not just present, it still verifies, and the verify sees the same entries.
	after, err := cur.AuditRange(ctx, "", "")
	if err != nil {
		t.Fatalf("AuditRange after: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("audit entries after upgrade = %d, want %d", len(after), len(before))
	}
	if broken, intact := audit.VerifyChain(after); !intact {
		t.Fatalf("audit chain broke at %s after the upgrade", broken)
	}
	if after[len(after)-1].Hash != before[len(before)-1].Hash {
		t.Fatalf("audit head changed across the upgrade: %s -> %s", before[len(before)-1].Hash, after[len(after)-1].Hash)
	}

	// Migration 9's tables exist and take a write. A migration that adds tables and stops
	// being usable because the code half-forgot them is not an upgrade.
	if _, err := cur.db.ExecContext(ctx, `SELECT COUNT(*) FROM audit_anchors`); err != nil {
		t.Fatalf("audit_anchors is not usable after the upgrade: %v", err)
	}
	cur.RecordPruneFailure(ctx, TargetAuditLog, time.Now().UTC(), "upgrade-path test")
	var prunes int
	if err := cur.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM retention_prunes`).Scan(&prunes); err != nil {
		t.Fatalf("count retention_prunes: %v", err)
	}
	if prunes != 1 {
		t.Fatalf("retention_prunes rows = %d, want the one just written", prunes)
	}

	// Migration 10's tables are usable too, through the seam that writes them.
	if err := cur.CreateWebhookSubscription(ctx, WebhookSubscriptionRow{
		ID: "whk-upgrade", URL: "https://example.com/hook", EventTypes: []string{"feed.stale"},
		Secret: "whs-upgrade", CreatedBy: "agent:upgrade",
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("webhook_subscriptions is not usable after the upgrade: %v", err)
	}
}

// TestANewerStoreIsRefused is the other direction, and it is the one goose gets wrong on its
// own: `Up` on a database whose recorded version it does not carry reports "no migrations to
// run" and succeeds. A build that accepted that would serve rows whose meaning changed under
// it. The refusal has to name both versions, and it has to leave the store readable.
func TestANewerStoreIsRefused(t *testing.T) {
	ctx := context.Background()
	// The future version is derived from the head, not spelled out: a renumber that moves the
	// head (two open changes taking the same migration number, say) must move this test's
	// premise with it, or the "newer release" stops being newer and the test refuses nothing.
	head, err := headVersion()
	if err != nil {
		t.Fatalf("headVersion: %v", err)
	}
	future := head + 1
	s, path := maintenanceStore(t)
	mustToken(t, s, "tok-a", "admin-a")
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// A release after this one applied a migration this build has never heard of.
	raw, err := sql.Open("sqlite", "file:"+path+dsnPragmas)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO goose_db_version (version_id, is_applied) VALUES (?, 1)`, future); err != nil {
		_ = raw.Close()
		t.Fatalf("record a newer version: %v", err)
	}
	_ = raw.Close()

	cur, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = cur.Close() }()
	err = cur.Migrate(ctx)
	if err == nil {
		t.Fatal("Migrate accepted a store written by a newer release: goose reports no migrations to run and the build would serve it")
	}
	for _, want := range []string{
		fmt.Sprintf("schema version %d", future),
		fmt.Sprintf("head is %d", head),
		"newer release",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not name %q", err, want)
		}
	}
	// The refusal left the store exactly as it was: the credential and every migration row
	// are still there, and nothing after head was invented.
	facts, err := cur.Integrity(ctx)
	if err != nil {
		t.Fatalf("Integrity after the refusal: %v", err)
	}
	if facts.Tokens != 1 {
		t.Fatalf("tokens after the refusal = %d, want 1; the refusal was not read-only", facts.Tokens)
	}
	if version, err := schemaVersion(ctx, cur.db); err != nil || version != future {
		t.Fatalf("schema version after the refusal = %d (%v), want the %d it was refused for", version, err, future)
	}
}

// TestAStoreFromTheDetectionReleaseUpgrades pins the shape every store written by the
// published detection release has: migrations 1 through 10 and 12 applied, with 11 never
// applied, because no release ever carried it — this change first took 11 on a branch that
// did not merge, and moved to 14 after that release published 12. goose refuses to apply a
// migration below one the store already carries, so the hole at 11 is permanent: upgrading
// such a store must step it to 14 without asking it to backfill 11, and a policy written
// by the older release must come through with the no-scope default.
func TestAStoreFromTheDetectionReleaseUpgrades(t *testing.T) {
	ctx := context.Background()
	old, path := storeAtMigration(t, 12)
	now := time.Now().UTC()
	if _, err := old.DB().ExecContext(ctx, `
		INSERT INTO policies (id, name, mode, priority, rules_json, state, version,
		                      created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"pol_old", "old-block", "enforce", 10, `[]`, "active", 1, "old-admin",
		formatTime(now), formatTime(now)); err != nil {
		t.Fatalf("insert policy: %v", err)
	}
	if err := old.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cur, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = cur.Close() }()
	if err := cur.Migrate(ctx); err != nil {
		t.Fatalf("Migrate a schema 12 store: %v", err)
	}
	version, err := schemaVersion(ctx, cur.db)
	if err != nil {
		t.Fatalf("schemaVersion: %v", err)
	}
	if version != 14 {
		t.Fatalf("schema version after upgrade = %d, want 14", version)
	}
	row, err := cur.GetPolicy(ctx, "pol_old")
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	if row.Networks != "" {
		t.Fatalf("networks = %q after the upgrade, want the no-scope default", row.Networks)
	}
}

// TestHeadVersionIsTheHighestMigration is the guard on the constant the refusal compares
// against: the head is read from the embedded files, so a new migration makes the head move
// without anyone editing a number.
func TestHeadVersionIsTheHighestMigration(t *testing.T) {
	head, err := headVersion()
	if err != nil {
		t.Fatalf("headVersion: %v", err)
	}
	if head != 14 {
		t.Fatalf("headVersion = %d, want 14 (migrations/00014_policy_networks.sql)", head)
	}
	for _, name := range []string{"00010_webhooks.sql", "00012_detection.sql", "00014_policy_networks.sql"} {
		if _, err := os.Stat(filepath.Join("migrations", name)); err != nil {
			t.Fatalf("the migration %s is not on disk: %v", name, err)
		}
	}
}
