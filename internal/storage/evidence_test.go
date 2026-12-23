package storage

// Tests for the evidence store: the intake key that makes a resend a duplicate rather
// than a second row, the bounded prune that never widens past the batch it selected and
// never orphans an entity row, and the retention state's evidence boundary.

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// mustEvidence stores one valid record with the caller's overrides applied, so each
// test names only the fields it cares about.
// evidenceSeq hands each stored row a distinct id, so a refused insert can only be
// refused by the intake key - the pair - never by an id collision.
var evidenceSeq int64

func mustEvidence(t *testing.T, s *Store, source, eventID string, mutate func(*EvidenceRow)) bool {
	t.Helper()
	r := EvidenceRow{
		ID: fmt.Sprintf("ev_test_%d", atomic.AddInt64(&evidenceSeq, 1)), Source: source, EventID: eventID,
		Time: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC),
		Type: "alert", Severity: "high",
		StoredAt: time.Date(2026, 12, 22, 9, 5, 0, 0, time.UTC),
		Entities: []EvidenceEntityRow{{Type: "domain", Value: "malware.evidence.test"}},
	}
	if mutate != nil {
		mutate(&r)
	}
	created, err := s.InsertEvidence(context.Background(), r)
	if err != nil {
		t.Fatalf("InsertEvidence %s: %v", eventID, err)
	}
	return created
}

func TestEvidenceIntakeKeyRefusesTheSecondRow(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if !mustEvidence(t, s, "edr", "edr-event-1", nil) {
		t.Fatal("the first record of a pair was reported as a duplicate")
	}
	// The same pair under a different row id is still the same intake key: the table
	// refuses the second row, and the caller reads that as a duplicate verdict.
	if mustEvidence(t, s, "edr", "edr-event-1", nil) {
		t.Fatal("a resend of a held pair stored a second row")
	}
	// A different event id, or a different source with the same id, is a new record:
	// the key is the pair, not either half alone.
	if !mustEvidence(t, s, "edr", "edr-event-2", nil) {
		t.Fatal("a new event id under the same source was refused")
	}
	if !mustEvidence(t, s, "waf", "edr-event-1", nil) {
		t.Fatal("the same event id under a different source was refused")
	}

	count := 0
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM evidence").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 3 {
		t.Fatalf("evidence rows = %d, want 3: the intake key must refuse exactly the repeated pair", count)
	}
}

func TestEvidenceEntitiesFollowTheirRecord(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()

	if !mustEvidence(t, s, "firewall", "fw-1", func(r *EvidenceRow) {
		r.Entities = []EvidenceEntityRow{
			{Type: "client", Value: "192.0.2.10"},
			{Type: "domain", Value: "blocked.evidence.test"},
			{Type: "url", Value: "https://blocked.evidence.test/payload"},
		}
	}) {
		t.Fatal("first insert of a fresh pair must store")
	}

	res, err := s.PruneEvidence(ctx, time.Date(2026, 12, 22, 9, 5, 0, 0, time.UTC).Add(time.Second), 10)
	if err != nil {
		t.Fatalf("PruneEvidence: %v", err)
	}
	if res.Deletions != 1 {
		t.Fatalf("deletions = %d, want 1", res.Deletions)
	}
	// The child rows went with the record: an entity row whose evidence_id no longer
	// resolves is a join that quietly loses context, which is worse than no row.
	var orphaned int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM evidence_entities ee
		LEFT JOIN evidence e ON e.id = ee.evidence_id WHERE e.id IS NULL`).Scan(&orphaned); err != nil {
		t.Fatalf("orphan count: %v", err)
	}
	if orphaned != 0 {
		t.Fatalf("orphaned entity rows = %d, want 0", orphaned)
	}
}

func TestEvidencePruneIsBoundedByTheBatch(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		mustEvidence(t, s, "edr", "batch-"+string(rune('a'+i)), func(r *EvidenceRow) {
			r.StoredAt = base.Add(time.Duration(i) * time.Minute)
		})
	}

	// A batch of 2 against 4 due rows deletes exactly 2: the prune is a bounded pass an
	// operator can watch, not a table rewrite that holds the write lock once for everything.
	// The cutoff is strictly older-than (the same rule every target prunes by), so the row
	// stored at exactly the cutoff is not yet due.
	res, err := s.PruneEvidence(ctx, base.Add(4*time.Minute), 2)
	if err != nil {
		t.Fatalf("PruneEvidence: %v", err)
	}
	if res.Deletions != 2 {
		t.Fatalf("deletions = %d, want 2: the batch bound must hold with due rows behind it", res.Deletions)
	}
	count := 0
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM evidence").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 3 {
		t.Fatalf("rows after a bounded prune = %d, want 3", count)
	}

	// The second pass reaches the rest, and a third against the same cutoff is a no-op
	// an operator can read as done.
	res, err = s.PruneEvidence(ctx, base.Add(4*time.Minute), 10)
	if err != nil {
		t.Fatalf("PruneEvidence again: %v", err)
	}
	if res.Deletions != 2 {
		t.Fatalf("second pass deletions = %d, want 2 (the row at the cutoff is not yet due)", res.Deletions)
	}
	res, err = s.PruneEvidence(ctx, base.Add(4*time.Minute), 10)
	if err != nil {
		t.Fatalf("PruneEvidence dry: %v", err)
	}
	if res.Deletions != 0 {
		t.Fatalf("dry pass deletions = %d, want 0", res.Deletions)
	}

	if _, err := s.PruneEvidence(ctx, base, 0); err == nil {
		t.Fatal("a zero batch was accepted: retention without a bound is a table rewrite")
	}
}

func TestRetentionStateReportsTheEvidenceBoundary(t *testing.T) {
	s, _ := testStore(t)
	base := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	mustEvidence(t, s, "edr", "state-1", func(r *EvidenceRow) { r.StoredAt = base })
	mustEvidence(t, s, "edr", "state-2", func(r *EvidenceRow) { r.StoredAt = base.Add(time.Hour) })

	state, err := s.RetentionState(context.Background())
	if err != nil {
		t.Fatalf("RetentionState: %v", err)
	}
	if state.EvidenceOldest == nil || !state.EvidenceOldest.Equal(base) {
		t.Fatalf("evidence_oldest_at = %v, want the earliest stored_at (%s)", state.EvidenceOldest, base)
	}
}
