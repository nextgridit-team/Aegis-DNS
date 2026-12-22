package storage

// The domain-clients read's plan is part of its contract: issue #59's answer runs at incident
// time, and the review of the first cut found the record claiming an index the widened arm
// never seeks. These assertions make the record mechanical - what the statement does is
// asserted with EXPLAIN QUERY PLAN, not restated in prose that can drift from the SQL. On the
// store this product builds (migrated, no statistics), the exact arm seeks query_log_name on
// name = ? and the window; the subdomain arm's %.domain LIKE has no literal prefix to seek, so
// it cannot use that index at all and the planner bounds it to the window over query_log_at
// instead - one window-bounded pass, the same cost class as QueryStats over the same window.
// Nothing in the product runs ANALYZE, but an operator's hand-run statistics change the
// planner's choices (the widened arm walks query_log_client to satisfy GROUP BY client_id), so
// the analyzed store pins the invariant from that side too: whatever the planner picks for the
// widened arm, it never picks the name index.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDomainClientsQueryPlanIsPinned(t *testing.T) {
	s, _ := testStore(t)
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	until := base.Add(time.Hour)

	// The store the product builds: migrated, no sqlite_stat1.
	exact, exactArgs := domainClientsSQL(DomainClientsFilter{Domain: "example.test", Subdomains: false, Since: base, Until: until}, until, 11)
	assertOuterStep(t, s, "exact arm, fresh store", exact, exactArgs...)
	widened, widenedArgs := domainClientsSQL(DomainClientsFilter{Domain: "example.test", Subdomains: true, Since: base, Until: until}, until, 11)
	outer := assertOuterStep(t, s, "widened arm, fresh store", widened, widenedArgs...)
	if !strings.Contains(outer, "at>? AND at<?") {
		t.Fatalf("fresh widened arm plan = %q, want the walk bounded to the window", outer)
	}

	// The store an operator leaves behind after a hand-run ANALYZE: populated, with statistics.
	ctx := context.Background()
	for i := 0; i < 50; i++ {
		if _, err := s.RecordQuery(ctx, QueryRow{
			At: base.Add(time.Duration(i) * time.Minute), ClientID: fmt.Sprintf("client-%d", i%7),
			ClientTag: "lab", Name: fmt.Sprintf("n%d.example.test", i%3), QType: 1, Rcode: 0,
			Action: "nxdomain", Generation: 1, Upstream: "", ElapsedUS: 100,
		}); err != nil {
			t.Fatalf("record query %d: %v", i, err)
		}
	}
	if _, err := s.DB().ExecContext(ctx, "ANALYZE"); err != nil {
		t.Fatalf("analyze: %v", err)
	}
	assertOuterStep(t, s, "exact arm, analyzed store", exact, exactArgs...)
	// Observed here: the planner walks query_log_client (rows arrive in client order, so
	// GROUP BY needs no temp tree). The claim under test is the negative one the first cut got
	// wrong - a %.domain LIKE never seeks the name index - plus the positive one that the
	// outer step is an index walk, not a table scan without an index.
	outer = assertOuterStep(t, s, "widened arm, analyzed store", widened, widenedArgs...)
	if !strings.Contains(outer, "USING INDEX query_log_") {
		t.Fatalf("analyzed widened arm plan = %q, want an index-driven outer step", outer)
	}
}

// assertOuterStep explains one arm of the statement, returns the outer loop's step over
// query_log, and enforces the two claims that hold in every planner state: the exact arm
// seeks query_log_name on the name and the window, and the widened arm never touches
// query_log_name.
func assertOuterStep(t *testing.T, s *Store, label, query string, args ...any) string {
	t.Helper()
	rows, err := s.DB().QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("%s: explain: %v", label, err)
	}
	defer func() { _ = rows.Close() }()
	var outer []string
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			t.Fatalf("%s: scan plan row: %v", label, err)
		}
		// Top-level steps only: the correlated tag subquery reports its own root and its
		// steps hang below it, so parent 0 and no "SUBQUERY" marker is the outer statement.
		if parent == 0 && !strings.Contains(detail, "SUBQUERY") {
			outer = append(outer, detail)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("%s: plan rows: %v", label, err)
	}
	var step string
	for _, d := range outer {
		if strings.Contains(d, "query_log") {
			step = d
			break
		}
	}
	if step == "" {
		t.Fatalf("%s: no outer step over query_log in %v", label, outer)
	}
	if strings.Contains(label, "exact arm") {
		if !strings.Contains(step, "USING INDEX query_log_name") || !strings.Contains(step, "name=?") {
			t.Fatalf("%s: outer step = %q, want a query_log_name seek on name = ?", label, step)
		}
	} else if strings.Contains(step, "query_log_name") {
		t.Fatalf("%s: outer step = %q, but a wildcard-prefixed LIKE has no literal prefix to seek; the name index is out of reach", label, step)
	}
	return step
}
