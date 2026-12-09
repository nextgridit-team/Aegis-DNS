package policy

import (
	"errors"
	"strings"
	"testing"
)

// TestRestrictClientsFillsAnUnscopedRule is the policy-level scope reaching a rule that
// carries none: the rule compiles scoped, which is the whole difference between a block on
// one client and a block on everybody.
func TestRestrictClientsFillsAnUnscopedRule(t *testing.T) {
	r := scoped("id", "x.test")
	if err := RestrictClients(&r, []string{"guest", "lab", "guest"}); err != nil {
		t.Fatalf("RestrictClients: %v", err)
	}
	if got := strings.Join(r.Clients, ","); got != "guest,lab" {
		t.Fatalf("clients = %q, want \"guest,lab\" (sorted, one entry per tag)", got)
	}
}

// TestRestrictClientsNeverWidensTheRule is the composition rule: a policy narrowed to one
// client cannot re-scope one of its rules to another, and the intersection is sorted so the
// canonical encoding — and the rule id derived from it — does not depend on list order.
func TestRestrictClientsNeverWidensTheRule(t *testing.T) {
	r := scoped("id", "x.test", "staff", "guest")
	if err := RestrictClients(&r, []string{"guest", "contractor"}); err != nil {
		t.Fatalf("RestrictClients: %v", err)
	}
	if got := strings.Join(r.Clients, ","); got != "guest" {
		t.Fatalf("clients = %q, want \"guest\"", got)
	}
}

// TestRestrictClientsRefusesAnEmptyIntersection: a rule left with no scope at all would be a
// block that can never fire, which reads exactly like a working one.
func TestRestrictClientsRefusesAnEmptyIntersection(t *testing.T) {
	r := scoped("id", "x.test", "staff")
	err := RestrictClients(&r, []string{"guest"})
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *policy.ValueError", err)
	}
	if !strings.Contains(ve.Reason, "staff") || !strings.Contains(ve.Reason, "guest") {
		t.Fatalf("reason = %q, want both scopes named", ve.Reason)
	}
	if got := strings.Join(r.Clients, ","); got != "staff" {
		t.Fatalf("rule was rewritten to %q on a refusal", got)
	}
}

// TestRestrictClientsWithoutAScopeLeavesTheRuleAlone is the unchanged case: a policy that
// declares no client_ids changes nothing about the rules it carries.
func TestRestrictClientsWithoutAScopeLeavesTheRuleAlone(t *testing.T) {
	r := scoped("id", "x.test")
	if err := RestrictClients(&r, nil); err != nil {
		t.Fatalf("RestrictClients: %v", err)
	}
	if len(r.Clients) != 0 {
		t.Fatalf("clients = %v, want none", r.Clients)
	}
}
