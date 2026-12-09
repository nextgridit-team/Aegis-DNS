package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestBlockedRulePrintsEveryIdentityField is the refusal's completeness guarantee: the printed
// rule carries every field that decides a rule's identity, including the ones whose value is the
// zero value. Priority 0 is the common case, not an edge — it is the default — so a rule that
// omits it prints byte-identically to a rule the operator already holds at a different priority,
// and the refusal names no difference at all.
func TestBlockedRulePrintsEveryIdentityField(t *testing.T) {
	zero := Rule{
		Pattern: "prio.lab.test", Match: MatchExact, Action: ActionNXDomain,
		Category: "malware", Priority: 0,
	}
	seven := zero
	seven.Priority = 7

	zeroJSON := mustJSON(t, BlockedRuleOf(zero))
	sevenJSON := mustJSON(t, BlockedRuleOf(seven))
	if zeroJSON == sevenJSON {
		t.Fatalf("priority 0 and priority 7 serialise the same rule: %s", zeroJSON)
	}
	if !strings.Contains(zeroJSON, `"priority":0`) {
		t.Fatalf("printed rule omits its zero priority: %s", zeroJSON)
	}

	// Every identity field is present even when empty, so a reader never has to infer that an
	// absent field means "zero": clients is the empty list and the time window is null.
	for _, field := range []string{`"pattern"`, `"match"`, `"action"`, `"category"`, `"clients"`, `"priority"`, `"not_before"`, `"not_after"`} {
		if !strings.Contains(zeroJSON, field) {
			t.Errorf("printed rule omits %s: %s", field, zeroJSON)
		}
	}
	if !strings.Contains(zeroJSON, `"clients":[]`) {
		t.Errorf("printed rule does not print an empty client scope as []: %s", zeroJSON)
	}
	if !strings.Contains(zeroJSON, `"not_before":null`) || !strings.Contains(zeroJSON, `"not_after":null`) {
		t.Errorf("printed rule does not print an absent time window as null: %s", zeroJSON)
	}

	// And the identity the refusal compares by agrees with what it prints: two rules that
	// differ only by zero-versus-nonzero priority are different rules to the comparison too.
	if BlockedRuleOf(zero).BehaviourKey() == BlockedRuleOf(seven).BehaviourKey() {
		t.Fatal("priority 0 and priority 7 share a behaviour key")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(raw)
}
