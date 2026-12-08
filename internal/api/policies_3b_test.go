package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
)

// TestHTTPIdempotentCreate is M3.5 criterion 5 over the wire: the same Idempotency-Key
// returns the first response and writes one policy and one audit entry; a different
// credential's identical key is not replayed.
func TestHTTPIdempotentCreate(t *testing.T) {
	f := newFixture(t)
	body := policyBody("idem-" + strings.Repeat("x", 3))
	headers := map[string]string{"Idempotency-Key": "retry-1"}

	code1, body1, hdr1 := f.doHeaders(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], body, headers)
	if code1 != http.StatusCreated {
		t.Fatalf("first create = %d (%s)", code1, truncate(body1))
	}
	if hdr1.Get("Idempotent-Replayed") != "" {
		t.Fatal("first call reported a replay")
	}
	code2, body2, hdr2 := f.doHeaders(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], body, headers)
	if code2 != http.StatusCreated {
		t.Fatalf("replay = %d (%s)", code2, truncate(body2))
	}
	if string(body1) != string(body2) {
		t.Fatalf("replay body differs:\n%s\n%s", body1, body2)
	}
	if hdr2.Get("Idempotent-Replayed") != "true" {
		t.Fatal("replay did not mark Idempotent-Replayed")
	}

	// One policy row and one audit entry for the operation.
	var id struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body1, &id); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if count := countPoliciesNamed(t, f, body["name"].(string)); count != 1 {
		t.Fatalf("policy rows named %q = %d, want 1", body["name"], count)
	}
	page, err := f.app.Audit.ListAudit(f.adminCtx(), audit.Filter{Action: "policy.create"})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	entries := 0
	for _, e := range page.Entries {
		if e.ObjectID == id.ID && e.Outcome == audit.OutcomeAllowed {
			entries++
		}
	}
	if entries != 1 {
		t.Fatalf("audit entries for %s = %d, want 1", id.ID, entries)
	}

	// A second admin credential with the same key is a different scope, so it creates.
	second, err := f.app.Auth.IssueToken(f.adminCtx(), app.TokenRequest{
		AgentID: "other-admin", Scopes: []app.Scope{app.ScopeAdmin},
	})
	if err != nil {
		t.Fatalf("issue second admin: %v", err)
	}
	code3, body3, _ := f.doHeaders(t, http.MethodPost, "/api/v1/policies", second.Secret, body, headers)
	if code3 != http.StatusCreated {
		t.Fatalf("second credential = %d (%s)", code3, truncate(body3))
	}
	var other struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body3, &other); err != nil {
		t.Fatalf("decode second: %v", err)
	}
	if other.ID == id.ID {
		t.Fatal("a different credential replayed the first credential's key")
	}
}

func countPoliciesNamed(t *testing.T, f *fixture, name string) int {
	t.Helper()
	page, err := f.app.Policies.ListPolicies(f.adminCtx(), app.PolicyFilter{})
	if err != nil {
		t.Fatalf("list policies: %v", err)
	}
	n := 0
	for _, p := range page.Policies {
		if p.Spec.Name == name {
			n++
		}
	}
	return n
}

// TestHTTPTemporaryPolicy covers the create-with-ttl shape, its refusals, and the clamp the
// response must report.
func TestHTTPTemporaryPolicy(t *testing.T) {
	f := newFixture(t)
	temp := policyBody("temp-http")
	temp["ttl"] = "30m"
	temp["incident_id"] = "inc-42"
	code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], temp)
	if code != http.StatusCreated {
		t.Fatalf("temporary create = %d (%s)", code, truncate(body))
	}
	var pol struct {
		ExpiresAt string `json:"expires_at"`
		State     string `json:"state"`
	}
	if err := json.Unmarshal(body, &pol); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if pol.ExpiresAt == "" || pol.State != "active" {
		t.Fatalf("temporary policy = %+v, want an active policy with expires_at", pol)
	}

	zero := policyBody("temp-zero")
	zero["ttl"] = "0s"
	zero["incident_id"] = "inc-42"
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], zero); code != http.StatusUnprocessableEntity {
		t.Fatalf("ttl=0 = %d, want 422 (%s)", code, truncate(body))
	}
	noIncident := policyBody("temp-no-incident")
	noIncident["ttl"] = "30m"
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], noIncident); code != http.StatusUnprocessableEntity {
		t.Fatalf("missing incident = %d, want 422 (%s)", code, truncate(body))
	}
	tooLong := policyBody("temp-long")
	tooLong["ttl"] = "48h"
	tooLong["incident_id"] = "inc-42"
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], tooLong)
	if code != http.StatusCreated {
		t.Fatalf("clamped create = %d (%s)", code, truncate(body))
	}
	if !strings.Contains(string(body), "clamped") {
		t.Fatalf("clamp was not reported: %s", truncate(body))
	}
}

// TestHTTPDeleteNeedsConfirmAndPreviewIsReadScope is M3.5 criterion 5: the destructive call
// needs an explicit confirm; the dry run is reachable with read scope and changes nothing.
func TestHTTPDeleteNeedsConfirmAndPreviewIsReadScope(t *testing.T) {
	f := newFixture(t)

	code, body, _ := f.do(t, http.MethodDelete, "/api/v1/policies/"+f.policy, f.tokens["admin"], nil)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("delete without confirm = %d, want 422 (%s)", code, truncate(body))
	}
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/policies/"+f.policy, f.tokens["admin"], nil); code != http.StatusOK {
		t.Fatalf("policy vanished after a refused delete: %d", code)
	}

	code, body, _ = f.do(t, http.MethodPost, "/api/v1/policies/preview", f.tokens["read"],
		map[string]any{"delete_policy_id": f.policy})
	if code != http.StatusOK {
		t.Fatalf("read-scope delete preview = %d (%s)", code, truncate(body))
	}
	var preview struct {
		Diff struct {
			Removed []struct {
				Pattern string `json:"pattern"`
			} `json:"removed"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if len(preview.Diff.Removed) == 0 {
		t.Fatalf("delete preview reported no removals: %s", truncate(body))
	}
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/policies/"+f.policy, f.tokens["admin"], nil); code != http.StatusOK {
		t.Fatalf("dry run deleted the policy: %d", code)
	}

	if code, body, _ := f.do(t, http.MethodDelete, "/api/v1/policies/"+f.policy, f.tokens["admin"], map[string]any{"confirm": true}); code != http.StatusNoContent {
		t.Fatalf("confirmed delete = %d (%s)", code, truncate(body))
	}
}

// TestReadyzNamesTheFailingCheck is D68(d): readyz is distinct from live and names which of
// the three conditions is not ready.
func TestReadyzNamesTheFailingCheck(t *testing.T) {
	cold := newFixtureNoPublish(t)
	code, body, hdr := cold.do(t, http.MethodGet, "/api/v1/health/ready", "", nil)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("cold readyz = %d, want 503", code)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Fatalf("cold readyz content-type = %q", ct)
	}
	if !strings.Contains(string(body), "generation_loadable") {
		t.Fatalf("cold readyz does not name the failing check: %s", truncate(body))
	}

	ready := newFixture(t)
	code, body, _ = ready.do(t, http.MethodGet, "/api/v1/health/ready", "", nil)
	if code != http.StatusOK {
		t.Fatalf("ready readyz = %d (%s)", code, truncate(body))
	}
	var payload struct {
		Status string            `json:"status"`
		Checks map[string]string `json:"checks"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode readiness: %v", err)
	}
	for _, name := range []string{"store_migrated", "token_issuable", "generation_loadable"} {
		if payload.Checks[name] == "" {
			t.Fatalf("readiness does not report %s: %+v", name, payload.Checks)
		}
	}

	// Liveness is a different question and stays cheap.
	if code, _, _ := cold.do(t, http.MethodGet, "/api/v1/health/live", "", nil); code != http.StatusOK {
		t.Fatalf("live = %d, want 200", code)
	}
}

// TestHTTPPreviewRevertIsReadScope is M3.5 criterion 5's revert dry run over the API: a read
// token sees the diff, and the generation does not move.
func TestHTTPPreviewRevertIsReadScope(t *testing.T) {
	f := newFixture(t)
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/publish", f.tokens["admin"], nil)
	if code != http.StatusOK {
		t.Fatalf("publish status = %d (%s)", code, truncate(body))
	}
	var st struct {
		Generation uint64 `json:"generation"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if st.Generation == 0 {
		t.Fatal("fixture has no generation to revert to")
	}
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/policies/preview", f.tokens["read"],
		map[string]any{"revert_generation": st.Generation})
	if code != http.StatusOK {
		t.Fatalf("read-scope revert preview = %d (%s)", code, truncate(body))
	}
	var preview struct {
		Diff map[string]json.RawMessage `json:"diff"`
	}
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if _, ok := preview.Diff["added"]; !ok {
		t.Fatalf("preview has no diff: %s", truncate(body))
	}
	code, body, _ = f.do(t, http.MethodGet, "/api/v1/publish", f.tokens["admin"], nil)
	if code != http.StatusOK {
		t.Fatalf("publish status after preview = %d", code)
	}
	var after struct {
		Generation uint64 `json:"generation"`
	}
	if err := json.Unmarshal(body, &after); err != nil {
		t.Fatalf("decode after: %v", err)
	}
	if after.Generation != st.Generation {
		t.Fatalf("preview published a generation: %d -> %d", st.Generation, after.Generation)
	}
}
