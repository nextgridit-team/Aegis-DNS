package api_test

import (
	"context"
	"encoding/json"
	"fmt"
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
		if e.ObjectID == id.ID && e.Outcome == audit.OutcomePending {
			entries++
		}
	}
	if entries != 1 {
		t.Fatalf("audit entries for %s = %d, want 1", id.ID, entries)
	}

	// A second admin credential with the same key is a different scope, so it creates. The
	// name differs: the active-name rule refuses a second active policy with the same name, so reusing it
	// here would test the name rule instead of key scoping.
	second, err := f.app.Auth.IssueToken(f.adminCtx(), app.TokenRequest{
		AgentID: "other-admin", Scopes: []app.Scope{app.ScopeAdmin},
	})
	if err != nil {
		t.Fatalf("issue second admin: %v", err)
	}
	otherBody := policyBody(body["name"].(string) + "-other")
	code3, body3, _ := f.doHeaders(t, http.MethodPost, "/api/v1/policies", second.Secret, otherBody, headers)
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

// failComplete wraps the idempotency service and makes Complete fail, simulating the process
// dying after the effect and before the result is stored.
type failComplete struct {
	app.IdempotencyService
	fail bool
}

func (w *failComplete) Complete(ctx context.Context, key string, status int, body []byte) error {
	if w.fail {
		return fmt.Errorf("injected: complete failed after the effect")
	}
	return w.IdempotencyService.Complete(ctx, key, status, body)
}

// TestHTTPIdempotencyDifferentBodyConflicts pins the first claim in this file's family: a key
// already used with a different body must be refused, not answered with the stored response of
// the original.
func TestHTTPIdempotencyDifferentBodyConflicts(t *testing.T) {
	f := newFixture(t)
	first := policyBody("idem-conflict")
	headers := map[string]string{"Idempotency-Key": "conflict-1"}

	code1, body1, _ := f.doHeaders(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], first, headers)
	if code1 != http.StatusCreated {
		t.Fatalf("first create = %d (%s)", code1, truncate(body1))
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body1, &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}

	// Same key, a different intent (a different name, so the body hash differs).
	second := policyBody("idem-conflict-corrected")
	code2, body2, hdr2 := f.doHeaders(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], second, headers)
	if code2 != http.StatusConflict {
		t.Fatalf("second write with the same key and a different body = %d (%s), want 409", code2, truncate(body2))
	}
	var problem struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(body2, &problem); err != nil {
		t.Fatalf("conflict body is not problem+json: %v (%s)", err, truncate(body2))
	}
	if problem.Code != app.CodeConflict || !strings.Contains(problem.Detail, "different request body") {
		t.Fatalf("conflict = %+v, want code conflict naming the body mismatch", problem)
	}
	if hdr2.Get("Idempotent-Replayed") != "" {
		t.Fatal("a refused different-body retry was marked as a replay")
	}

	// The second intent changed nothing: one policy, one allowed audit entry.
	if n := countPoliciesNamed(t, f, first["name"].(string)); n != 1 {
		t.Fatalf("policy rows named %q = %d, want 1", first["name"], n)
	}
	if n := countPoliciesNamed(t, f, second["name"].(string)); n != 0 {
		t.Fatalf("the refused body created %d policy rows, want 0", n)
	}
	page, err := f.app.Audit.ListAudit(f.adminCtx(), audit.Filter{Action: "policy.create"})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	allowed := 0
	for _, e := range page.Entries {
		if e.ObjectID == created.ID && e.Outcome == audit.OutcomePending {
			allowed++
		}
	}
	if allowed != 1 {
		t.Fatalf("audit entries for %s = %d, want 1", created.ID, allowed)
	}

	// The original body under the original key still replays the original response.
	code3, body3, hdr3 := f.doHeaders(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], first, headers)
	if code3 != http.StatusCreated || hdr3.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("original replay = %d (replayed=%q), want 201 replay", code3, hdr3.Get("Idempotent-Replayed"))
	}
	if string(body3) != string(body1) {
		t.Fatalf("original replay body differs:\n%s\n%s", truncate(body1), truncate(body3))
	}
}

// TestHTTPIdempotencyLostResultDoesNotDoubleApply pins the second claim: the result cannot be
// stored after the effect (a crash can land between them), so the retry must be refused as an
// unknown outcome rather than re-apply the mutation.
func TestHTTPIdempotencyLostResultDoesNotDoubleApply(t *testing.T) {
	f := newFixture(t)
	f.server.Services.Idempotency = &failComplete{IdempotencyService: f.app.Idempotency, fail: true}

	body := policyBody("idem-lost")
	headers := map[string]string{"Idempotency-Key": "lost-1"}
	code1, body1, _ := f.doHeaders(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], body, headers)
	if code1 != http.StatusCreated {
		t.Fatalf("first create = %d (%s)", code1, truncate(body1))
	}

	code2, body2, _ := f.doHeaders(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], body, headers)
	if code2 != http.StatusConflict {
		t.Fatalf("retry after a lost result = %d (%s), want 409", code2, truncate(body2))
	}
	var problem struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(body2, &problem); err != nil {
		t.Fatalf("conflict body is not problem+json: %v", err)
	}
	if problem.Code != app.CodeConflict || !strings.Contains(problem.Detail, "outcome is unknown") {
		t.Fatalf("conflict = %+v, want code conflict naming the unknown outcome", problem)
	}

	// One effect, not two: a second policy row or a second allowed audit entry for this
	// policy fails this.
	if n := countPoliciesNamed(t, f, body["name"].(string)); n != 1 {
		t.Fatalf("policy rows named %q = %d, want 1", body["name"], n)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body1, &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	page, err := f.app.Audit.ListAudit(f.adminCtx(), audit.Filter{Action: "policy.create"})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	allowed := 0
	for _, e := range page.Entries {
		if e.ObjectID == created.ID && e.Outcome == audit.OutcomePending {
			allowed++
		}
	}
	if allowed != 1 {
		t.Fatalf("allowed policy.create audit entries for %s = %d, want 1", created.ID, allowed)
	}
}

// TestHTTPPolicyNameUniqueAmongActive is the active-name rule over the wire: duplicate create and rename onto
// an active name are 409 conflict naming the holder, change nothing, and are audited; a name
// freed by a soft delete can be used again.
func TestHTTPPolicyNameUniqueAmongActive(t *testing.T) {
	f := newFixture(t)
	name := "d74-active"

	code1, body1, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(name))
	if code1 != http.StatusCreated {
		t.Fatalf("first create = %d (%s)", code1, truncate(body1))
	}
	var first struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body1, &first); err != nil {
		t.Fatalf("decode first: %v", err)
	}
	f.activate(t, first.ID)
	genBefore := generation(t, f)

	// Case 1: create with an active name.
	code2, body2, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(name))
	assertConflictNaming(t, code2, body2, first.ID)
	if n := countPoliciesNamed(t, f, name); n != 1 {
		t.Fatalf("policies named %q after refused create = %d, want 1", name, n)
	}
	assertGeneration(t, f, genBefore, "refused create")
	if !hasHTTPAudit(t, f, "policy.create", name, audit.OutcomeFailed, first.ID) {
		t.Fatal("refused create left no failed audit entry")
	}

	// Case 2: update that renames onto an active name.
	code3, body3, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody("d74-other"))
	if code3 != http.StatusCreated {
		t.Fatalf("second create = %d (%s)", code3, truncate(body3))
	}
	var second struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body3, &second); err != nil {
		t.Fatalf("decode second: %v", err)
	}
	f.activate(t, second.ID)
	genBefore = generation(t, f)
	code4, body4, _ := f.do(t, http.MethodPut, "/api/v1/policies/"+second.ID, f.tokens["admin"], policyBody(name))
	assertConflictNaming(t, code4, body4, first.ID)
	if n := countPoliciesNamed(t, f, name); n != 1 {
		t.Fatalf("policies named %q after refused rename = %d, want 1", name, n)
	}
	if n := countPoliciesNamed(t, f, "d74-other"); n != 1 {
		t.Fatalf("the renamed policy lost its old name: %d rows named d74-other", n)
	}
	assertGeneration(t, f, genBefore, "refused rename")
	if !hasHTTPAudit(t, f, "policy.update", second.ID, audit.OutcomeFailed, first.ID) {
		t.Fatal("refused rename left no failed audit entry")
	}

	// Case 3: a soft-deleted policy does not reserve its name.
	code5, body5, _ := f.do(t, http.MethodDelete, "/api/v1/policies/"+first.ID, f.tokens["admin"], map[string]any{"confirm": true})
	if code5 != http.StatusNoContent {
		t.Fatalf("delete = %d (%s)", code5, truncate(body5))
	}
	code6, body6, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(name))
	if code6 != http.StatusCreated {
		t.Fatalf("create after soft delete = %d (%s)", code6, truncate(body6))
	}
	var recreated struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body6, &recreated); err != nil {
		t.Fatalf("decode re-created: %v", err)
	}
	f.activate(t, recreated.ID)
	if n := countActiveNamed(t, f, name); n != 1 {
		t.Fatalf("active policies named %q after re-create = %d, want 1", name, n)
	}

	// Case 4: the same name in another body is still the refuse case (no namespace).
	code7, body7, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(name))
	var problem struct {
		Code string `json:"code"`
	}
	if code7 != http.StatusConflict {
		t.Fatalf("second active create = %d (%s), want 409", code7, truncate(body7))
	}
	_ = json.Unmarshal(body7, &problem)
	if problem.Code != app.CodeConflict {
		t.Fatalf("conflict code = %q, want %q", problem.Code, app.CodeConflict)
	}
}

func countActiveNamed(t *testing.T, f *fixture, name string) int {
	t.Helper()
	rows, err := f.store.ActivePolicies(context.Background())
	if err != nil {
		t.Fatalf("active policies: %v", err)
	}
	n := 0
	for _, r := range rows {
		if r.Name == name {
			n++
		}
	}
	return n
}

func assertConflictNaming(t *testing.T, code int, body []byte, existingID string) {
	t.Helper()
	if code != http.StatusConflict {
		t.Fatalf("status = %d (%s), want 409", code, truncate(body))
	}
	var problem struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("conflict body is not problem+json: %v (%s)", err, truncate(body))
	}
	if problem.Code != app.CodeConflict || !strings.Contains(problem.Detail, existingID) {
		t.Fatalf("conflict = %+v, want code conflict naming %s", problem, existingID)
	}
}

func generation(t *testing.T, f *fixture) uint64 {
	t.Helper()
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/publish", f.tokens["admin"], nil)
	if code != http.StatusOK {
		t.Fatalf("publish status = %d (%s)", code, truncate(body))
	}
	var st struct {
		Generation uint64 `json:"generation"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("decode publish: %v", err)
	}
	return st.Generation
}

func assertGeneration(t *testing.T, f *fixture, want uint64, what string) {
	t.Helper()
	if got := generation(t, f); got != want {
		t.Fatalf("%s moved the generation: %d -> %d", what, want, got)
	}
}

func hasHTTPAudit(t *testing.T, f *fixture, action, objectID, outcome, reasonContains string) bool {
	t.Helper()
	page, err := f.app.Audit.ListAudit(f.adminCtx(), audit.Filter{Action: action})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	for _, e := range page.Entries {
		if e.ObjectID == objectID && e.Outcome == outcome && strings.Contains(e.Reason, reasonContains) {
			return true
		}
	}
	return false
}

// TestHTTPTemporaryPolicyNameConflict: the respond-scope temporary path is a create, so a name
// already held by an active policy is refused here too.
func TestHTTPTemporaryPolicyNameConflict(t *testing.T) {
	f := newFixture(t)
	name := "temp-dup"
	code1, body1, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(name))
	if code1 != http.StatusCreated {
		t.Fatalf("permanent create = %d (%s)", code1, truncate(body1))
	}
	var first struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body1, &first); err != nil {
		t.Fatalf("decode: %v", err)
	}
	f.activate(t, first.ID)
	genBefore := generation(t, f)

	temp := policyBody(name)
	temp["ttl"] = "1h"
	temp["incident_id"] = "INC-1"
	code2, body2, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], temp)
	assertConflictNaming(t, code2, body2, first.ID)
	if n := countActiveNamed(t, f, name); n != 1 {
		t.Fatalf("active rows named %q after refused temporary create = %d, want 1", name, n)
	}
	assertGeneration(t, f, genBefore, "refused temporary create")
	if !hasHTTPAudit(t, f, "policy.create_temporary", name, audit.OutcomeFailed, first.ID) {
		t.Fatal("refused temporary create left no failed audit entry")
	}
}

// TestHTTPRevertPolicyNameConflict: reverting a version restores its name, so the revert must
// refuse when another active policy now holds that name.
func TestHTTPRevertPolicyNameConflict(t *testing.T) {
	f := newFixture(t)
	oldName := "rev-old"

	codeA, bodyA, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(oldName))
	if codeA != http.StatusCreated {
		t.Fatalf("create A = %d (%s)", codeA, truncate(bodyA))
	}
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(bodyA, &a); err != nil {
		t.Fatalf("decode A: %v", err)
	}
	f.activate(t, a.ID)
	// Rename A so an old version still carries the name and the name is free.
	rename := policyBody("rev-new")
	codeR, bodyR, _ := f.do(t, http.MethodPut, "/api/v1/policies/"+a.ID, f.tokens["admin"], rename)
	if codeR != http.StatusOK {
		t.Fatalf("rename A = %d (%s)", codeR, truncate(bodyR))
	}
	// C takes the freed name.
	codeC, bodyC, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(oldName))
	if codeC != http.StatusCreated {
		t.Fatalf("create C = %d (%s)", codeC, truncate(bodyC))
	}
	var c struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(bodyC, &c); err != nil {
		t.Fatalf("decode C: %v", err)
	}
	f.activate(t, c.ID)
	genBefore := generation(t, f)

	code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies/"+a.ID+"/revert", f.tokens["admin"],
		map[string]any{"version": 1})
	assertConflictNaming(t, code, body, c.ID)
	if n := countActiveNamed(t, f, oldName); n != 1 {
		t.Fatalf("active rows named %q after refused revert = %d, want 1", oldName, n)
	}
	if n := countActiveNamed(t, f, "rev-new"); n != 1 {
		t.Fatalf("A lost its current name after refused revert: %d rows named rev-new", n)
	}
	assertGeneration(t, f, genBefore, "refused revert")
	if !hasHTTPAudit(t, f, "policy.revert", a.ID, audit.OutcomeFailed, c.ID) {
		t.Fatal("refused revert left no failed audit entry naming the holder")
	}
}
