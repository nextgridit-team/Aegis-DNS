package api_test

// The source filter is the one parameter policies.list's REST face did not parse at all, so
// the wire test pins it here: the route answers it exactly as the MCP face does, refuses an
// unknown value with the problem document, and leaves every other face of the same filter
// alone. The client_id and enforcement parameters were already parsed on the wire; their
// behaviour is pinned at the service layer.

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// decodePolicyNames reads the listed names off a page body.
func decodePolicyNames(t *testing.T, body []byte) []string {
	t.Helper()
	var page struct {
		Policies []policy.Policy `json:"policies"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode page: %v (%s)", err, body)
	}
	out := make([]string, 0, len(page.Policies))
	for _, p := range page.Policies {
		out = append(out, p.Spec.Name)
	}
	return out
}

func hasName(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// TestPoliciesListSourceParamOnTheWire pins the REST face of the source filter: a temporary
// policy created through the same route a responder uses is the only one source=temporary
// returns, the authored ones are the only ones source=manual returns, and an unknown value is
// refused as an invalid parameter rather than ignored.
func TestPoliciesListSourceParamOnTheWire(t *testing.T) {
	f := newFixture(t)

	temp := policyBody("wire-temporary")
	temp["ttl"] = "30m"
	temp["incident_id"] = "INC-42"
	code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["respond"], temp)
	if code != http.StatusCreated {
		t.Fatalf("temporary create = %d (%s), want 201", code, body)
	}
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"],
		policyBody("wire-permanent")); code != http.StatusCreated {
		t.Fatalf("permanent create = %d (%s), want 201", code, body)
	}

	code, body, _ = f.do(t, http.MethodGet, "/api/v1/policies?source=temporary", f.tokens["admin"], nil)
	if code != http.StatusOK {
		t.Fatalf("source=temporary = %d (%s), want 200", code, body)
	}
	if names := decodePolicyNames(t, body); len(names) != 1 || names[0] != "wire-temporary" {
		t.Fatalf("source=temporary = %v, want [wire-temporary]", names)
	}

	code, body, _ = f.do(t, http.MethodGet, "/api/v1/policies?source=manual", f.tokens["admin"], nil)
	if code != http.StatusOK {
		t.Fatalf("source=manual = %d (%s), want 200", code, body)
	}
	names := decodePolicyNames(t, body)
	if !hasName(names, "wire-permanent") || !hasName(names, "fixture") {
		t.Fatalf("source=manual = %v, want the authored policies among them", names)
	}
	if hasName(names, "wire-temporary") {
		t.Fatalf("source=manual = %v, the temporary policy is not a manual one", names)
	}

	code, body, _ = f.do(t, http.MethodGet, "/api/v1/policies?source=cloud", f.tokens["admin"], nil)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("source=cloud = %d (%s), want 422", code, body)
	}
	var problem struct {
		Code  string `json:"code"`
		Field string `json:"field"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode problem: %v (%s)", err, body)
	}
	if problem.Code != "invalid_argument" || problem.Field != "source" {
		t.Fatalf("problem = %s, want invalid_argument naming source", body)
	}
}
