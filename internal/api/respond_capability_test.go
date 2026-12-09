package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestRespondCapabilityMatchesTheServiceLayer pins both surfaces to the rule the service layer
// enforces: a permanent policy needs admin, a temporary one (ttl with incident_id) needs respond.
// The manifest must say both, and the temporary create must actually succeed for a respond
// credential — a surface that hides the weaker path, or a route that refuses it, is the same
// defect seen from the two sides.
func TestRespondCapabilityMatchesTheServiceLayer(t *testing.T) {
	f := newFixture(t)

	code, raw, _ := f.do(t, http.MethodGet, "/api/v1/capabilities", "", nil)
	if code != http.StatusOK {
		t.Fatalf("capabilities = %d", code)
	}
	var manifest struct {
		Routes []struct {
			Method       string `json:"method"`
			Path         string `json:"path"`
			Scope        string `json:"scope"`
			ScopeByShape []struct {
				When  string `json:"when"`
				Scope string `json:"scope"`
			} `json:"scope_by_shape"`
		} `json:"routes"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("decode capabilities: %v", err)
	}
	found := false
	for _, r := range manifest.Routes {
		if r.Method != http.MethodPost || r.Path != "/api/v1/policies" {
			continue
		}
		found = true
		if r.Scope != "admin" {
			t.Fatalf("POST /policies scope = %q, want the strictest value admin", r.Scope)
		}
		scopes := map[string]string{}
		for _, c := range r.ScopeByShape {
			scopes[c.When] = c.Scope
		}
		if len(scopes) != 2 {
			t.Fatalf("scope_by_shape = %+v, want the permanent and temporary shapes", r.ScopeByShape)
		}
		var sawAdmin, sawRespond bool
		for _, want := range scopes {
			sawAdmin = sawAdmin || want == "admin"
			sawRespond = sawRespond || want == "respond"
		}
		if !sawAdmin || !sawRespond {
			t.Fatalf("scope_by_shape = %+v, want one admin path and one respond path", r.ScopeByShape)
		}
	}
	if !found {
		t.Fatal("the manifest does not declare POST /api/v1/policies")
	}

	// Permanent: respond is refused.
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["respond"], policyBody("respond-permanent")); code != http.StatusForbidden {
		t.Fatalf("respond permanent create = %d (%s), want 403", code, truncate(body))
	}

	// Temporary: the same credential succeeds, which is what the manifest promises.
	temp := policyBody("respond-temporary")
	temp["ttl"] = "30m"
	temp["incident_id"] = "INC-9"
	code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["respond"], temp)
	if code != http.StatusCreated {
		t.Fatalf("respond temporary create = %d (%s), want 201", code, truncate(body))
	}
	var pol struct {
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &pol); err != nil {
		t.Fatalf("decode created policy: %v", err)
	}
	if pol.ExpiresAt == "" {
		t.Fatalf("temporary policy has no expires_at: %s", body)
	}
}
