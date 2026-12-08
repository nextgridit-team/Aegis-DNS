package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestPublicRoutesIgnoreAnUnusableCredential pins that discovery must not depend on
// the health of a credential the caller may have cached.
func TestPublicRoutesIgnoreAnUnusableCredential(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/api/v1/capabilities", "/api/v1/health/live", "/healthz"} {
		code, body, _ := f.do(t, http.MethodGet, path, "aeg_deadbeef_not-a-real-token", nil)
		if code != http.StatusOK {
			t.Errorf("GET %s with a stale bearer = %d, want 200 (%s)", path, code, truncate(body))
		}
	}
}

// TestMethodNotAllowedTitle pins the title and the code a wrong method gets.
func TestMethodNotAllowedTitle(t *testing.T) {
	f := newFixture(t)
	code, body, _ := f.do(t, http.MethodDelete, "/api/v1/capabilities", f.tokens["admin"], nil)
	if code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE capabilities = %d, want 405", code)
	}
	var prob struct {
		Title string `json:"title"`
		Code  string `json:"code"`
	}
	if err := json.Unmarshal(body, &prob); err != nil {
		t.Fatalf("problem is not JSON: %v", err)
	}
	if prob.Title != "method not allowed" {
		t.Errorf("title = %q, want method not allowed", prob.Title)
	}
	if prob.Code != "method_not_allowed" {
		t.Errorf("code = %q", prob.Code)
	}
}

// TestDecodeFailuresNameTheField pins that the decode class names the field in the
// machine-readable member, not only in prose.
func TestDecodeFailuresNameTheField(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name string
		body string
		want string
	}{
		{"unknown field", `{"bogus":true}`, "bogus"},
		{"malformed", `{"`, "body"},
		{"empty", ``, "body"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, body, _ := f.do(t, http.MethodPost, "/api/v1/policies/preview", f.tokens["read"], json.RawMessage(c.body))
			if code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422 (%s)", code, truncate(body))
			}
			var prob struct {
				Field string `json:"field"`
				Hint  string `json:"hint"`
			}
			if err := json.Unmarshal(body, &prob); err != nil {
				t.Fatalf("problem is not JSON: %v", err)
			}
			if prob.Field != c.want {
				t.Errorf("field = %q, want %q (%s)", prob.Field, c.want, truncate(body))
			}
			if prob.Hint == "" {
				t.Error("no hint on a decode refusal")
			}
		})
	}
}
