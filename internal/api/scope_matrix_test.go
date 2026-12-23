package api_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestScopeMatrix is the contract's configuration table applied to the real router: every
// declared route × {no token, read, respond, admin, evidence} must produce exactly the
// status the policy implies. A route that gains a handler without a scope, or a scope that
// widens by accident, fails here.
func TestScopeMatrix(t *testing.T) {
	f := newFixture(t)
	routes := f.server.Routes()
	if len(routes) == 0 {
		t.Fatal("no routes declared")
	}
	cases := []struct {
		scope string
		token func() string
	}{{"none", func() string { return "" }},
		{"read", func() string { return f.tokens["read"] }},
		{"respond", func() string { return f.tokens["respond"] }},
		{"admin", func() string { return f.tokens["admin"] }},
		{"evidence", func() string { return f.tokens["evidence"] }}}

	for _, rt := range routes {
		for _, c := range cases {
			name := fmt.Sprintf("%s %s [%s]", rt.Method, rt.Pattern, c.scope)
			t.Run(name, func(t *testing.T) {
				fx := f.fixtureFor(t, rt.Pattern, rt.Method)
				status, body, hdr := f.do(t, rt.Method, fx.path, c.token(), fx.body)

				want := wantStatus(rt.Method, rt.Scope, rt.Public, c.scope, fx.status)
				if status != want {
					t.Fatalf("status = %d, want %d (body %s)", status, want, truncate(body))
				}
				if status == http.StatusUnauthorized || status == http.StatusForbidden {
					if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
						t.Fatalf("content-type = %q, want problem+json", ct)
					}
				}
			})
		}
	}
}

// wantStatus is the matrix rule, stated once: a public route answers regardless of
// credential (except token issue, where a credential changes the answer); a protected route
// needs at least its declared scope, and authority only widens.
func wantStatus(method, routeScope string, public bool, callerScope string, success int) int {
	if public {
		if method == "POST" && routeScope == "admin" { // token issue
			switch callerScope {
			case "none":
				return http.StatusUnauthorized // a token exists, so bootstrap is closed
			case "admin":
				return success
			default:
				return http.StatusForbidden
			}
		}
		return success
	}
	switch callerScope {
	case "none":
		return http.StatusUnauthorized
	case "admin":
		return success
	case "read":
		if routeScope == "read" {
			return success
		}
		return http.StatusForbidden
	case "respond":
		if routeScope == "read" || routeScope == "respond" {
			return success
		}
		return http.StatusForbidden
	case "evidence":
		// The intake scope is not a rung on the ladder: it implies nothing, not even
		// read, and only admin widens into it.
		if routeScope == "evidence" {
			return success
		}
		return http.StatusForbidden
	}
	return http.StatusForbidden
}

func truncate(b []byte) string {
	s := string(b)
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
