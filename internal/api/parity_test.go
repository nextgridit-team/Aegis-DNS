package api_test

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// Mismatch directions. They are strings so a failure names the direction an operator has to
// act on: change the contract fixture, or implement the missing route.
const (
	dirServedUnlisted = "served-but-unlisted"
	dirListedUnserved = "listed-but-unserved"
	dirScopeMismatch  = "scope-mismatch"
	dirPublicMismatch = "public-mismatch"
	dirDestructive    = "destructive-mismatch"
)

// routeSpec is the served side of the comparison: what the router declares. Scope and Public
// are kept separate because a public route does not have to lie about its declared scope (the
// bootstrap issue is admin and public).
type routeSpec struct {
	Method      string
	Pattern     string
	Scope       string
	Public      bool
	Destructive bool
}

// publicRoute is the contract fixture's route shape: only normative content, no summary.
type publicRoute struct {
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	Scopes      []string `json:"scopes"`
	Public      bool     `json:"public"`
	Destructive bool     `json:"destructive"`
	Conflict409 bool     `json:"conflict_409,omitempty"`
}

// openAPIRoute is the declared side of the public-spec comparison. Scopes and destructive are
// not compared against openapi.json because the document carries one global bearer scheme and
// no destructive flag; the fixture carries those.
type openAPIRoute struct {
	Method string
	Path   string
}

// mismatch is one difference between two route lists.
type mismatch struct {
	Direction string
	Method    string
	Path      string
	Reason    string
}

// compareRouteSets is the public-contract parity rule as a pure function. It compares the
// router with the fixture in both directions, and for a matched pair requires scopes, public
// and destructive to agree exactly. Exemptions are named process probes outside /api/v1; the
// caller audits that each one is still needed.
func compareRouteSets(served []routeSpec, listed []publicRoute, exemptions map[string]string) []mismatch {
	listedByKey := make(map[string]publicRoute, len(listed))
	for _, r := range listed {
		listedByKey[r.Method+" "+r.Path] = r
	}
	matched := make(map[string]bool, len(served))
	var out []mismatch

	for _, s := range served {
		key := s.Method + " " + s.Pattern
		want, ok := listedByKey[key]
		if !ok {
			if _, exempt := exemptions[key]; exempt {
				continue
			}
			out = append(out, mismatch{Direction: dirServedUnlisted, Method: s.Method, Path: s.Pattern,
				Reason: "the router serves it but the contract fixture does not list it"})
			continue
		}
		matched[key] = true

		gotScopes := []string{}
		if s.Scope != "" {
			gotScopes = []string{s.Scope}
		}
		if a, b := canonicalScopes(gotScopes), canonicalScopes(want.Scopes); a != b {
			out = append(out, mismatch{Direction: dirScopeMismatch, Method: s.Method, Path: s.Pattern,
				Reason: fmt.Sprintf("scopes = %s; fixture says %s", a, b)})
		}
		if s.Public != want.Public {
			out = append(out, mismatch{Direction: dirPublicMismatch, Method: s.Method, Path: s.Pattern,
				Reason: fmt.Sprintf("public = %v; fixture says %v", s.Public, want.Public)})
		}
		if s.Destructive != want.Destructive {
			out = append(out, mismatch{Direction: dirDestructive, Method: s.Method, Path: s.Pattern,
				Reason: fmt.Sprintf("destructive = %v; fixture says %v", s.Destructive, want.Destructive)})
		}
	}

	for _, r := range listed {
		if matched[r.Method+" "+r.Path] {
			continue
		}
		out = append(out, mismatch{Direction: dirListedUnserved, Method: r.Method, Path: r.Path,
			Reason: "the contract fixture lists it but the router does not serve it"})
	}
	return out
}

// compareOpenAPIRouteSets is the public-spec parity rule as a pure function: the given route
// list and docs/openapi.json must name the same method+path pairs, with the same named
// exemptions.
func compareOpenAPIRouteSets(served []routeSpec, declared []openAPIRoute, exemptions map[string]string) []mismatch {
	declaredByKey := make(map[string]openAPIRoute, len(declared))
	for _, r := range declared {
		declaredByKey[r.Method+" "+r.Path] = r
	}
	servedKeys := make(map[string]bool, len(served))
	var out []mismatch
	for _, s := range served {
		key := s.Method + " " + s.Pattern
		servedKeys[key] = true
		if _, ok := declaredByKey[key]; !ok {
			if _, exempt := exemptions[key]; exempt {
				continue
			}
			out = append(out, mismatch{Direction: dirServedUnlisted, Method: s.Method, Path: s.Pattern,
				Reason: "the router serves it but docs/openapi.json does not declare it"})
		}
	}
	for _, d := range declared {
		key := d.Method + " " + d.Path
		if !servedKeys[key] {
			// An exemption may legitimately exist on only one side: /healthz and /readyz are
			// served and declared but not part of the fixture, whose source (Appendix R)
			// omits them.
			if _, exempt := exemptions[key]; exempt {
				continue
			}
			out = append(out, mismatch{Direction: dirListedUnserved, Method: d.Method, Path: d.Path,
				Reason: "docs/openapi.json declares it but the router does not serve it"})
		}
	}
	return out
}

func canonicalScopes(scopes []string) string {
	cp := append([]string(nil), scopes...)
	sort.Strings(cp)
	return "[" + strings.Join(cp, " ") + "]"
}

// formatMismatches gives a table test a single comparable string, so a missing or extra
// mismatch fails with the whole set rather than on the first field that differs.
func formatMismatches(ms []mismatch) string {
	if len(ms) == 0 {
		return "[]"
	}
	parts := make([]string, 0, len(ms))
	for _, m := range ms {
		parts = append(parts, fmt.Sprintf("%s %s %s: %s", m.Direction, m.Method, m.Path, m.Reason))
	}
	return "[" + strings.Join(parts, "; ") + "]"
}

// TestCompareRouteSets table-tests the public-contract function in both directions and on each
// normative field, with no router and no fixture in the loop.
func TestCompareRouteSets(t *testing.T) {
	read := publicRoute{Method: "GET", Path: "/api/v1/x", Scopes: []string{"read"}}
	spec := func(method, path, scope string, public, destructive bool) routeSpec {
		return routeSpec{Method: method, Pattern: path, Scope: scope, Public: public, Destructive: destructive}
	}
	cases := []struct {
		name       string
		served     []routeSpec
		listed     []publicRoute
		exemptions map[string]string
		want       string
	}{
		{
			name:   "equal sets",
			served: []routeSpec{spec("GET", "/api/v1/x", "read", false, false)},
			listed: []publicRoute{read},
			want:   "[]",
		},
		{name: "empty both", want: "[]"},
		{
			name:   "router serves but fixture does not list",
			served: []routeSpec{spec("GET", "/api/v1/x", "read", false, false)},
			want:   "[served-but-unlisted GET /api/v1/x: the router serves it but the contract fixture does not list it]",
		},
		{
			name:   "fixture lists but router does not serve",
			listed: []publicRoute{read},
			want:   "[listed-but-unserved GET /api/v1/x: the contract fixture lists it but the router does not serve it]",
		},
		{
			name:       "exemption is an exemption, not an absent row",
			served:     []routeSpec{spec("GET", "/healthz", "", true, false)},
			exemptions: map[string]string{"GET /healthz": "process probe outside /api/v1"},
			want:       "[]",
		},
		{
			name:   "scope mismatch",
			served: []routeSpec{spec("GET", "/api/v1/x", "admin", false, false)},
			listed: []publicRoute{read},
			want:   "[scope-mismatch GET /api/v1/x: scopes = [admin]; fixture says [read]]",
		},
		{
			name:   "public mismatch",
			served: []routeSpec{spec("GET", "/api/v1/x", "read", true, false)},
			listed: []publicRoute{read},
			want:   "[public-mismatch GET /api/v1/x: public = true; fixture says false]",
		},
		{
			name:   "destructive mismatch",
			served: []routeSpec{spec("GET", "/api/v1/x", "read", false, true)},
			listed: []publicRoute{read},
			want:   "[destructive-mismatch GET /api/v1/x: destructive = true; fixture says false]",
		},
		{
			name:   "bootstrap pair is admin and public",
			served: []routeSpec{spec("POST", "/api/v1/auth/tokens", "admin", true, true)},
			listed: []publicRoute{{Method: "POST", Path: "/api/v1/auth/tokens", Scopes: []string{"admin"}, Public: true, Destructive: true}},
			want:   "[]",
		},
		{
			name:   "both directions at once",
			served: []routeSpec{spec("GET", "/api/v1/only-served", "read", false, false)},
			listed: []publicRoute{{Method: "GET", Path: "/api/v1/only-listed", Scopes: []string{"read"}}},
			want:   "[served-but-unlisted GET /api/v1/only-served: the router serves it but the contract fixture does not list it; listed-but-unserved GET /api/v1/only-listed: the contract fixture lists it but the router does not serve it]",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := formatMismatches(compareRouteSets(c.served, c.listed, c.exemptions))
			if got != c.want {
				t.Fatalf("compareRouteSets(%s)\n got: %s\nwant: %s", c.name, got, c.want)
			}
		})
	}
}

// TestCompareOpenAPIRouteSets table-tests the spec function in both directions.
func TestCompareOpenAPIRouteSets(t *testing.T) {
	cases := []struct {
		name       string
		served     []routeSpec
		declared   []openAPIRoute
		exemptions map[string]string
		want       string
	}{
		{
			name:     "equal sets",
			served:   []routeSpec{{Method: "GET", Pattern: "/api/v1/x"}},
			declared: []openAPIRoute{{Method: "GET", Path: "/api/v1/x"}},
			want:     "[]",
		},
		{name: "empty both", want: "[]"},
		{
			name:   "router serves but spec does not declare",
			served: []routeSpec{{Method: "POST", Pattern: "/api/v1/__probe"}},
			want:   "[served-but-unlisted POST /api/v1/__probe: the router serves it but docs/openapi.json does not declare it]",
		},
		{
			name:     "spec declares but router does not serve",
			declared: []openAPIRoute{{Method: "GET", Path: "/api/v1/__spec_only"}},
			want:     "[listed-but-unserved GET /api/v1/__spec_only: docs/openapi.json declares it but the router does not serve it]",
		},
		{
			name:       "exemption is an exemption",
			served:     []routeSpec{{Method: "GET", Pattern: "/healthz"}},
			exemptions: map[string]string{"GET /healthz": "process probe"},
			want:       "[]",
		},
		{
			name:       "an exempt route may be declared without being in the compared list",
			declared:   []openAPIRoute{{Method: "GET", Path: "/healthz"}},
			exemptions: map[string]string{"GET /healthz": "process probe"},
			want:       "[]",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := formatMismatches(compareOpenAPIRouteSets(c.served, c.declared, c.exemptions))
			if got != c.want {
				t.Fatalf("compareOpenAPIRouteSets(%s)\n got: %s\nwant: %s", c.name, got, c.want)
			}
		})
	}
}
