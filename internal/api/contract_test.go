package api_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/api"
)

const publicContractPath = "../../docs/public-contract/route-table.json"

// publicContract is the fixture written by cmd/contractgen from the normative route table.
// It is the published tree's parity source: no internal document is read here.
type publicContract struct {
	ContractVersion string        `json:"contract_version"`
	Routes          []publicRoute `json:"routes"`
}

func loadPublicContract(t *testing.T) publicContract {
	t.Helper()
	raw, err := os.ReadFile(publicContractPath)
	if err != nil {
		t.Fatalf("read %s: %v (run make contract-fixture)", publicContractPath, err)
	}
	var fc publicContract
	if err := json.Unmarshal(raw, &fc); err != nil {
		t.Fatalf("%s is not valid JSON: %v", publicContractPath, err)
	}
	if len(fc.Routes) == 0 {
		t.Fatalf("%s has no routes", publicContractPath)
	}
	return fc
}

// exemptions are the two process probes outside /api/v1. Appendix R does not carry them, so
// the fixture does not either; the router serves them and openapi.json documents them. Naming
// them here keeps the omission a decision rather than a hole, and the audit below proves each
// one is still needed.
func exemptions() map[string]string {
	return map[string]string{
		"GET /healthz": "process probe outside /api/v1",
		"GET /readyz":  "process probe outside /api/v1",
	}
}

func servedRoutes(t *testing.T) []routeSpec {
	t.Helper()
	f := newFixture(t)
	var served []routeSpec
	for _, rt := range f.server.Routes() {
		served = append(served, routeSpec{
			Method: rt.Method, Pattern: rt.Pattern, Scope: rt.Scope,
			Public: rt.Public, Destructive: rt.Destructive,
		})
	}
	return served
}

// auditExemptions proves each named exemption is served, absent from the fixture, and actually
// needed: removing it must produce a served-but-unlisted mismatch.
func auditExemptions(t *testing.T, served []routeSpec, fc publicContract, exempt map[string]string) {
	t.Helper()
	servedKeys := map[string]bool{}
	for _, s := range served {
		servedKeys[s.Method+" "+s.Pattern] = true
	}
	listedKeys := map[string]bool{}
	for _, r := range fc.Routes {
		listedKeys[r.Method+" "+r.Path] = true
	}
	unexempt := compareRouteSets(served, fc.Routes, nil)
	for key, reason := range exempt {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("exemption %q has no reason", key)
		}
		if !servedKeys[key] {
			t.Errorf("exemption %q names no served route", key)
		}
		if listedKeys[key] {
			t.Errorf("stale exemption %q: the fixture already lists it", key)
		}
		needed := false
		for _, m := range unexempt {
			if m.Direction == dirServedUnlisted && m.Method+" "+m.Path == key {
				needed = true
				break
			}
		}
		if !needed {
			t.Errorf("exemption %q is not needed: the comparison would not report it", key)
		}
	}
}

// TestPublicContractMatchesRouter is the 069 B1 guard in the published tree: the router and the
// fixture must name the same routes in both directions, and every matched pair must agree on
// scopes, public and destructive. The fixture is generated from the internal contract document
// and the router declares its own values, so agreement is evidence, not self-comparison.
func TestPublicContractMatchesRouter(t *testing.T) {
	fc := loadPublicContract(t)
	served := servedRoutes(t)
	exempt := exemptions()

	for _, m := range compareRouteSets(served, fc.Routes, exempt) {
		t.Errorf("%s %s %s: %s", m.Direction, m.Method, m.Path, m.Reason)
	}
	auditExemptions(t, served, fc, exempt)
}

// TestPublicContractMatchesOpenAPI compares the fixture with docs/openapi.json. The two are
// written for different readers by different means - the fixture from the normative table, the
// spec for API consumers - so agreement is evidence. Mismatch in either direction fails.
func TestPublicContractMatchesOpenAPI(t *testing.T) {
	fc := loadPublicContract(t)
	doc := loadOpenAPI(t)
	exempt := exemptions()

	var declared []openAPIRoute
	for path, ops := range doc.Paths {
		for method := range ops {
			m := upperMethod(method)
			if m == "" {
				continue
			}
			declared = append(declared, openAPIRoute{Method: m, Path: path})
		}
	}
	var served []routeSpec
	for _, r := range fc.Routes {
		served = append(served, routeSpec{Method: r.Method, Pattern: r.Path})
	}
	for _, m := range compareOpenAPIRouteSets(served, declared, exempt) {
		t.Errorf("%s %s %s: %s", m.Direction, m.Method, m.Path, m.Reason)
	}

	// Each exemption must actually be declared by the spec, or it is hiding a spec gap.
	declaredKeys := map[string]bool{}
	for _, d := range declared {
		declaredKeys[d.Method+" "+d.Path] = true
	}
	for key := range exempt {
		if !declaredKeys[key] {
			t.Errorf("exemption %q is not declared by docs/openapi.json either", key)
		}
	}
}

// TestContractVersionMatchesFixture ties the server constant to the generated fixture. The
// capability test pins openapi.json info.version to the same manifest value, so the three
// artefacts cannot drift apart silently.
func TestContractVersionMatchesFixture(t *testing.T) {
	fc := loadPublicContract(t)
	if fc.ContractVersion != api.ContractVersion {
		t.Fatalf("api.ContractVersion = %q, fixture = %q", api.ContractVersion, fc.ContractVersion)
	}
	doc := loadOpenAPI(t)
	if doc.Info.Version != fc.ContractVersion {
		t.Fatalf("docs/openapi.json info.version = %q, fixture = %q", doc.Info.Version, fc.ContractVersion)
	}
}

// upperMethod maps an OpenAPI path-item key to a method, or "" for x-* and parameters.
func upperMethod(s string) string {
	switch s {
	case "get", "post", "put", "delete", "patch":
		return strings.ToUpper(s)
	default:
		return ""
	}
}
