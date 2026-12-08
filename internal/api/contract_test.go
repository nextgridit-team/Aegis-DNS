package api_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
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

// TestPublicContractMatchesRouter is the router-against-fixture guard in the published tree: the
// router and the fixture must name the same routes in both directions, and every matched pair must
// agree on scopes, public and destructive. The fixture is generated from the internal contract
// document and the router declares its own values, so agreement is evidence, not self-comparison.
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

	// The contract document's EXTRA STATUS column is carried by the fixture; every route that
	// declares 409 there must declare it in the published spec too.
	for _, r := range fc.Routes {
		if !r.Conflict409 {
			continue
		}
		op, ok := doc.Paths[r.Path][strings.ToLower(r.Method)]
		if !ok {
			continue // path/method parity is reported above
		}
		if _, ok := op.Responses["409"]; !ok {
			t.Errorf("fixture declares 409 on %s %s but docs/openapi.json does not", r.Method, r.Path)
		}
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

// contractVersionCarrier is one place the contract version is written, named as a reader would
// find it. A version bump has to touch all of them, and the failure anyone remembers is the one
// that says which of them still disagrees.
type contractVersionCarrier struct {
	name  string
	value string
	// err is set when the carrier could not be read at all: an unreadable carrier is a
	// disagreement reported in the same message, not a reason to stop at the first one.
	err error
}

// TestContractVersionAgreesAcrossAllCarriers compares every carrier of the contract version and
// reports ALL of the disagreements at once.
//
// Two carriers live in documents rather than in generated data, and both have gone stale in this
// repository before: the Appendix R heading names the version of the table underneath it, and the
// newest `## Changes in vX.Y.Z` heading in the ledger is what the fixture generator reads. A heading
// is a carrier like any other - a reader who greps the contract for its version finds it - so it is
// compared here instead of being trusted to move with the rest.
//
// The existing assertions are kept: TestContractVersionMatchesFixture ties the code constant to the
// route fixture and the OpenAPI document, and the capability test pins the manifest to the same
// value. Each fails at its first mismatch, which is fine for a two-way comparison and not enough
// for four: a bump that misses one carrier surfaces as whichever test ran first, and because the
// fixtures are generated, a half-done bump can read as a drift error rather than a version error.
// This test answers one question — do all four carry the same number — and answers it in one line.
//
// It reads the artefacts as data. Nothing here regenerates anything, so the same test runs in an
// exported tree where three of the four carriers are the only copy of the number that exists.
func TestContractVersionAgreesAcrossAllCarriers(t *testing.T) {
	openapi := loadOpenAPI(t)
	fixture := loadPublicContract(t)

	var audit auditVersionCarrier
	audit.Version, audit.err = readParityAuditVersion(parityAuditPath)

	carriers := []contractVersionCarrier{
		{name: "internal/api/routes.go ContractVersion (the reference)", value: api.ContractVersion},
		{name: "docs/openapi.json info.version", value: openapi.Info.Version},
		{name: "docs/public-contract/route-table.json contract_version", value: fixture.ContractVersion},
		{name: "docs/public-contract/parity-audit.json contract_version", value: audit.Version, err: audit.err},
	}

	// The contract document is a contract SOURCE, and a public export does not carry it: the export
	// ships the generated fixtures and the OpenAPI document, which is why the gate prints
	// "contract sources absent; drift check NOT RUN" there. So this carrier is graded where the
	// document exists and named as not graded where it does not - and the tree that is half
	// internal is still refused, because the gate decides the mode from the three sources together
	// and fails a tree that has one of them and not the others, before any test runs.
	//
	// An existing document that cannot be read is a disagreement like any other: only "no such
	// file" is accepted as absence, so a permissions problem or a directory in its place is
	// reported rather than waved through.
	appendixR, err := readAppendixRVersion(serviceInterfacesPath)
	switch {
	case err == nil:
		carriers = append(carriers, contractVersionCarrier{
			name: "docs/service-interfaces.md Appendix R heading", value: appendixR,
		})
	case errors.Is(err, fs.ErrNotExist):
		noteToTranscript(t, fmt.Sprintf("not graded: the contract document's Appendix R heading - this tree carries no contract source (a public export does not ship one); the other %d carriers are compared",
			len(carriers)-1))
	default:
		t.Fatalf("%s Appendix R heading could not be read: %v", serviceInterfacesPath, err)
	}

	// The code constant is the reference the other three are expected to carry: it is the value the
	// server reports, and a fixture that disagrees with it is stale regardless of which is "right".
	want := carriers[0].value
	if want == "" {
		t.Fatal("internal/api/routes.go ContractVersion is empty: there is nothing for the carriers to agree with")
	}

	var bad []string
	for _, c := range carriers[1:] {
		switch {
		case c.err != nil:
			bad = append(bad, fmt.Sprintf("%s could not be read: %v", c.name, c.err))
		case c.value != want:
			bad = append(bad, fmt.Sprintf("%s = %q", c.name, c.value))
		}
	}
	if len(bad) > 0 {
		t.Fatalf("contract version %q is not carried everywhere (%d of the %d other carriers disagree%s): %s",
			want, len(bad), len(carriers)-1, singularS(len(bad)), strings.Join(bad, "; "))
	}
}

// singularS returns "s" only when the count is one: singularS(1) == "s" is when the verb must be
// singular. Named for what it produces, not for the plural case it is usually called in.
func singularS(n int) string {
	if n == 1 {
		return "s"
	}
	return ""
}

// parityAuditPath is the second published fixture: the route↔tool mapping, which carries the same
// contract version as the route table so a regeneration that refreshed one is visible.
const parityAuditPath = "../../docs/public-contract/parity-audit.json"
const serviceInterfacesPath = "../../docs/service-interfaces.md"

// readAppendixRVersion reads the version out of Appendix R's heading. The heading is
// "## Appendix R — normative REST route table (v1.0.64)": the table's own name for the version of
// the surface underneath it, and the line a reader greps when they want to know which contract they
// are looking at. Returning an error rather than "" when it cannot be found keeps a missing heading
// a reported disagreement instead of a silent pass.
func readAppendixRVersion(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	heading := regexp.MustCompile(`(?m)^## Appendix R\b.*\(v([0-9]+\.[0-9]+\.[0-9]+)\)\s*$`)
	m := heading.FindSubmatch(raw)
	if m == nil {
		return "", fmt.Errorf("no '## Appendix R ... (vX.Y.Z)' heading")
	}
	return string(m[1]), nil
}

// auditVersionCarrier exists so an unreadable fixture and a disagreeing one take the same path
// through the report above.
type auditVersionCarrier struct {
	Version string
	err     error
}

// readParityAuditVersion reads just the version out of the parity-audit fixture.
func readParityAuditVersion(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var fx struct {
		ContractVersion string `json:"contract_version"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		return "", fmt.Errorf("not valid JSON: %w", err)
	}
	return fx.ContractVersion, nil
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

// noteToTranscript writes a line that a PASSING run must still be able to show: a public export
// grades four of the five contract carriers, never five, and this test is the one place that says
// so out loud. It writes to two sinks, and the judgement on each is different:
//
//   - DNS_TEST_TAIL_LOG, the step's own log: load-bearing. The gate exports it, so this is the
//     record that survives a run nobody watches.
//   - stderr: for a person running the package by hand, and the copy `go test -v` shows too.
//
// Not t.Logf: `go test` discards it without -v, which is why this helper exists, and with -v it
// would print the same line a second time straight after the stderr copy.
//
// The line names the document by role rather than by path, because the path of a document a public
// export deliberately does not carry is not something a public reader needs told.
//
// A notice that reaches neither sink is a claim the transcript does not carry.
func noteToTranscript(t *testing.T, line string) {
	t.Helper()
	fmt.Fprintln(os.Stderr, line)
	if path := os.Getenv("DNS_TEST_TAIL_LOG"); path != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatalf("cannot record %q in %q (DNS_TEST_TAIL_LOG): %v - an absent record must never be the pass case", line, path, err)
		}
		defer func() { _ = f.Close() }()
		if _, err := fmt.Fprintln(f, line); err != nil {
			t.Fatalf("cannot record %q in %q: %v", line, path, err)
		}
	}
}
