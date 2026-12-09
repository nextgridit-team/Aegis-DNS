// Command contractgen writes the public route-table fixture from the normative Appendix R
// table in the internal contract document.
//
// Source of truth: the fenced table under "## Appendix R" in the document named by -contract.
// That table carries METHOD, PATTERN and MINIMUM SCOPE - nothing else normative. This command
// normalises a row into the public fixture:
//
//   - scopes: [] for a "public" row (no credential and no scope), otherwise the one minimum
//     scope named by the table. admin-known-or-bootstrap becomes scopes ["admin"] with
//     public true, because it is a real scope that is reachable without a credential.
//   - public: true for "public" and "admin-known-or-bootstrap".
//   - destructive: derived from the method - DELETE, PUT and PATCH are destructive, and so is
//     any POST that is not a read-shaped /preview endpoint, policy creation, or a policy
//     probe (/policies/{id}/test). Appendix R has no destructive column; this normalisation
//     is stated here so a reviewer can see the rule rather than infer it. The router
//     declares its own flag, so a disagreement is a real mismatch.
//
// The contract version is read from the lane ledger named by -version-file (or passed with
// -version). The ledger is internal process and is not shipped; the fixture is.
//
// Output is deterministic - routes sorted by path then method, fixed field order, two-space
// indent, trailing newline - so a diff means the contract changed.
//
// Usage (internal tree only; the exported tree ships the fixtures, not the inputs):
//
//	make contract-fixture                          # rewrite both fixtures in place
//	go run ./cmd/contractgen -drift-out <dir>      # write both somewhere else (the gate does this)
//	go run ./cmd/contractgen -tree-mode            # internal, public, or a refusal
//
// The three internal documents are found by ROLE, by file name, under the directory named by
// -internal-docs: no shipped file here writes down where the internal tree keeps them, because a
// path into it is internal process vocabulary and this file ships (vocab.go, rule 1; drift.go,
// which owns the lookup). -contract, -version-file and -audit still accept explicit paths for a
// caller outside this tree; the gate and the Makefile use the roles.
// The gate regenerates both into a temp directory and fails on any difference.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

type fixtureRoute struct {
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	Scopes      []string `json:"scopes"`
	Public      bool     `json:"public"`
	Destructive bool     `json:"destructive"`
	// Conflict409 records the contract's EXTRA STATUS column: a name this route accepts is
	// already held, so the route refuses it with 409 and the operator clears it by choosing
	// another name. Omitted when the table says "-", which includes every 409 with a different
	// cause — a reused idempotency key among them — so the fixture diff is just the routes
	// whose name rule the table records.
	Conflict409 bool `json:"conflict_409,omitempty"`
}

type fixture struct {
	ContractVersion string         `json:"contract_version"`
	Routes          []fixtureRoute `json:"routes"`
}

func main() {
	contractPath := flag.String("contract", "", "path to the contract document carrying Appendix R")
	versionFile := flag.String("version-file", "", "path to the contract changelog (newest '## Changes in vX.Y.Z' heading wins)")
	version := flag.String("version", "", "explicit contract version; overrides -version-file")
	outPath := flag.String("out", "", "path to write the route fixture to")
	auditPath := flag.String("audit", "", "path to the internal audit document (parity-audit.json input)")
	auditOut := flag.String("audit-out", "", "path to write the parity-audit fixture to")
	vocabOut := flag.String("vocab-out", "", "path to write the vocabulary-ratchet fixture to")
	vocabCheck := flag.String("vocab-check", "", "path to the vocabulary-ratchet pin to check the tree against")
	vocabDrop := flag.String("vocab-drop", "", "comma-separated shipped paths this change removes, so -vocab-out may drop them from the pin; a path the pin records that this tree no longer carries stops the regeneration without it")
	tracked := flag.String("tracked", "", "tracked-file list to grade, NUL-separated as `git ls-files -z` writes it; the shipped surface is this list minus the internal-only documents (default: git ls-files)")
	driftOut := flag.String("drift-out", "", "regenerate both public fixtures from the internal contract documents into this directory")
	treeModeOut := flag.Bool("tree-mode", false, "print the tree's mode (internal or public) and exit; a tree carrying some but not all of the internal documents fails")
	internalDocs := flag.String("internal-docs", internalDocsRoot, "directory searched, by name, for the internal contract documents")
	flag.Parse()

	// The two questions about the tree come before any document is generated from one: the gate
	// asks -tree-mode which checks are in scope, and -drift-out for the fixtures the drift
	// comparison needs. Both resolve the internal documents by role (drift.go), so neither the
	// gate script nor the Makefile names a path into the internal tree.
	if *treeModeOut {
		mode, err := treeMode(*internalDocs)
		if err != nil {
			fail(err)
		}
		fmt.Println(mode)
		return
	}
	if *driftOut != "" {
		if err := writeDriftFixtures(*internalDocs, *driftOut); err != nil {
			fail(err)
		}
		return
	}

	// The vocabulary ratchet is not a contract fixture: it counts references in the shipped tree
	// rather than normalising a document, and it takes no version. Handled before the rest so its
	// flags do not have to satisfy the contract fixture's requirements.
	if *vocabOut != "" || *vocabCheck != "" {
		if err := runVocabulary(".", *vocabOut, *vocabCheck, *tracked, *vocabDrop); err != nil {
			fail(err)
		}
		return
	}

	// Two fixtures, one binary. The route table and the parity audit are both generated from
	// internal documents and both ship; a second generator binary would be a second place for the
	// same normalisation rules to drift.
	if *outPath == "" && *auditOut == "" {
		fmt.Fprintln(os.Stderr, "contractgen: -out and/or -audit-out is required")
		os.Exit(2)
	}
	if (*outPath != "") != (*contractPath != "") {
		fmt.Fprintln(os.Stderr, "contractgen: -contract and -out go together")
		os.Exit(2)
	}
	if (*auditOut != "") != (*auditPath != "") {
		fmt.Fprintln(os.Stderr, "contractgen: -audit and -audit-out go together")
		os.Exit(2)
	}

	v := *version
	if v == "" {
		if *versionFile == "" {
			fmt.Fprintln(os.Stderr, "contractgen: one of -version or -version-file is required")
			os.Exit(2)
		}
		v = newestVersion(*versionFile)
	}

	if *auditOut != "" {
		if err := writeParityAudit(*auditPath, *auditOut, v); err != nil {
			fail(err)
		}
	}
	if *outPath == "" {
		return
	}
	if err := writeRouteTable(*contractPath, *outPath, v); err != nil {
		fail(err)
	}
}

// fail is the one exit path for a generation error: one line on stderr, status 1.
func fail(err error) {
	fmt.Fprintf(os.Stderr, "contractgen: %v\n", err)
	os.Exit(1)
}

// writeRouteTable normalises Appendix R from contractPath into outPath at contract version v.
func writeRouteTable(contractPath, outPath, v string) error {
	rows, err := parseAppendixR(contractPath)
	if err != nil {
		return err
	}
	routes := make([]fixtureRoute, 0, len(rows))
	for _, r := range rows {
		routes = append(routes, normalise(r))
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Path != routes[j].Path {
			return routes[i].Path < routes[j].Path
		}
		return routes[i].Method < routes[j].Method
	})

	body, err := json.MarshalIndent(fixture{ContractVersion: v, Routes: routes}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	body = append(body, '\n')
	if err := os.MkdirAll(dirOf(outPath), 0o755); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	if err := os.WriteFile(outPath, body, 0o644); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

func dirOf(path string) string {
	if i := strings.LastIndexByte(path, '/'); i > 0 {
		return path[:i]
	}
	return "."
}

type appendixRow struct {
	Method string
	Path   string
	Scope  string
	Extra  string // the "EXTRA STATUS" column: "-" or a status such as "409"
}

// parseAppendixR reads the first fenced table after "## Appendix R". It accepts the exact
// shape the contract uses: a header line whose first field is METHOD, then whitespace-separated
// METHOD PATTERN SCOPE rows.
func parseAppendixR(path string) ([]appendixRow, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	text := string(raw)
	i := strings.Index(text, "## Appendix R")
	if i < 0 {
		return nil, fmt.Errorf("%s has no '## Appendix R' section", path)
	}
	block := text[i:]
	start := strings.Index(block, "```")
	if start < 0 {
		return nil, fmt.Errorf("%s: Appendix R has no fenced table", path)
	}
	block = block[start+3:]
	end := strings.Index(block, "```")
	if end < 0 {
		return nil, fmt.Errorf("%s: Appendix R fence is not closed", path)
	}
	block = block[:end]

	var out []appendixRow
	for _, line := range strings.Split(block, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] == "METHOD" {
			continue
		}
		extra := "-"
		if len(fields) > 3 {
			extra = fields[3]
		}
		out = append(out, appendixRow{Method: fields[0], Path: fields[1], Scope: fields[2], Extra: extra})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: Appendix R parsed to zero routes", path)
	}
	return out, nil
}

func normalise(r appendixRow) fixtureRoute {
	public := r.Scope == "public" || r.Scope == "admin-known-or-bootstrap"
	scopes := []string{}
	switch r.Scope {
	case "public":
		// No credential and no scope: an empty list is the honest encoding.
	case "admin-known-or-bootstrap":
		// Reachable without a credential, but still an admin operation.
		scopes = []string{"admin"}
	default:
		scopes = []string{r.Scope}
	}
	return fixtureRoute{
		Method:      r.Method,
		Path:        r.Path,
		Scopes:      scopes,
		Public:      public,
		Destructive: destructive(r.Method, r.Path),
		Conflict409: r.Extra == "409",
	}
}

// destructive is the normalisation from the normative method/path to the current destructive
// flag. Preview is a mutation-shaped read, policy create adds a policy rather than destroying
// one, and the policy probe observes without changing policy content; all three are POSTs but
// none is destructive.
func destructive(method, path string) bool {
	switch method {
	case "DELETE", "PUT", "PATCH":
		return true
	case "POST":
		switch {
		case strings.HasSuffix(path, "/preview"):
			return false
		case path == "/api/v1/policies":
			return false
		case strings.HasSuffix(path, "/test") && strings.HasPrefix(path, "/api/v1/policies/"):
			return false
		default:
			return true
		}
	default:
		return false
	}
}

var versionHeading = regexp.MustCompile(`(?m)^## Changes in v([0-9]+\.[0-9]+\.[0-9]+)`)

func newestVersion(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "contractgen: read %s: %v\n", path, err)
		os.Exit(1)
	}
	matches := versionHeading.FindAllStringSubmatch(string(raw), -1)
	if len(matches) == 0 {
		fmt.Fprintf(os.Stderr, "contractgen: %s has no '## Changes in vX.Y.Z' heading\n", path)
		os.Exit(1)
	}
	newest := matches[0][1]
	for _, m := range matches[1:] {
		if padded(m[1]) > padded(newest) {
			newest = m[1]
		}
	}
	return newest
}

func padded(v string) string {
	var b strings.Builder
	for _, part := range strings.Split(v, ".") {
		b.WriteString(strings.Repeat("0", 6-len(part)))
		b.WriteString(part)
		b.WriteByte('.')
	}
	return b.String()
}
