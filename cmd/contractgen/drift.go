package main

// The internal contract documents are not published, and no shipped file may name where they live:
// a path into the internal lane directory is internal process vocabulary (vocab.go, rule 1). The
// two callers that need them - the Makefile's regeneration target and the gate's drift step - ask
// this binary instead of writing a path down. It resolves the three documents by ROLE and finds
// them by file NAME wherever the internal tree keeps them, so what stays out of every shipped file
// is the one thing a public reader cannot have: the name of the internal directory itself.
//
// Nothing here is hidden from the vocabulary check. The names below are ordinary text in a file
// that ships, and they are not the forbidden tokens: what the rule forbids is a reference into the
// internal directory, and a file name is the handle that survives the directory moving.

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// internalDocsRoot is where an internal tree keeps its contract documents, relative to the module
// root. A public tree has no such directory, which is exactly what makes it public.
const internalDocsRoot = "docs"

// The three roles the two fixtures are generated from, by file name.
const (
	roleContract = "service-interfaces.md" // Appendix R -> route-table.json
	roleLedger   = "CONTRACT-VERSION.md"   // the contract version both fixtures carry
	roleAudit    = "PARITY-AUDIT.md"       // -> parity-audit.json
)

// The fixtures those documents generate, by file name, so a caller can name a directory rather than
// three files.
const (
	routeTableFixture  = "route-table.json"
	parityAuditFixture = "parity-audit.json"
)

// internalDocs is one tree's answer: the three documents it carries, by path, and "" for the ones
// it does not.
type internalDocs struct {
	Contract string
	Ledger   string
	Audit    string
}

func (d internalDocs) paths() []string { return []string{d.Contract, d.Ledger, d.Audit} }

// present counts the roles this tree carries.
func (d internalDocs) present() int {
	n := 0
	for _, p := range d.paths() {
		if p != "" {
			n++
		}
	}
	return n
}

// complete is the all-or-none rule: a tree carries the three documents or none of them. A tree that
// carries one is broken, and the gate must fail on it rather than pick a mode and grade a fixture
// against half its inputs.
func (d internalDocs) complete() error {
	if n := d.present(); n == len(d.paths()) {
		return nil
	}
	missing := make([]string, 0, len(d.paths()))
	for _, role := range []struct {
		name string
		path string
	}{{roleContract, d.Contract}, {roleLedger, d.Ledger}, {roleAudit, d.Audit}} {
		if role.path == "" {
			missing = append(missing, role.name)
		}
	}
	return fmt.Errorf("this tree carries %d of 3 internal contract documents and is missing %s; they are all-or-none, so the gate will not choose a mode for a tree this broken",
		d.present(), strings.Join(missing, ", "))
}

// findInternalDocs looks for the three documents by name under dir. Both tree shapes get an answer:
// a public tree has no such directory and gets three empty paths. Two files claiming one role is an
// error - nobody can say which one is the contract.
func findInternalDocs(dir string) (internalDocs, error) {
	var docs internalDocs
	roles := []struct {
		name string
		slot *string
	}{{roleContract, &docs.Contract}, {roleLedger, &docs.Ledger}, {roleAudit, &docs.Audit}}

	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return docs, nil
	}
	found := map[string][]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		for _, role := range roles {
			if d.Name() == role.name {
				found[role.name] = append(found[role.name], filepath.ToSlash(path))
			}
		}
		return nil
	})
	if err != nil {
		return docs, err
	}
	for _, role := range roles {
		switch matches := found[role.name]; len(matches) {
		case 0:
		case 1:
			*role.slot = matches[0]
		default:
			sort.Strings(matches)
			return docs, fmt.Errorf("%d files under %s are named %s (%s); a role must resolve to exactly one document",
				len(matches), dir, role.name, strings.Join(matches, ", "))
		}
	}
	return docs, nil
}

// treeMode is the gate's first question: which checks are in scope. Three answers, not two, because
// "one document present" is a broken tree - the gate fails there instead of grading a fixture
// against half its inputs.
func treeMode(dir string) (string, error) {
	docs, err := findInternalDocs(dir)
	if err != nil {
		return "", err
	}
	switch docs.present() {
	case len(docs.paths()):
		return "internal", nil
	case 0:
		return "public", nil
	}
	return "", docs.complete()
}

// writeDriftFixtures regenerates both public fixtures from the internal documents into outDir. The
// gate calls it with a temporary directory and diffs; the Makefile calls it with
// docs/public-contract and rewrites the committed fixtures in place.
func writeDriftFixtures(dir, outDir string) error {
	docs, err := findInternalDocs(dir)
	if err != nil {
		return err
	}
	if err := docs.complete(); err != nil {
		return err
	}
	version := newestVersion(docs.Ledger)
	if err := writeParityAudit(docs.Audit, filepath.Join(outDir, parityAuditFixture), version); err != nil {
		return err
	}
	return writeRouteTable(docs.Contract, filepath.Join(outDir, routeTableFixture), version)
}
