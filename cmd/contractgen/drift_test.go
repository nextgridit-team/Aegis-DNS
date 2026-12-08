package main

// The tree-mode and drift proofs. The worst outcome for this change would be one that removed the
// internal paths from the shipped files and quietly stopped detecting an internal tree, so the mode
// question and the document lookup are tested here rather than only exercised by the gate: these are
// what `make gate` and `make contract-fixture` now stand on.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// contractDocsDir is where these scratch trees put the three internal contract documents. A neutral
// name on purpose: the lookup matches the file names under -internal-docs, not the directory they
// sit in, so the directory a test invents needs no resemblance to the real one - and a test that
// only needs a throwaway directory must not spell the internal tree's name, which the published
// vocabulary rule forbids. The checker keeps that token because a guard has to contain what it
// forbids; a temp directory does not.
const contractDocsDir = "docs/contract-src"

// internalScratch writes a tree carrying the three internal contract documents, by role, under the
// directory given. The paths are assembled at run time for the same reason ref() exists: this file
// ships, and a literal path into the internal lane directory would fail the gate it supports.
func internalScratch(t *testing.T, dir string) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"contract": filepath.Join(filepath.Dir(dir), roleContract),
		"ledger":   filepath.Join(dir, roleLedger),
		"audit":    filepath.Join(dir, roleAudit),
	}
	for role, rel := range files {
		body := "## Changes in v1.2.3\n"
		switch role {
		case "contract":
			body = "## Appendix R\n\n```\nMETHOD PATTERN SCOPE\nGET /v1/stats read\n```\n"
		case "audit":
			body = strings.Join([]string{
				"| # | Method | Pattern | Scope | Tool | Notes |",
				"|---|---|---|---|---|---|",
				"| 1 | GET | `/v1/stats` | `read` | `aegis.stats` | - |",
				"",
				"| MCP tool | Declared scope | Served by | Notes | Route |",
				"|---|---|---|---|---|",
				"| `aegis.stats` | `read` | - | - | GET /v1/stats |",
				"",
				"### 3.1 route orphan `/v1/other`",
				"",
			}, "\n")
		}
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	return root
}

// TestTreeModeReportsTheThreeStates: all three documents is an internal tree, none is an exported
// one, and anything between is a refusal rather than a guess.
func TestTreeModeReportsTheThreeStates(t *testing.T) {
	internal := internalScratch(t, contractDocsDir)
	mode, err := treeMode(filepath.Join(internal, "docs"))
	if err != nil {
		t.Fatalf("internal tree: %v", err)
	}
	if mode != "internal" {
		t.Fatalf("mode = %q, want internal", mode)
	}

	public := t.TempDir()
	if err := os.MkdirAll(filepath.Join(public, "docs"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(public, "docs", "building.md"), []byte("notes\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	mode, err = treeMode(filepath.Join(public, "docs"))
	if err != nil {
		t.Fatalf("public tree: %v", err)
	}
	if mode != "public" {
		t.Fatalf("mode = %q, want public", mode)
	}

	// One document present, two gone: a broken tree.
	partial := internalScratch(t, contractDocsDir)
	if err := os.Remove(filepath.Join(partial, contractDocsDir, roleAudit)); err != nil {
		t.Fatalf("remove audit: %v", err)
	}
	mode, err = treeMode(filepath.Join(partial, "docs"))
	if err == nil {
		t.Fatalf("a partial tree answered %q; it must refuse to pick a mode", mode)
	}
	if !strings.Contains(err.Error(), roleAudit) || !strings.Contains(err.Error(), "all-or-none") {
		t.Fatalf("refusal %q does not name the missing document and the rule", err)
	}
}

// TestTreeModeFindsTheDocumentsByRole: the lookup is by file name, so moving the internal directory
// does not break the gate - which is what makes it safe for no shipped file to name that directory.
func TestTreeModeFindsTheDocumentsByRole(t *testing.T) {
	root := internalScratch(t, "docs/moved-elsewhere")
	docs, err := findInternalDocs(filepath.Join(root, "docs"))
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if docs.present() != 3 {
		t.Fatalf("found %d of 3 documents: %+v", docs.present(), docs)
	}
	if !strings.HasSuffix(docs.Ledger, roleLedger) || !strings.HasSuffix(docs.Audit, roleAudit) {
		t.Fatalf("resolved the wrong documents: %+v", docs)
	}
}

// TestFindInternalDocsRefusesATwoFacedRole: two files with one role is a tree nobody can grade, and
// silently picking one would grade the fixture against the wrong document.
func TestFindInternalDocsRefusesATwoFacedRole(t *testing.T) {
	root := internalScratch(t, contractDocsDir)
	second := filepath.Join(root, contractDocsDir, "archive", roleLedger)
	if err := os.MkdirAll(filepath.Dir(second), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(second, []byte("## Changes in v0.9.9\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := findInternalDocs(filepath.Join(root, "docs")); err == nil {
		t.Fatalf("two files named %s were accepted; a role must resolve to one document", roleLedger)
	} else if !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("refusal %q does not say a role must resolve to one document", err)
	}
}

// TestDriftOutRegeneratesBothFixtures is the gate's drift step and the Makefile's target in one
// assertion: one command, one directory, both fixtures, contract version from the ledger.
func TestDriftOutRegeneratesBothFixtures(t *testing.T) {
	root := internalScratch(t, contractDocsDir)
	out := t.TempDir()
	if err := writeDriftFixtures(filepath.Join(root, "docs"), out); err != nil {
		t.Fatalf("drift-out: %v", err)
	}
	for _, name := range []string{routeTableFixture, parityAuditFixture} {
		body, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !strings.Contains(string(body), `"contract_version": "1.2.3"`) {
			t.Fatalf("%s does not carry the ledger's version:\n%s", name, body)
		}
	}
	routes, err := os.ReadFile(filepath.Join(out, routeTableFixture))
	if err != nil {
		t.Fatalf("read route table: %v", err)
	}
	if !strings.Contains(string(routes), "/v1/stats") {
		t.Fatalf("route table has no route:\n%s", routes)
	}
}

// TestDriftOutRefusesAnExportedTree: the target is internal-only and says so rather than writing an
// empty or half fixture.
func TestDriftOutRefusesAnExportedTree(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "docs"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := writeDriftFixtures(filepath.Join(root, "docs"), t.TempDir()); err == nil {
		t.Fatal("an exported tree produced fixtures; the internal documents are the inputs")
	} else if !strings.Contains(err.Error(), "all-or-none") {
		t.Fatalf("refusal %q does not state the all-or-none rule", err)
	}
}
