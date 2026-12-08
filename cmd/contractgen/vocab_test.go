package main

// The ratchet's own proofs. The check is a pure comparison over a scanned map, so these tests build
// a tiny tree on disk rather than measuring the real one: the real tree's numbers belong in the
// fixture, not in an assertion that would need editing every time a comment changes.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ref builds a ruling reference at run time. The identifiers in this file are DATA, not citations,
// and they must not raise the pin this file is testing: the ratchet counts literals, and this file
// ships (it lives under cmd/). Concatenation keeps the source free of them while the strings the
// tests feed to the scanner are real.
func ref(prefix, n string) string { return prefix + n }

// scratchTree writes a minimal tree with the ratchet's scope so scanVocabulary can walk it.
func scratchTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	if files == nil {
		files = map[string]string{}
	}
	// The scope includes two directories and two exact files; all four must exist for a scan.
	for _, dir := range []string{"cmd", "internal", "docs"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	base := map[string]string{
		"docs/openapi.json":  `{"openapi":"3.1.0"}`,
		"docs/building.md":   "build notes",
		"cmd/keep/main.go":   "package main",
		"internal/keep/a.go": "package keep",
	}
	for k, v := range base {
		if _, given := files[k]; !given { // the caller's body wins over the placeholder
			files[k] = v
		}
	}
	for rel, body := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir for %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	return root
}

func writePin(t *testing.T, files map[string]vocabCounts, total int) string {
	t.Helper()
	body, err := json.MarshalIndent(vocabFixture{Scope: vocabularyScope, Total: total, Files: files}, "", "  ")
	if err != nil {
		t.Fatalf("marshal pin: %v", err)
	}
	path := filepath.Join(t.TempDir(), "pin.json")
	if err := os.WriteFile(path, append(body, '\n'), 0o644); err != nil {
		t.Fatalf("write pin: %v", err)
	}
	return path
}

// TestRatchetFailsWhenACountRises is the ratchet's whole purpose: one reference added to a shipped
// file fails, and the message names the file, the token family and both numbers.
func TestRatchetFailsWhenACountRises(t *testing.T) {
	root := scratchTree(t, map[string]string{
		"cmd/keep/main.go": "// the rule, as ruled (" + ref("D", "40") + ").\npackage main\n",
	})
	pin := writePin(t, map[string]vocabCounts{"cmd/keep/main.go": {Rulings: 0}}, 0)

	failures, _, err := checkVocabulary(root, pin)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) != 1 {
		t.Fatalf("failures = %v, want exactly one", failures)
	}
	got := failures[0]
	for _, want := range []string{"cmd/keep/main.go", "Dnn", "from 0 to 1", "pin 0"} {
		if !strings.Contains(got, want) {
			t.Fatalf("failure message %q does not name %q", got, want)
		}
	}
}

// TestRatchetFailsWhenACountFalls: a sweep is allowed, an unrecorded sweep is not. A pin that no
// longer describes the tree is a stale measurement, and a tree could climb back to the old
// allowance one reference at a time without ever tripping the rise check.
func TestRatchetFailsWhenACountFalls(t *testing.T) {
	root := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n",
	})
	pin := writePin(t, map[string]vocabCounts{"internal/keep/a.go": {Rulings: 4, ADRs: 1}}, 5)

	failures, _, err := checkVocabulary(root, pin)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) != 2 {
		t.Fatalf("a fall produced %d failures, want 2 (one per token kind): %v", len(failures), failures)
	}
	joined := strings.Join(failures, "\n")
	for _, want := range []string{"fell from 4 to 0", "fell from 1 to 0", "regenerate the pin in this change"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("failure message %q does not name %q", joined, want)
		}
	}
}

// TestRatchetAcceptsARegeneratedPin: the fix the failure message prescribes has to work.
func TestRatchetAcceptsARegeneratedPin(t *testing.T) {
	root := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n",
	})
	lowered := writePin(t, map[string]vocabCounts{"internal/keep/a.go": {Rulings: 0, ADRs: 0}}, 0)

	failures, notes, err := checkVocabulary(root, lowered)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) != 0 {
		t.Fatalf("a regenerated pin still failed: %v", failures)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "matches the pin exactly") {
		t.Fatalf("notes do not report the match: %v", notes)
	}
}

// TestRatchetCountsOnlyRulingIdentifiers keeps the token floor honest in the other direction: a
// legitimate addition that mentions no ruling identifier does not move any count, so the ratchet
// never punishes prose.
func TestRatchetCountsOnlyRulingIdentifiers(t *testing.T) {
	root := scratchTree(t, map[string]string{
		"internal/keep/a.go": strings.Join([]string{
			"package keep",
			"// The rule is stated in the sentence; " + ref("D", "n") + ", " + ref("D", "1") + " and " + ref("ADR-", "123") + " are not identifiers.",
			"// d40 and adr-0040 are the wrong case, " + ref("D", "1234") + " is too long.",
			"// A new sentence about behaviour, with no ruling reference at all.",
		}, "\n"),
	})
	pin := writePin(t, map[string]vocabCounts{}, 0)

	failures, notes, err := checkVocabulary(root, pin)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) != 0 {
		t.Fatalf("prose without identifiers tripped the ratchet: %v", failures)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "matches the pin exactly") {
		t.Fatalf("notes do not report the clean tree: %v", notes)
	}
}

// TestRatchetCountsRealTokens is the positive side of the same coin: when identifiers ARE present
// they are counted, once each.
func TestRatchetCountsRealTokens(t *testing.T) {
	root := scratchTree(t, map[string]string{
		"internal/keep/a.go": "// ruled by " + ref("D", "40") + " and " + ref("D", "71") + ", and " + ref("ADR-", "0042") + ".\n// again " + ref("D", "40") + ".\npackage keep\n",
	})
	files, total, err := scanVocabulary(root)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	got := files["internal/keep/a.go"]
	if got.Rulings != 3 || got.ADRs != 1 {
		t.Fatalf("counted %+v, want 3 rulings and 1 ADR", got)
	}
	if total != 4 {
		t.Fatalf("total = %d, want 4", total)
	}
}

// TestRatchetFixtureIsDeterministic pins the property the gate's diff depends on: writing twice
// produces the same bytes.
func TestRatchetFixtureIsDeterministic(t *testing.T) {
	root := scratchTree(t, map[string]string{
		"cmd/keep/main.go":   "// " + ref("D", "40") + ", " + ref("D", "71") + ", " + ref("ADR-", "0001") + "\npackage main\n",
		"internal/keep/a.go": "// " + ref("D", "42") + "\npackage keep\n",
	})
	a := filepath.Join(t.TempDir(), "a.json")
	b := filepath.Join(t.TempDir(), "b.json")
	if err := writeVocabulary(root, a); err != nil {
		t.Fatalf("write a: %v", err)
	}
	if err := writeVocabulary(root, b); err != nil {
		t.Fatalf("write b: %v", err)
	}
	ba, err := os.ReadFile(a)
	if err != nil {
		t.Fatalf("read a: %v", err)
	}
	bb, err := os.ReadFile(b)
	if err != nil {
		t.Fatalf("read b: %v", err)
	}
	if string(ba) != string(bb) {
		t.Fatalf("two generations differ:\n%s\n---\n%s", ba, bb)
	}
}

// TestRatchetMissingPinIsAFailure: the gate must not treat an absent pin as nothing to check.
func TestRatchetMissingPinIsAFailure(t *testing.T) {
	root := scratchTree(t, nil)
	_, _, err := checkVocabulary(root, filepath.Join(t.TempDir(), "absent.json"))
	if err == nil {
		t.Fatal("a missing pin was accepted; it must be a failure, not a skip")
	}
	if !strings.Contains(err.Error(), "missing fixture is a failure") {
		t.Fatalf("error %q does not say why a missing pin is fatal", err)
	}
}
