package main

// The ratchet's own proofs. The check is a pure comparison over a scanned map, so these tests build
// a tiny tree on disk rather than measuring the real one: the real tree's numbers belong in the
// fixture, not in an assertion that would need editing every time a comment changes.
//
// The surface is the TRACKED set (cmd/contractgen/vocab.go, "SCOPE"), so every scratch tree comes
// with the list that names its files. A test that wrote files without listing them would be
// grading an empty surface and would pass whatever it asserted.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// ref builds a ruling reference at run time. The identifiers in this file are DATA, not citations,
// and they must not raise the pin this file is testing: the ratchet counts literals, and this file
// ships (it lives under cmd/). Concatenation keeps the source free of them while the strings the
// tests feed to the scanner are real.
func ref(prefix, n string) string { return prefix + n }

// scratchTree writes a minimal tree plus the tracked-file list naming it, and returns both.
func scratchTree(t *testing.T, files map[string]string) (root, tracked string) {
	t.Helper()
	root = t.TempDir()
	if files == nil {
		files = map[string]string{}
	}
	// Four files, all of them shipped paths: two trees and two documents that ship. Callers
	// override the bodies they care about. Nothing here is internal-only: the exclusion list names
	// the internal documents one at a time, so a scratch tree that does not name one scans
	// everything it tracks.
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
	names := make([]string, 0, len(files))
	for rel := range files {
		names = append(names, rel)
	}
	sort.Strings(names)
	tracked = filepath.Join(t.TempDir(), "tracked")
	// The list is written the way `git ls-files -z` writes it: one path per NUL, terminator
	// included. A line-separated list cannot express a path that contains a newline, which is the
	// defect the split on newline had - so the tests speak the format the gate feeds.
	if err := os.WriteFile(tracked, []byte(strings.Join(names, "\x00")+"\x00"), 0o644); err != nil {
		t.Fatalf("write tracked list: %v", err)
	}
	return root, tracked
}

func writePin(t *testing.T, files map[string]vocabCounts, total int) string {
	t.Helper()
	body, err := json.MarshalIndent(vocabFixture{Scope: vocabularySurface, Total: total, Files: files}, "", "  ")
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
	root, tracked := scratchTree(t, map[string]string{
		"cmd/keep/main.go": "// the rule, as ruled (" + ref("D", "40") + ").\npackage main\n",
	})
	pin := writePin(t, map[string]vocabCounts{"cmd/keep/main.go": {Rulings: 0}}, 0)

	failures, _, _, err := checkVocabulary(root, pin, tracked)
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

// TestRatchetFailsWhenThePinsOwnTotalIsStale: the per-path comparison runs one path at a time, so
// a rollup that was never regenerated agrees with every entry it carries and passes. The fixture
// has to be consistent with itself before it can be a floor: otherwise the ok line prints two
// numbers that can never be equal and calls it a match, which is how a stale total shipped in a
// real export once already.
func TestRatchetFailsWhenThePinsOwnTotalIsStale(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "// the rule, as ruled (" + ref("D", "40") + ").\npackage keep\n",
	})
	// One reference in the tree; the fixture says one at the path and two in total.
	pin := writePin(t, map[string]vocabCounts{"internal/keep/a.go": {Rulings: 1}}, 2)

	failures, notes, _, err := checkVocabulary(root, pin, tracked)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) != 1 {
		t.Fatalf("failures = %v, want exactly the inconsistency", failures)
	}
	got := failures[0]
	for _, want := range []string{"total is 2", "sum to 1", "regenerate it with -vocab-out"} {
		if !strings.Contains(got, want) {
			t.Fatalf("failure message %q does not name %q", got, want)
		}
	}
	for _, note := range notes {
		if strings.Contains(note, "matches the pin exactly") {
			t.Fatalf("the ok line printed over an inconsistent fixture: %q", note)
		}
	}
}

// TestStalePinTotalIsReportedAsStaleNotAsMovement pins the run's closing line: a total that
// disagrees with its own entries is not a count that moved, so the line must name the
// inconsistency rather than report "count(s) moved away from the pin" over a number that did not.
func TestStalePinTotalIsReportedAsStaleNotAsMovement(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "// " + ref("D", "40") + "\npackage keep\n",
	})
	// One reference in the tree and one at the path; the fixture's headline says two.
	pin := writePin(t, map[string]vocabCounts{"internal/keep/a.go": {Rulings: 1}}, 2)

	_, _, err := captureOutput(t, func() error { return runVocabulary(root, "", pin, tracked, "") })
	if err == nil {
		t.Fatal("a stale pin total passed the run")
	}
	for _, want := range []string{"the pin's total is 2", "sum to 1"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the closing line %q does not name %q", err.Error(), want)
		}
	}
	if strings.Contains(err.Error(), "count(s) moved") {
		t.Fatalf("the closing line blames counts that did not move: %q", err.Error())
	}
}

// TestPinWithARepeatedKeyIsRefused proves the pin is checked for a repeated key on both paths that
// read it. A duplicate "files" key is silently merged by encoding/json - the last copy wins - so a
// check would compare the tree with half the pin and a regeneration would drop entries a reader
// could still see. Both must refuse, naming the file and the key.
func TestPinWithARepeatedKeyIsRefused(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "// " + ref("D", "40") + "\npackage keep\n",
	})
	// Two "files" objects: the first records a path, the empty second one is what Go's decoder
	// keeps. A last-wins read would therefore see a pin that records nothing.
	body := `{"scope":["docs"],"total":1,"files":{"internal/keep/a.go":{"d":1,"adr":0}},"files":{}}` + "\n"

	t.Run("-vocab-check", func(t *testing.T) {
		pin := filepath.Join(t.TempDir(), "pin.json")
		if err := os.WriteFile(pin, []byte(body), 0o644); err != nil {
			t.Fatalf("write pin: %v", err)
		}
		_, _, _, err := checkVocabulary(root, pin, tracked)
		if err == nil {
			t.Fatal(`a pin with a repeated "files" key was checked`)
		}
		for _, want := range []string{pin, `"files"`, "appears twice"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("refusal %q does not name %q", err.Error(), want)
			}
		}
	})

	t.Run("-vocab-out", func(t *testing.T) {
		pin := filepath.Join(t.TempDir(), "pin.json")
		if err := os.WriteFile(pin, []byte(body), 0o644); err != nil {
			t.Fatalf("write pin: %v", err)
		}
		err := writeVocabulary(root, pin, tracked, nil)
		if err == nil {
			t.Fatal(`a pin with a repeated "files" key was regenerated over`)
		}
		for _, want := range []string{pin, `"files"`, "appears twice"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("refusal %q does not name %q", err.Error(), want)
			}
		}
	})
}

// TestRatchetFailsWhenACountFalls: a sweep is allowed, an unrecorded sweep is not. A pin that no
// longer describes the tree is a stale measurement, and a tree could climb back to the old
// allowance one reference at a time without ever tripping the rise check.
func TestRatchetFailsWhenACountFalls(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n",
	})
	pin := writePin(t, map[string]vocabCounts{"internal/keep/a.go": {Rulings: 4, ADRs: 1}}, 5)

	failures, _, _, err := checkVocabulary(root, pin, tracked)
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

// TestPinnedPathThatVanishedFails is the other half of the fall check, and the one the pin exists
// for: a shipped file that disappears. A count that falls fails; a path that goes away used to pass
// - "354 references, pinned 357, 1 pinned path(s) not carried by this tree", exit 0 - because the
// vanishing was reported as a note and never compared. Deleting the file was therefore the cheapest
// way to lower a number without sweeping the pin. It fails now, and the message names the path.
func TestPinnedPathThatVanishedFails(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n\n// " + ref("D", "40") + "\n",
	})
	// The pin records a shipped path that this tree does not carry at all: no file, not in the list.
	pin := writePin(t, map[string]vocabCounts{
		"internal/keep/a.go":    {Rulings: 1},
		"cmd/elsewhere/main.go": {Rulings: 3},
	}, 4)

	failures, notes, _, err := checkVocabulary(root, pin, tracked)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) != 1 {
		t.Fatalf("a pinned path that vanished produced %v, want one failure", failures)
	}
	for _, want := range []string{"cmd/elsewhere/main.go", "does not carry it", "vanishes silently"} {
		if !strings.Contains(failures[0], want) {
			t.Fatalf("failure %q does not name %q", failures[0], want)
		}
	}
	if len(notes) != 0 {
		t.Fatalf("a failing check still reported %v; a vanished path suppresses the match", notes)
	}

	// The run's last line names the path and how many references the pin expected from it, rather
	// than reporting a count movement that no count produced.
	_, _, runErr := captureOutput(t, func() error { return runVocabulary(root, "", pin, tracked, "") })
	if runErr == nil {
		t.Fatal("a tree missing a pinned path passed the run")
	}
	for _, want := range []string{"cmd/elsewhere/main.go is no longer in this tree (3 reference(s) in the pin)"} {
		if !strings.Contains(runErr.Error(), want) {
			t.Fatalf("the run's last line %q does not name %q", runErr.Error(), want)
		}
	}
	if strings.Contains(runErr.Error(), "count(s) moved") {
		t.Fatalf("the run still blames counts that did not move: %q", runErr.Error())
	}
}

// TestRenameReportsBothSides: a rename, a deletion and a mistyped pin all look alike from the
// vanished side - and the one line that tells them apart is the arrival side. A rename must produce
// the vanished line for the old path AND the "count rose from 0" line for the new one, in one run:
// together they are the diagnosis, and stopping at the first is what made the message read
// "restore a file that has moved".
func TestRenameReportsBothSides(t *testing.T) {
	refs := ref("D", "40") + "\n" + ref("D", "71") + "\n" + ref("ADR-", "0001") + "\n"
	for _, c := range []struct {
		name string
		pin  map[string]vocabCounts
		body map[string]string
	}{
		{"a rename",
			map[string]vocabCounts{"docs/openapi.json": {Rulings: 2, ADRs: 1}},
			map[string]string{"docs/openapi-v2.json": refs}},
		{"a pin whose path is mistyped",
			map[string]vocabCounts{"docs/openapi.jsoN": {Rulings: 2, ADRs: 1}},
			map[string]string{"docs/openapi.json": refs}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The names the list carries are the case's own files, taken BEFORE scratchTree:
			// it merges its placeholder documents into the map it is handed, and this case is
			// about a path the tree does NOT carry.
			names := make([]string, 0, len(c.body))
			for rel := range c.body {
				names = append(names, rel)
			}
			root, _ := scratchTree(t, c.body)
			sort.Strings(names)
			tracked := filepath.Join(t.TempDir(), "tracked")
			if err := os.WriteFile(tracked, []byte(strings.Join(names, "\x00")+"\x00"), 0o644); err != nil {
				t.Fatalf("write tracked list: %v", err)
			}
			failures, _, _, err := checkVocabulary(root, writePin(t, c.pin, 3), tracked)
			if err != nil {
				t.Fatalf("check: %v", err)
			}
			joined := strings.Join(failures, "\n")
			if !strings.Contains(joined, "this tree does not carry it") {
				t.Fatalf("the vanished side is missing: %v", failures)
			}
			if !strings.Contains(joined, "count rose from 0 to") {
				t.Fatalf("the arrival side is missing, so a rename reads as a disappearance: %v", failures)
			}
		})
	}
}

// TestPinnedPathOnASweptTreeStillMatches: the control for the check above. A pin that describes the
// tree exactly - every pinned path present, every count equal - still passes, so the new failure is
// about absence and not about pinning at all.
func TestPinnedPathOnASweptTreeStillMatches(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n\n// " + ref("D", "40") + "\n",
	})
	pin := writePin(t, map[string]vocabCounts{"internal/keep/a.go": {Rulings: 1}}, 1)

	failures, notes, _, err := checkVocabulary(root, pin, tracked)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) != 0 {
		t.Fatalf("a pin that matches the tree failed: %v", failures)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "matches the pin exactly (1 references, pinned 1, falls 0)") {
		t.Fatalf("notes do not report the match: %v", notes)
	}
}

// TestRatchetAcceptsARegeneratedPin: the fix the failure message prescribes has to work.
func TestRatchetAcceptsARegeneratedPin(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n",
	})
	lowered := writePin(t, map[string]vocabCounts{"internal/keep/a.go": {Rulings: 0, ADRs: 0}}, 0)

	failures, notes, _, err := checkVocabulary(root, lowered, tracked)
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

// TestRegeneratorRefusesToDropAnUnnamedPinnedPath is the pin's own guard: regenerating is the remedy
// the vanished message recommends, and it is also the move that hides a deletion. A pin that records
// a path this tree no longer carries must stop the write by name, and the pin must be unchanged on
// disk - a refusal that had already truncated the file would be worse than the silence it prevents.
func TestRegeneratorRefusesToDropAnUnnamedPinnedPath(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n\n// " + ref("D", "40") + "\n",
	})
	pin := writePin(t, map[string]vocabCounts{
		"internal/keep/a.go": {Rulings: 1},
		"docs/gone.md":       {Rulings: 2},
	}, 3)
	before, err := os.ReadFile(pin)
	if err != nil {
		t.Fatalf("read pin: %v", err)
	}

	err = writeVocabulary(root, pin, tracked, nil)
	if err == nil {
		t.Fatal("the regenerator dropped a pinned path that this tree no longer carries, silently: that is the deletion the pin exists to make loud")
	}
	for _, want := range []string{"refusing to regenerate the pin", "docs/gone.md", "-vocab-drop"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal %q does not carry %q", err.Error(), want)
		}
	}
	after, err := os.ReadFile(pin)
	if err != nil {
		t.Fatalf("read pin after the refusal: %v", err)
	}
	if string(before) != string(after) {
		t.Fatal("the refusal rewrote the pin anyway")
	}
}

// TestRegeneratorAcceptsADeletionTheChangeNames is the other half: an intended removal is allowed
// once the operator names it, the regenerated pin no longer records it, and the tree then matches.
func TestRegeneratorAcceptsADeletionTheChangeNames(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n\n// " + ref("D", "40") + "\n",
	})
	pin := writePin(t, map[string]vocabCounts{
		"internal/keep/a.go": {Rulings: 1},
		"docs/gone.md":       {Rulings: 2},
	}, 3)

	if err := writeVocabulary(root, pin, tracked, []string{"docs/gone.md"}); err != nil {
		t.Fatalf("a named removal was refused: %v", err)
	}
	failures, notes, _, err := checkVocabulary(root, pin, tracked)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) != 0 {
		t.Fatalf("the regenerated pin does not describe the tree: %v", failures)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "references, pinned 1, falls 0") {
		t.Fatalf("the pin still counts the dropped path: %v", notes)
	}
	raw, err := os.ReadFile(pin)
	if err != nil {
		t.Fatalf("read pin: %v", err)
	}
	if strings.Contains(string(raw), "docs/gone.md") {
		t.Fatal("the dropped path is still in the pin")
	}
}

// TestRegeneratorRefusesADropThatNamesNothing closes the two ways -vocab-drop can be a lie: a name
// the pin does not record (a typo, which drops nothing while reading as if it had) and a name this
// tree still carries (nothing is being removed, so the flag describes a change that is not here).
func TestRegeneratorRefusesADropThatNamesNothing(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n\n// " + ref("D", "40") + "\n",
	})
	pin := writePin(t, map[string]vocabCounts{"internal/keep/a.go": {Rulings: 1}}, 1)

	for _, c := range []struct{ drop, why string }{
		{"docs/typo.md", "does not record"},
		{"internal/keep/a.go", "still tracks"},
	} {
		err := writeVocabulary(root, pin, tracked, []string{c.drop})
		if err == nil {
			t.Fatalf("%q was accepted as a drop", c.drop)
		}
		if !strings.Contains(err.Error(), c.why) {
			t.Fatalf("the refusal for %q does not say %q: %v", c.drop, c.why, err)
		}
	}

	// And the dispatch: a drop is a statement about the pin, so -vocab-check refuses it.
	err := runVocabulary(root, "", pin, tracked, "docs/gone.md")
	if err == nil || !strings.Contains(err.Error(), "belongs to -vocab-out") {
		t.Fatalf("-vocab-drop with -vocab-check was not refused by name: %v", err)
	}
}

// TestRatchetCountsOnlyRulingIdentifiers keeps the token floor honest in the other direction: a
// legitimate addition that mentions no ruling identifier does not move any count, so the ratchet
// never punishes prose.
func TestRatchetCountsOnlyRulingIdentifiers(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": strings.Join([]string{
			"package keep",
			"// The rule is stated in the sentence; " + ref("D", "n") + ", " + ref("D", "1") + " and " + ref("ADR-", "123") + " are not identifiers.",
			"// d40 and adr-0040 are the wrong case, " + ref("D", "1234") + " is too long.",
			"// A new sentence about behaviour, with no ruling reference at all.",
		}, "\n"),
	})
	pin := writePin(t, map[string]vocabCounts{}, 0)

	failures, notes, _, err := checkVocabulary(root, pin, tracked)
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
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "// ruled by " + ref("D", "40") + " and " + ref("D", "71") + ", and " + ref("ADR-", "0042") + ".\n// again " + ref("D", "40") + ".\npackage keep\n",
	})
	files, total, surface, err := scanVocabulary(root, tracked)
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
	if surface.Scanned != 4 || surface.Excluded != 0 {
		t.Fatalf("surface = %+v, want 4 scanned and nothing excluded", surface)
	}
}

// TestRatchetCountsTheReferenceAsWritten is the two-texts decision, asserted rather than argued.
// Rule 1 now grades the raw line as well as the rewritten one; the ratchet counts the raw body and
// nothing else, because a count is what the file says. The reference below wears the same "/.."
// suffix that used to hide a name from rule 1: the ratchet must still count it (a rewrite must not
// be able to lower a pinned number), and rule 1 must not report it (Dnn and ADR-nnnn are not its
// tokens, so the difference between the two texts cannot swallow a hit).
func TestRatchetCountsTheReferenceAsWritten(t *testing.T) {
	body := "the ratio is fixed (" + ref("ADR-", "0007") + "/../x)\n"
	root, tracked := scratchTree(t, map[string]string{"docs/media/demo.md": body})
	pin := writePin(t, map[string]vocabCounts{"docs/media/demo.md": {ADRs: 1}}, 1)

	failures, notes, _, err := checkVocabulary(root, pin, tracked)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) != 0 {
		t.Fatalf("the reference as written fell out of the ratchet: %v", failures)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "matches the pin exactly") {
		t.Fatalf("the pin did not match a body whose reference wears the suffix: %v", notes)
	}
	hits, _, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("rule 1 reported a ruling reference, which is the other rule's token: %s", hitLines(hits))
	}
}

// TestRatchetFixtureIsDeterministic pins the property the gate's diff depends on: writing twice
// produces the same bytes.
func TestRatchetFixtureIsDeterministic(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"cmd/keep/main.go":   "// " + ref("D", "40") + ", " + ref("D", "71") + ", " + ref("ADR-", "0001") + "\npackage main\n",
		"internal/keep/a.go": "// " + ref("D", "42") + "\npackage keep\n",
	})
	a := filepath.Join(t.TempDir(), "a.json")
	b := filepath.Join(t.TempDir(), "b.json")
	if err := writeVocabulary(root, a, tracked, nil); err != nil {
		t.Fatalf("write a: %v", err)
	}
	if err := writeVocabulary(root, b, tracked, nil); err != nil {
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
	root, tracked := scratchTree(t, nil)
	_, _, _, err := checkVocabulary(root, filepath.Join(t.TempDir(), "absent.json"), tracked)
	if err == nil {
		t.Fatal("a missing pin was accepted; it must be a failure, not a skip")
	}
	if !strings.Contains(err.Error(), "missing fixture is a failure") {
		t.Fatalf("error %q does not say why a missing pin is fatal", err)
	}
}

// --- the surface ---------------------------------------------------------------------------------

// TestSurfaceIsTheTrackedSetNotASubset is the defect this scope replaced: the shipped set is every
// tracked path, so a token in the Makefile - a shipped build file outside the old four-path scope -
// fails the gate. A token planted there passed once, which is why this test names that file.
func TestSurfaceIsTheTrackedSetNotASubset(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"Makefile": "gate: ## the gate\n\t# " + ref("REVIEW-", "146") + " " + ref("CODER", "-LOG") + "\n",
	})
	hits, surface, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("hits = %d, want 2 (a review identifier and a lane-log name in a shipped build file):\n%s", len(hits), hitLines(hits))
	}
	if surface.Scanned != 5 {
		t.Fatalf("scanned %d paths, want 5 (the four base files and the Makefile)", surface.Scanned)
	}
	if !strings.Contains(hits[0].File, "Makefile") {
		t.Fatalf("hit is in %s, want Makefile", hits[0].File)
	}
}

// TestSurfacePartitionsTheTrackedSet asserts the equality the two counts exist for: every tracked
// path is either scanned or excluded, so no file can fall outside both, and both numbers are
// reported. It also asserts the IDENTITY of both sides, because a swap that keeps the counts - two
// paths trading places between the lists - would otherwise pass: the excluded side is named per
// enumerated entry, and the scanned side is checked path by path.
//
// The two scripts in one directory are the granularity proof: the transcript the list names is
// excluded, and its neighbour in the same directory is scanned. A new script there trips the guard
// and forces an explicit entry, which is the fail-closed direction.
func TestSurfacePartitionsTheTrackedSet(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"docs/status.md":                      "internal status note\n",
		"docs/adr/0001-stack-choices.md":      "internal ruling\n",
		".githooks/pre-commit":                "#!/bin/sh\n",
		"scripts/transcripts/deploy-drive.sh": "#!/bin/sh\n",
		"scripts/transcripts/new-drive.sh":    "#!/bin/sh\n",
		"docs/public-contract/fresh.json":     "{}\n",
	})
	hits, surface, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("a clean tree produced hits: %s", hitLines(hits))
	}
	// The four base paths, the new public-contract fixture and the transcript the list does not
	// name are scanned; the mapped status note, the mapped ADR directory, the hook and the named
	// transcript are excluded.
	if surface.Scanned != 6 || surface.Excluded != 4 {
		t.Fatalf("surface = %+v, want 6 scanned and 4 excluded", surface)
	}
	if surface.Scanned+surface.Excluded != 10 {
		t.Fatalf("scanned %d + excluded %d is not the ten tracked paths", surface.Scanned, surface.Excluded)
	}
	for _, rel := range []string{
		"docs/openapi.json", "docs/building.md", "docs/public-contract/fresh.json",
		"scripts/transcripts/new-drive.sh",
	} {
		if !surface.carries(rel) {
			t.Fatalf("%s is tracked and not internal-only but was not scanned", rel)
		}
	}
	for _, rel := range []string{
		"docs/status.md", "docs/adr/0001-stack-choices.md", ".githooks/pre-commit",
		"scripts/transcripts/deploy-drive.sh",
	} {
		if surface.carries(rel) {
			t.Fatalf("%s is on the internal-only list but was scanned", rel)
		}
	}
	named := surface.summary()
	for _, want := range []string{"docs/status.md (1)", "docs/adr (1)", ".githooks/pre-commit (1)", "scripts/transcripts/deploy-drive.sh (1)"} {
		if !strings.Contains(named, want) {
			t.Fatalf("the excluded side is not named per entry: %q does not contain %q", named, want)
		}
	}
}

// TestNewDocumentUnderDocsIsScanned is the unit proof for the default-exclusion rule. A default exclusion - "everything
// under docs/ that is not one of these four ships" - passed a full gate over a committed
// docs/release-notes.md carrying a review identifier, because the rule excluded it without anyone
// naming it. The surface has no default now, so the same file is read and its token fails.
func TestNewDocumentUnderDocsIsScanned(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"docs/release-notes.md": "shipped notes\n\nsee " + ref("REVIEW-", "146") + " for the change\n",
	})
	hits, surface, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if surface.carries("docs/release-notes.md") == false {
		t.Fatal("a new document under docs/ was excluded without being named: the guard still has a default")
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %d, want 1 in the new document: %s", len(hits), hitLines(hits))
	}
	if !strings.Contains(hits[0].File, "docs/release-notes.md") {
		t.Fatalf("hit is in %s, want docs/release-notes.md", hits[0].File)
	}
}

// TestExclusionWidenedOverAShippedPathIsRefused is the other half of that rule: the partition
// assertion is satisfied by ANY exclusion rule, so the list has to be checked against something
// that knows what ships. The pin is that record. Widening an entry until it swallows a tracked,
// pinned path fails and names the path.
func TestExclusionWidenedOverAShippedPathIsRefused(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"docs/media/demo.md": "the still (" + ref("D", "40") + ")\n",
	})
	pin := writePin(t, map[string]vocabCounts{"docs/media/demo.md": {Rulings: 1}}, 1)

	// The control: before the widening the pin matches the tree exactly.
	failures, notes, _, err := checkVocabulary(root, pin, tracked)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) != 0 {
		t.Fatalf("the un-widened tree failed the pin: %v", failures)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "matches the pin exactly") {
		t.Fatalf("the un-widened tree did not report a match: %v", notes)
	}

	// One entry widened to cover a directory that holds a shipped, pinned document. It does not
	// overlap another entry, so the list-shape check passes it and only the pin can catch it.
	prev := append([]string(nil), vocabularyExcludedTrees...)
	vocabularyExcludedTrees = append(vocabularyExcludedTrees, "docs/media")
	defer func() { vocabularyExcludedTrees = prev }()

	failures, _, _, err = checkVocabulary(root, pin, tracked)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(failures) == 0 {
		t.Fatal("an exclusion widened over a pinned shipped path passed: widening a prefix is still a way around the guard")
	}
	if !strings.Contains(failures[0], "docs/media/demo.md") {
		t.Fatalf("the failure does not name the path it swallowed: %v", failures)
	}
	if !strings.Contains(failures[0], "may not be widened") {
		t.Fatalf("the failure does not say an exclusion may not be widened: %v", failures)
	}
	// The remedy, in the message: the vanished failure next door says what to do (restore it, or
	// regenerate the pin in the change that removes it), so this one has to as well - and it has
	// to name the list the entry lives in, because "remove the entry" is unactionable without it.
	for _, want := range []string{`remove "docs/media" from vocabularyExcludedPaths`, "cmd/contractgen/vocab.go"} {
		if !strings.Contains(failures[0], want) {
			t.Fatalf("the failure %q does not carry the remedy %q", failures[0], want)
		}
	}

	// The run's last line must name the rule that failed. It used to say "vocabulary ratchet: 1
	// count(s) moved away from the pin", which describes a measurement that did not move.
	_, _, err = captureOutput(t, func() error { return runVocabulary(root, "", pin, tracked, "") })
	if err == nil {
		t.Fatal("the widened tree passed the run")
	}
	for _, want := range []string{`entry "docs/media" covers docs/media/demo.md`} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the run's last line %q does not name %q", err.Error(), want)
		}
	}
	if strings.Contains(err.Error(), "count(s) moved") {
		t.Fatalf("the run still blames counts that did not move: %q", err.Error())
	}
}

// TestExclusionCannotBeWidenedToDocs is the same widening one level up: the prefix the old rule
// used cannot even be expressed, because it would overlap the entries under it.
func TestExclusionCannotBeWidenedToDocs(t *testing.T) {
	prev := append([]string(nil), vocabularyExcludedTrees...)
	vocabularyExcludedTrees = append(vocabularyExcludedTrees, "docs")
	defer func() { vocabularyExcludedTrees = prev }()

	err := validateExclusions()
	if err == nil {
		t.Fatal(`the internal-only list accepted "docs": that is the default exclusion this change removed`)
	}
	if !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("the refusal does not say why %q would swallow its neighbours: %v", "docs", err)
	}
}

// TestExclusionListRefusesADefaultShape: the list may not carry the shapes that exclude a whole
// tree, and two entries may not overlap. Both are list defects no count can see.
func TestExclusionListRefusesADefaultShape(t *testing.T) {
	for _, bad := range []string{"", ".", "/", "docs/", "/docs", "docs//adr"} {
		prev := append([]string(nil), vocabularyExcludedTrees...)
		vocabularyExcludedTrees = append(vocabularyExcludedTrees, bad)
		err := validateExclusions()
		vocabularyExcludedTrees = prev
		if err == nil {
			t.Fatalf("the internal-only list accepted %q; that shape excludes a whole tree", bad)
		}
	}
	prev := append([]string(nil), vocabularyExcludedTrees...)
	vocabularyExcludedTrees = append(vocabularyExcludedTrees, "docs/adr/0001-stack-choices.md")
	err := validateExclusions()
	vocabularyExcludedTrees = prev
	if err == nil {
		t.Fatal("the internal-only list accepted an entry inside another entry; the outer one could then swallow it silently")
	}
	if err := validateExclusions(); err != nil {
		t.Fatalf("the list as shipped does not validate: %v", err)
	}
}

// TestInternalOnlyDocsAreNotScanned: an internal document legitimately carries the vocabulary the
// public tree forbids - the review records are full of it - so the exclusion has to be real. What
// proves it real is that the same token in a shipped path fails in the same walk.
func TestInternalOnlyDocsAreNotScanned(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"docs/status.md": "// " + ref("REVIEW-", "151") + "\n",
	})
	hits, surface, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("an internal-only document was scanned: %s", hitLines(hits))
	}
	if surface.Excluded != 1 {
		t.Fatalf("excluded = %d, want 1 (docs/status.md)", surface.Excluded)
	}
	// The control: the identical body under a shipped path must fail.
	root2, tracked2 := scratchTree(t, map[string]string{
		"docs/building.md": "// " + ref("REVIEW-", "151") + "\n",
	})
	hits2, _, err := scanForbidden(root2, tracked2)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(hits2) != 1 {
		t.Fatalf("the same token under a shipped path produced %d hits, want 1: the exclusion is not the difference", len(hits2))
	}
}

// TestSurfaceRefusesAnUnreadableTrackedPath: a tracked path the walk cannot read is an error, not
// a skip. Otherwise a deleted or unreadable file would quietly leave the surface.
func TestSurfaceRefusesAnUnreadableTrackedPath(t *testing.T) {
	root, tracked := scratchTree(t, nil)
	if err := os.WriteFile(tracked, []byte("cmd/keep/main.go\x00cmd/gone/main.go\x00"), 0o644); err != nil {
		t.Fatalf("rewrite tracked list: %v", err)
	}
	if _, _, err := scanForbidden(root, tracked); err == nil {
		t.Fatal("a tracked path that is not on disk was accepted; it must be an error")
	} else if !strings.Contains(err.Error(), "cmd/gone/main.go") {
		t.Fatalf("error %q does not name the missing path", err)
	}
}

// TestSurfaceRefusesAnEmptyOrDuplicateTrackedSet: an empty list would scan nothing and print green,
// and a duplicate would count one file twice while a third went unread.
func TestSurfaceRefusesAnEmptyOrDuplicateTrackedSet(t *testing.T) {
	root, tracked := scratchTree(t, nil)
	if err := os.WriteFile(tracked, nil, 0o644); err != nil {
		t.Fatalf("truncate tracked list: %v", err)
	}
	if _, _, err := scanForbidden(root, tracked); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("an empty tracked list gave %v, want a refusal that says why", err)
	}
	dup := filepath.Join(t.TempDir(), "dup")
	if err := os.WriteFile(dup, []byte("cmd/keep/main.go\x00cmd/keep/main.go\x00"), 0o644); err != nil {
		t.Fatalf("write duplicate list: %v", err)
	}
	if _, _, err := scanForbidden(root, dup); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("a duplicated tracked path gave %v, want a refusal", err)
	}
}

// TestTrackedListMustBeNULSeparated is the shape of the defect that got a green gate over a
// forbidden file: the list is the set of paths, and only NUL can separate paths, because a path may
// contain a newline.
func TestTrackedListMustBeNULSeparated(t *testing.T) {
	root, _ := scratchTree(t, nil)
	// A line-separated list is refused, not reinterpreted: splitting it on newlines is what turned
	// one path into two.
	lines := filepath.Join(t.TempDir(), "lines")
	if err := os.WriteFile(lines, []byte("cmd/keep/main.go\ndocs/building.md\n"), 0o644); err != nil {
		t.Fatalf("write line list: %v", err)
	}
	if _, _, err := scanForbidden(root, lines); err == nil {
		t.Fatal("a line-separated tracked list was accepted; it cannot distinguish a separator from a path")
	} else if !strings.Contains(err.Error(), "NUL") {
		t.Fatalf("the refusal does not name the format: %v", err)
	}
	// Truncation is refused too: a missing terminator cannot be told from a partial final path.
	truncated := filepath.Join(t.TempDir(), "truncated")
	if err := os.WriteFile(truncated, []byte("cmd/keep/main.go\x00docs/building.md"), 0o644); err != nil {
		t.Fatalf("write truncated list: %v", err)
	}
	if _, _, err := scanForbidden(root, truncated); err == nil {
		t.Fatal("a list with no final NUL was accepted; its last entry may be half a path")
	}
}

// TestTrackedPathWithANewlineIsOnePath is the blocking case, at the unit level: a path that contains
// a newline stays ONE path, so it is scanned like any other and its tokens fail the gate. The
// version that split on newline produced the probe file and a phantom path into the internal lane
// directory - the second excluded by tree, the first read from an untracked shadow - and graded
// neither real file.
func TestTrackedPathWithANewlineIsOnePath(t *testing.T) {
	weird := "internal/zz_probe.go" + "\n" + ref("docs/", "lanes/") + "x.md"
	root, _ := scratchTree(t, map[string]string{
		weird: "package main\n\n// " + ref("REVIEW-", "146") + " " + ref("CODER", "-LOG") + " " + ref("docs/", "lanes/") + "\n",
	})
	// The shadow the old split resolved the first half to: a benign file at that exact path.
	if err := os.WriteFile(filepath.Join(root, "internal/zz_probe.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatalf("write shadow: %v", err)
	}
	tracked := filepath.Join(t.TempDir(), "tracked")
	if err := os.WriteFile(tracked, []byte(weird+"\x00docs/building.md\x00cmd/keep/main.go\x00internal/keep/a.go\x00docs/openapi.json\x00"), 0o644); err != nil {
		t.Fatalf("write tracked list: %v", err)
	}
	hits, surface, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if surface.Scanned+surface.Excluded != 5 {
		t.Fatalf("surface = %d scanned + %d excluded, want the 5 paths the index names", surface.Scanned, surface.Excluded)
	}
	if len(hits) != 3 {
		t.Fatalf("hits = %d, want 3 in the one path with the newline in its name: %s", len(hits), hitLines(hits))
	}
	for _, h := range hits {
		if h.File != weird {
			t.Fatalf("hit is reported against %q, want the one tracked path %q", h.File, weird)
		}
	}
}

// --- rule 1: the hard prohibition ---------------------------------------------------------------
//
// The tokens these tests plant are assembled at run time for the reason ref() exists: this file
// ships, it is inside the surface rule 1 grades, and a literal would make the checker fail itself.

// hitLines renders hits as the gate prints them.
func hitLines(hits []vocabHit) string {
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.String())
	}
	return strings.Join(out, "\n")
}

// TestForbiddenFailsOnReviewIdentifier is the token that reached an export review: a test comment
// citing which review asked for it. The message must name the file, the line, the token and the
// rule, and the surface must show what the scan looked at.
func TestForbiddenFailsOnReviewIdentifier(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"cmd/keep/main.go": "package main\n\n// the evidence " + ref("REVIEW-", "146") + " asked for.\n",
	})
	hits, surface, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	want := "cmd/keep/main.go:3: " + ref("REVIEW-", "146") + " - forbidden by the published vocabulary rule: internal process vocabulary never ships"
	if got := hitLines(hits); got != want {
		t.Fatalf("hit = %q, want %q", got, want)
	}
	if surface.Scanned != 4 {
		t.Fatalf("scanned %d files, want 4 (the scratch tree's four tracked paths)", surface.Scanned)
	}
}

// TestForbiddenFailsOnProseRegister is rule 1's prose arm, and it exists because the identifier
// rules could not see the twenty-two citations that started it: naming a decision record as the
// authority for a behaviour is a sentence, not a token, and every gate step passed it. The planted text is assembled at run time
// for the same reason ref() exists - this file ships, and it is inside the surface it grades.
func TestForbiddenFailsOnProseRegister(t *testing.T) {
	phrases := []string{
		"as " + ref("the ", "ruling") + " requires, one writer per row.",
		"the shape " + ref("the ", "reviewer") + " could not reach with 16 spinners.",
		"this runs " + ref("the ", "blocker") + " end to end.",
		"amended by " + ref("the ", "milestone") + " that asked for it.",
		"R" + "uling comes first: " + ref("The ", "ruling") + " applies, sentence-initial.",
		ref("the ", "reviewer") + "s agree, plural.",
		ref("the  ", "blocker") + " fired, two spaces.",
		// A no-break space between the words is still a space to a reader, so it is still a
		// citation: the pattern covers the Zs category, not only ASCII whitespace.
		strings.Replace(ref("the ", "milestone"), " ", "\u00a0", 1) + " had a no-break space.",
		// The same citation without the hyphen-and-capitals form the first pattern matched: a bare
		// zero-padded number after the word, which is how the phrase reads in ordinary prose.
		"behaviour changed in " + ref("rev", "iew") + " 069 " + ref("B", "1") + ", not since.",
		"signed off in " + ref("Rev", "iew") + "-011 " + ref("N", "2") + ", per the record.",
		"closed by " + ref("rev", "iew") + " #069 " + ref("B", "1") + ", with the hash spelling.",
		"two records settled it: " + ref("rev", "iew") + "s 066/068.",
		"the third form is " + ref("rev", "iew") + " 100, unpadded.",
	}
	for _, body := range phrases {
		root, tracked := scratchTree(t, map[string]string{
			"internal/keep/a.go": "package keep\n\n// " + body + "\n",
		})
		hits, _, err := scanForbidden(root, tracked)
		if err != nil {
			t.Fatalf("scan %q: %v", body, err)
		}
		// At least one hit, and at least one of them is the citation this arm is about: a phrase
		// that carried a work-item label now reports that label too, and a run that reported only
		// the label would not show this arm firing at all.
		if len(hits) == 0 || onlyLabels(hits) {
			t.Fatalf("the prose register in %q produced %d hits (%v), want the citation among them", body, len(hits), hits)
		}
	}
	// A citation that lists two numbers is one finding, and the finding quotes both: a report
	// naming only the first would leave the second for the next round to find.
	for _, body := range []string{
		"two records settled it: " + ref("rev", "iew") + "s 066, 068 and 069.",
		"two records settled it: " + ref("rev", "iew") + "s 066 and 068.",
	} {
		root, tracked := scratchTree(t, map[string]string{
			"internal/keep/a.go": "package keep\n\n// " + body + "\n",
		})
		hits, _, err := scanForbidden(root, tracked)
		if err != nil {
			t.Fatalf("scan %q: %v", body, err)
		}
		// One finding, and it quotes every number in the list, whether the writer joined them
		// with punctuation or with the word that belongs between the last two.
		if len(hits) != 1 || strings.Count(hits[0].Token, "06") != strings.Count(body, "06") {
			t.Fatalf("a citation listing several numbers produced %v, want one finding quoting all of them", hits)
		}
	}
}

// TestForbiddenFailsOnWorkItemLabels pins the third arm over register: the labels findings and
// blockers were tracked under. The phrases are assembled at run time for the same reason the prose
// arm's are - this package ships inside the surface it grades, so its own source may not spell a
// label - and the negatives pin the boundary that keeps the arm from refusing ordinary code: a
// number inside a hex literal, a label with a letter on both sides, and a label in a line that is
// not text at all.
func TestForbiddenFailsOnWorkItemLabels(t *testing.T) {
	labels := []string{
		"the guard named in " + ref("N", "1") + " still fires.",
		"reproduces " + ref("B", "1") + " exactly.",
		"closed under " + ref("N", "12") + ".",
		"that wiring was owed since " + ref("sla", "b 10") + ".",
		"the " + ref("sla", "b-4") + " gap, named rather than invented.",
	}
	for _, body := range labels {
		root, tracked := scratchTree(t, map[string]string{
			"internal/keep/a.go": "package keep\n\n// " + body + "\n",
		})
		hits, _, err := scanForbidden(root, tracked)
		if err != nil {
			t.Fatalf("scan %q: %v", body, err)
		}
		if len(hits) != 1 {
			t.Fatalf("the label in %q produced %d hits, want 1: %v", body, len(hits), hits)
		}
	}
	clean := []string{
		"the value 0" + ref("x", "B") + ref("", "1") + " is a hex literal.",
		"the " + ref("B", "2") + "B path stays as it is.",
		"review 12 files before merging.",
	}
	for _, body := range clean {
		root, tracked := scratchTree(t, map[string]string{
			"internal/keep/a.go": "package keep\n\n// " + body + "\n",
		})
		hits, _, err := scanForbidden(root, tracked)
		if err != nil {
			t.Fatalf("scan %q: %v", body, err)
		}
		if len(hits) != 0 {
			t.Fatalf("%q was refused (%v); the label arm must not grade ordinary code", body, hits)
		}
	}
	// A line carrying control bytes is not text, so a letter and a digit that fall out of
	// compressed bytes by chance are not a citation. The same line with those bytes removed is
	// text, and then the arm fires - the guard is the line's text-ness, and the negative above
	// shows the arm is otherwise alive.
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n\n// \x00\x01 " + ref("N", "1") + " \x02\n",
	})
	if hits, _, err := scanForbidden(root, tracked); err != nil || len(hits) != 0 {
		t.Fatalf("a line carrying control bytes was graded as text: hits=%v err=%v", hits, err)
	}
	if !isTextLine("// a line a person wrote") || isTextLine("// \x00 a byte a compressor wrote") {
		t.Fatal("isTextLine does not separate a line a person could write from compressed bytes")
	}
}

// TestProseRegisterAllowsTheIndefiniteForm is the other half: the rule is about the definite
// article turning a role into a citation, so ordinary prose about a reader, a finder or a round of
// work stays legal. Without this the arm would be a ban on four words and the next author would
// widen it rather than use it.
func TestProseRegisterAllowsTheIndefiniteForm(t *testing.T) {
	allowed := []string{
		"a reviewer can follow this without the code.",
		"the diff for a reviewer to read.",
		"a blocking call, not a blocker in the project sense.",
		"this milestone-free note covers a round of work.",
		// A plain count is not a citation: the digit width is what keeps the rule narrow.
		"review 12 files before merging and 3 after.",
		// Nor is a round number outside the range this project has used. A count in prose is two
		// digits or a round number, and the arm's unpadded form stops at 209 for that reason.
		ref("rev", "iew") + " 500 files, a count rather than a citation.",
		"a second " + ref("rev", "iew") + " 750 ms in, still a duration.",
	}
	for _, body := range allowed {
		root, tracked := scratchTree(t, map[string]string{
			"internal/keep/a.go": "package keep\n\n// " + body + "\n",
		})
		hits, _, err := scanForbidden(root, tracked)
		if err != nil {
			t.Fatalf("scan %q: %v", body, err)
		}
		if len(hits) != 0 {
			t.Fatalf("ordinary prose %q was refused: %v", body, hits)
		}
	}
}

// TestForbiddenFailsOnLaneLog: a lane-log name is the same class of citation as a review number.
func TestForbiddenFailsOnLaneLog(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"internal/keep/a.go": "package keep\n\n// planned in " + ref("CODER", "-LOG") + ", entry 12.\n",
	})
	hits, _, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	want := "internal/keep/a.go:3: " + ref("CODER", "-LOG") + " - forbidden by the published vocabulary rule: internal process vocabulary never ships"
	if got := hitLines(hits); got != want {
		t.Fatalf("hit = %q, want %q", got, want)
	}
}

// TestForbiddenFailsOnEverySpellingOfLaneVocabulary: an arm that knows one spelling of a name is a
// guard on the spelling, not on the name. Both arms below saw exactly one spelling each - a hyphen
// between two words, and no phrase at all - and two shipped files named the same subjects in the
// other spellings and passed. The table feeds every spelling, assembled at run time so this file
// stays clean, and the message must quote the text that matched rather than the pattern, because a
// reader fixing a hit needs to see the words they wrote.
func TestForbiddenFailsOnEverySpellingOfLaneVocabulary(t *testing.T) {
	for _, c := range []struct {
		name string
		text string
		want string
	}{
		{"hyphen", "planned in the " + ref("coder", "-log") + ", entry 12.", ref("coder", "-log")},
		{"space", "the proof in the " + ref("coder ", "log") + " is on the wire.", ref("coder ", "log")},
		{"two spaces", "the proof in the " + ref("coder  ", "log"), ref("coder  ", "log")},
		{"underscore", "the proof in the " + ref("coder_", "log"), ref("coder_", "log")},
		{"possessive", "recorded in the " + ref("coder's ", "log"), ref("coder's ", "log")},
		{"curly possessive", "recorded in the " + ref("coder’s ", "log"), ref("coder’s ", "log")},
		{"plural", "both of the " + ref("coders ", "log") + " entries agree", ref("coders ", "log")},
		{"tab", "the proof is in the " + ref("coder\t", "log"), ref("coder\t", "log")},
		{"no-break space", "the proof is in the " + ref("coder\u00a0", "log"), ref("coder\u00a0", "log")},
		{"em dash", "the proof is in the " + ref("coder\u2014", "log"), ref("coder\u2014", "log")},
		{"plural possessive", "both of the " + ref("coders' ", "log") + " entries agree", ref("coders' ", "log")},
		{"plural on the second word", "read the " + ref("coder ", "logs"), ref("coder ", "logs")},
		{"review, space", "a host run is not accepted by the " + ref("review ", "lane") + ".", ref("review ", "lane")},
		{"review, hyphen", "a host run is not accepted by the " + ref("review-", "lane"), ref("review-", "lane")},
		{"review, slash", "nothing here came from the " + ref("review/", "lane"), ref("review/", "lane")},
		{"review, underscore", "nothing here came from the " + ref("review_", "lane"), ref("review_", "lane")},
		{"review, possessive", "nothing here came from the " + ref("review's ", "lane"), ref("review's ", "lane")},
		{"review, tab", "nothing here came from the " + ref("review\t", "lane"), ref("review\t", "lane")},
		{"review, em dash", "nothing here came from the " + ref("review\u2014", "lane"), ref("review\u2014", "lane")},
		{"review, plural", "nothing here came from the " + ref("review ", "lanes"), ref("review ", "lanes")},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, tracked := scratchTree(t, map[string]string{
				"internal/keep/a.go": "package keep\n\n// " + c.text + "\n",
			})
			hits, _, err := scanForbidden(root, tracked)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			want := "internal/keep/a.go:3: " + c.want + " - forbidden by the published vocabulary rule: internal process vocabulary never ships"
			if got := hitLines(hits); got != want {
				t.Fatalf("hit = %q, want %q", got, want)
			}
		})
	}
}

// TestLaneVocabularyLeavesOrdinaryEnglishAlone: the widened arms must not grow into a rule that
// refuses sentences about reviews or lanes. Each line below is ordinary product prose that contains
// one of the words; none of them names an internal record, so none may be reported.
func TestLaneVocabularyLeavesOrdinaryEnglishAlone(t *testing.T) {
	for _, c := range []struct {
		name string
		text string
	}{
		{"a review, then a lane", "a review of the rule, and a lane for each client"},
		// "reviewer" then "lane": the shape a widening to a bare prefix would catch and a phrase
		// rule must not. Kept because the row above it only proves the words need to be adjacent
		// somewhere in the line, not that the first word has to end there.
		{"reviewer, then lane", "a reviewer " + ref("lane", " ") + "is not a name"},
		{"a log of reviews", "the resolver keeps a log of reviews it refused"},
		{"coder identifier", "the " + ref("coder", "Log") + " field is set by the caller"},
		{"fast lane", "a fast lane and a slow one"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, tracked := scratchTree(t, map[string]string{
				"internal/keep/a.go": "package keep\n\n// " + c.text + "\n",
			})
			hits, _, err := scanForbidden(root, tracked)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if len(hits) != 0 {
				t.Fatalf("ordinary prose was refused: %s", hitLines(hits))
			}
		})
	}
}

// TestForbiddenFailsOnLanePath: a path into the internal lane directory points a public reader at
// a document they cannot have. The message prints the directory, which is what a reader of the
// rule recognises.
func TestForbiddenFailsOnLanePath(t *testing.T) {
	for _, c := range []struct {
		name string
		body string
	}{
		{"with a slash", "read the ledger at " + ref("docs/", "lanes/") + "CONTRACT-VERSION.md."},
		{"the directory name alone", "nothing here opens " + ref("docs/", "lanes") + ": internal process."},
		{"ending a sentence", "the records live under " + ref("docs/", "lanes") + "."},
		{"before a code span", "see `" + ref("docs/", "lanes") + "`"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, tracked := scratchTree(t, map[string]string{
				"internal/keep/a.go": "package keep\n\n// " + c.body + "\n",
			})
			hits, _, err := scanForbidden(root, tracked)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			want := "internal/keep/a.go:3: " + lanePathToken + " - forbidden by the published vocabulary rule: internal process vocabulary never ships"
			if got := hitLines(hits); got != want {
				t.Fatalf("hit = %q, want %q", got, want)
			}
		})
	}
}

// TestLanePathMatchesEveryPOSIXSpelling is the half the pattern alone could not close: a path that
// names the directory is the same document whether it is spelled with a repeated separator, a "."
// component or a "component/.." pair. All three spellings are POSIX-equivalent to the one the
// pattern was written for, git emits none of them, and a careless editor typing a comment can.
func TestLanePathMatchesEveryPOSIXSpelling(t *testing.T) {
	dir := ref("docs/", "lanes")
	for _, c := range []struct {
		name string
		body string
	}{
		{"a dot component", "see docs/./" + ref("lanes", "/x.md") + " for the record."},
		{"a doubled separator", "the records live in docs//" + "lanes and its subdirectories."},
		{"a resolved parent", "see docs/../docs/" + "lanes/x.md, which is the same path."},
		{"a trailing dot component", "the directory is docs/" + "lanes/."},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, tracked := scratchTree(t, map[string]string{
				"internal/keep/a.go": "package keep\n\n// " + c.body + "\n",
			})
			hits, _, err := scanForbidden(root, tracked)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if len(hits) != 1 {
				t.Fatalf("%q produced %d hits, want 1: it names %s", c.body, len(hits), dir)
			}
			if hits[0].Token != lanePathToken {
				t.Fatalf("hit token = %q, want %q", hits[0].Token, lanePathToken)
			}
			if hits[0].Line != 3 {
				t.Fatalf("hit line = %d, want 3: the rewrite may not move a line", hits[0].Line)
			}
		})
	}
}

// TestLanePathSurvivesAParentComponentThatWouldEraseIt is the hole the normaliser opened: it drops
// a "component/.." pair by deleting the component in front of it, and that component can be the very
// name the rule is about. Every case below names a forbidden token in text a reader can see, and the
// rewritten spelling names neither - so a scan that graded only the rewrite returned zero hits on a
// line carrying two. The line number is asserted too: the raw text is graded on the same line the
// reader's editor shows.
func TestLanePathSurvivesAParentComponentThatWouldEraseIt(t *testing.T) {
	lane := ref("docs/", "lanes")
	review := ref("REVIEW-", "146")
	for _, c := range []struct {
		name string
		body string
		want []string
	}{
		{"a parent component that pops the lane directory", "see " + lane + "/../status.md for the note.", []string{lanePathToken}},
		{"a review record popped by two parent components", "and " + review + "/../../zz, which is nothing.", []string{review}},
		{"a lane path popped two levels", "see " + lane + "/../../docs/status.md, the same document.", []string{lanePathToken}},
		{"both names on the one line", "see " + lane + "/../status.md and " + review + "/../../zz", []string{review, lanePathToken}},
		{"a name both texts can see is reported once", "see " + lane + "/x.md and docs//y", []string{lanePathToken}},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, tracked := scratchTree(t, map[string]string{
				"internal/keep/a.go": "package keep\n\n// " + c.body + "\n",
			})
			hits, _, err := scanForbidden(root, tracked)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if len(hits) != len(c.want) {
				t.Fatalf("%q produced %d hits, want %d: the rewrite deleted a name a reader can see: %s",
					c.body, len(hits), len(c.want), hitLines(hits))
			}
			for i, want := range c.want {
				if hits[i].Token != want {
					t.Fatalf("hit %d token = %q, want %q: %s", i, hits[i].Token, want, hitLines(hits))
				}
				if hits[i].Line != 3 {
					t.Fatalf("hit %d line = %d, want 3", i, hits[i].Line)
				}
				if hits[i].File != "internal/keep/a.go" {
					t.Fatalf("hit %d file = %q, want the real index path: a rewrite may not move the finding", i, hits[i].File)
				}
			}
		})
	}
}

// TestEveryPOSIXSpellingStillFailsOnce is the other direction of the same commit: grading the raw
// text as well as the rewritten one may not turn one occurrence into two findings, and it may not
// stop the spellings the rewrite exists for. Each line has exactly one spelling of the directory and
// must produce exactly one hit, printed against the file's real path.
func TestEveryPOSIXSpellingStillFailsOnce(t *testing.T) {
	lane := ref("docs/", "lanes")
	for _, body := range []string{
		"see " + lane + "/x.md",
		"see docs/./" + lane + "/x.md",
		"see docs//" + lane + "/x.md",
		"see docs/../docs/" + lane + "/x.md",
		"see a/../" + lane + "/x.md",
		"nothing here opens " + lane + ":",
	} {
		root, tracked := scratchTree(t, map[string]string{
			"internal/keep/a.go": "package keep\n\n// " + body + "\n",
		})
		hits, _, err := scanForbidden(root, tracked)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		if len(hits) != 1 {
			t.Fatalf("%q produced %d hits, want 1: %s", body, len(hits), hitLines(hits))
		}
		if got, want := hits[0].Token, lanePathToken; got != want {
			t.Fatalf("%q printed token %q, want the canonical %q", body, got, want)
		}
		if got := hits[0].String(); !strings.HasPrefix(got, "internal/keep/a.go:3: ") {
			t.Fatalf("%q printed %q, want the real index path and line", body, got)
		}
	}
}

// TestNormaliseSpellingsCannotInventAName is the guard on the rewrite: collapsing a line may join
// text, never split it, and it may not turn a name that is not the directory into one. The
// component boundary survives normalisation, which is what keeps the two halves of the rule - the
// pattern and its input - from disagreeing.
func TestNormaliseSpellingsCannotInventAName(t *testing.T) {
	dir := ref("docs/", "lanes")
	lane := "lanes"
	for _, c := range []struct {
		in, want string
	}{
		{"docs//" + lane + "/x.md", dir + "/x.md"},
		{"docs/./" + lane + "/x.md", dir + "/x.md"},
		{"docs/../docs/" + lane + "/x.md", dir + "/x.md"},
		{"../docs/" + lane + "/x.md", dir + "/x.md"},
		{dir + "/x.md", dir + "/x.md"},
		{"a/./b is not a path", "a/b is not a path"},
	} {
		if got := normaliseSpellings(c.in); got != c.want {
			t.Fatalf("normaliseSpellings(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestLanePathPatternKeepsTheComponentBoundary is the other half of the same decision: the pattern
// may not be widened into a bare substring match. A path that merely begins with the same letters
// is a different document and must stay clean, or the guard fails on a name it was never about.
func TestLanePathPatternKeepsTheComponentBoundary(t *testing.T) {
	for _, body := range []string{
		ref("docs/", "lanes") + "tash.md is a different document.",
		ref("docs/", "lanes") + "-and-ties.md is too.",
		ref("docs/", "lanes") + "mith.md is a third.",
	} {
		root, tracked := scratchTree(t, map[string]string{
			"internal/keep/a.go": "package keep\n\n// " + body + "\n",
		})
		hits, _, err := scanForbidden(root, tracked)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		if len(hits) != 0 {
			t.Fatalf("%q matched a name that is not the lane directory: %s", body, hitLines(hits))
		}
	}
}

// TestForbiddenReportsEveryHit: one run must list every hit in every file. A gate that stops at the
// first violation charges a full cycle per violation, and the six-file review this rule came from
// is exactly what that costs.
func TestForbiddenReportsEveryHit(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"cmd/keep/main.go":   "// " + ref("REVIEW-", "146") + "\n// " + ref("REVIEW-", "147") + "\npackage main\n",
		"internal/keep/a.go": "package keep\n\n// " + ref("CODER", "-LOG") + "\n",
	})
	hits, _, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(hits) != 3 {
		t.Fatalf("hits = %d, want 3:\n%s", len(hits), hitLines(hits))
	}
	joined := hitLines(hits)
	for _, want := range []string{
		"cmd/keep/main.go:1: " + ref("REVIEW-", "146"),
		"cmd/keep/main.go:2: " + ref("REVIEW-", "147"),
		"internal/keep/a.go:3: " + ref("CODER", "-LOG"),
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("report does not name %q:\n%s", want, joined)
		}
	}
}

// TestForbiddenIsSilentOnACleanTree: no hits, no error, and a count, so silence is never the only
// evidence that the scan ran.
func TestForbiddenIsSilentOnACleanTree(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"cmd/keep/main.go": "package main\n\n// A sentence that states the rule, with no citation.\n",
	})
	hits, surface, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("a clean tree produced hits: %s", hitLines(hits))
	}
	if surface.Scanned != 4 {
		t.Fatalf("scanned %d files, want 4", surface.Scanned)
	}
}

// TestForbiddenNeedsNoLaneDirectory is the exported-tree property. An exported tree carries no lane
// directory, and the scratch tree does not create one, so this asserts both halves: the check runs
// clean without it, and it never stats it.
func TestForbiddenNeedsNoLaneDirectory(t *testing.T) {
	root, tracked := scratchTree(t, nil)
	if _, err := os.Stat(filepath.Join(root, ref("docs/", "lanes/"))); !os.IsNotExist(err) {
		t.Fatalf("the scratch tree has a lane directory (%v); the exported-tree shape is not being tested", err)
	}
	hits, surface, err := scanForbidden(root, tracked)
	if err != nil {
		t.Fatalf("the check needs an internal directory that an exported tree does not have: %v", err)
	}
	if len(hits) != 0 || surface.Scanned != 4 || surface.Excluded != 0 {
		t.Fatalf("surface = %+v, hits = %v; want none over the 4 tracked paths", surface, hits)
	}
}

// TestForbiddenTokensAreNotCounted keeps the two rules apart in the direction that matters: a
// forbidden token must not move the ratchet, or the pin would start describing two different
// things and a planted review number could be "paid for" by deleting a ruling reference.
func TestForbiddenTokensAreNotCounted(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"cmd/keep/main.go": "package main\n\n// " + ref("REVIEW-", "146") + " and " + ref("CODER", "-LOG") + " and " + ref("docs/", "lanes/") + "x.md\n",
	})
	files, total, _, err := scanVocabulary(root, tracked)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if total != 0 || len(files) != 0 {
		t.Fatalf("forbidden tokens moved the ratchet: total %d, files %v", total, files)
	}
}

// TestForbiddenCheckerSourceIsClean: the checker ships and lives inside the surface it grades, so
// its own source must pass it. This is the test that keeps the next editor of this package from
// writing the tokens out as literals and failing the gate they were adding a rule to. It reads
// this package's own files rather than the whole surface on purpose: the whole surface is the
// gate's job, and a test that graded it here would fail the race step before the vocabulary step
// could name the file it found.
func TestForbiddenCheckerSourceIsClean(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(names) == 0 {
		t.Fatal("no Go files found; the working directory is not the package")
	}
	var hits []vocabHit
	for _, name := range names {
		body, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		hits = append(hits, scanBody(name, body)...)
	}
	if len(hits) != 0 {
		t.Fatalf("this package fails the check it defines:\n%s", hitLines(hits))
	}
}

// --- the report ----------------------------------------------------------------------------------

// captureOutput runs f with both streams redirected to pipes and returns what each received.
func captureOutput(t *testing.T, f func() error) (stdout, stderr string, err error) {
	t.Helper()
	outR, outW, pipeErr := os.Pipe()
	if pipeErr != nil {
		t.Fatalf("pipe: %v", pipeErr)
	}
	errR, errW, pipeErr := os.Pipe()
	if pipeErr != nil {
		t.Fatalf("pipe: %v", pipeErr)
	}
	prevOut, prevErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	done := make(chan [2]string, 1)
	go func() {
		var buf [2]string
		buf[0] = readAll(outR)
		buf[1] = readAll(errR)
		done <- buf
	}()
	err = f()
	os.Stdout, os.Stderr = prevOut, prevErr
	_ = outW.Close()
	_ = errW.Close()
	buf := <-done
	return buf[0], buf[1], err
}

// readAll drains a pipe to EOF.
func readAll(r *os.File) string {
	var sb strings.Builder
	b := make([]byte, 4096)
	for {
		n, err := r.Read(b)
		if n > 0 {
			sb.Write(b[:n])
		}
		if err != nil {
			return sb.String()
		}
	}
}

// TestFailingRunPrintsNoOKLine is the report's own rule: a reader scanning a failed gate must not
// meet a verdict before the hits. The ratchet note is true on its own terms - the counts did match
// the pin, it was rule 1 that failed - and it used to be the FIRST line of a run that exited 1.
// What a failing run prints is scope as a measurement, then every hit.
func TestFailingRunPrintsNoOKLine(t *testing.T) {
	root, tracked := scratchTree(t, map[string]string{
		"cmd/keep/main.go": "package main\n\n// " + ref("REVIEW-", "146") + "\n",
	})
	pin := writePin(t, map[string]vocabCounts{}, 0) // the ratchet alone would print "ok: ... matches"

	stdout, stderr, err := captureOutput(t, func() error {
		return runVocabulary(root, "", pin, tracked, "")
	})
	if err == nil {
		t.Fatal("a tree carrying a forbidden token passed the run")
	}
	if strings.Contains(stdout, "ok:") {
		t.Fatalf("a failing run printed an ok: line on stdout:\n%s", stdout)
	}
	if !strings.Contains(stderr, ref("REVIEW-", "146")) {
		t.Fatalf("the failure does not carry the hit:\n%s", stderr)
	}
	if !strings.Contains(stderr, "surface: scanned ") {
		t.Fatalf("the failure does not state what it scanned:\n%s", stderr)
	}
	if first := strings.SplitN(strings.TrimSpace(stderr), "\n", 2)[0]; !strings.HasPrefix(first, "surface: ") {
		t.Fatalf("the first line of a failed run is %q, want the scope measurement", first)
	}
}

// TestCleanRunStillPrintsItsOKLines: suppressing the verdict on failure must not suppress it on
// success, or silence becomes the only report.
func TestCleanRunStillPrintsItsOKLines(t *testing.T) {
	root, tracked := scratchTree(t, nil)
	pin := writePin(t, map[string]vocabCounts{}, 0)

	stdout, _, err := captureOutput(t, func() error {
		return runVocabulary(root, "", pin, tracked, "")
	})
	if err != nil {
		t.Fatalf("a clean tree failed: %v", err)
	}
	joined := stdout
	for _, want := range []string{"ok: no forbidden vocabulary in 4 of 4 tracked paths", "ok: the tree matches the pin exactly"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("a clean run does not report %q:\n%s", want, joined)
		}
	}
}

// onlyLabels reports whether every hit is a work-item label rather than the register this test is
// about. The labels are assembled here for the same reason the phrases are.
func onlyLabels(hits []vocabHit) bool {
	label := regexp.MustCompile(`^(?:` + ref("N", "") + `|` + ref("B", "") + `)[0-9]{1,2}$|^` + ref("sla", "b") + `[ -][0-9]+$`)
	for _, h := range hits {
		if !label.MatchString(h.Token) {
			return false
		}
	}
	return true
}
