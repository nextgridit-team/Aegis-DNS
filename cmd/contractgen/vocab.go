package main

// The published vocabulary rule, enforced in two rules over ONE surface.
//
// The rule (stated in the internal lane loop document, which does not ship) splits the tokens by
// whether a grep can find every one of them:
//
//  1. Review identifiers, lane-log names and references into the internal lane directory are
//     FORBIDDEN. They name documents that never ship and have no standing in a published tree: a
//     comment that cites which review said something tells a public reader there is an internal
//     record they cannot see. A grep finds every one, so this rule is a hard prohibition -
//     scanForbidden fails the gate on a single hit and prints every hit it found.
//  2. Ruling references (Dnn, ADR-nnnn) usually appear as a parenthesis after a sentence that
//     already states the rule. No grep can tell that case from one where the identifier IS the
//     statement, so this rule is a ratchet: per-file counts are pinned, a rise fails, a fall is
//     allowed. That is checkVocabulary, and rule 1 does not touch it: the pin stays a pin, because
//     a forbidden token is never a counted reference and folding one in would make the pin's
//     number describe two different things.
//
// SCOPE, and why it is derived rather than listed: the surface must be what SHIPS, and the gate
// must be able to prove that it is. An earlier version stated the surface as four paths (two
// trees, two documents) and certified a tree it had not looked at: a token planted in the Makefile
// passed, because the four-path subset was not the 201 tracked paths and it excluded the
// highest-churn file in the repository. So the surface is the repository's own answer to "what is
// in this tree" - `git ls-files`, or the list `make gate` hands the container from the host,
// because a linked worktree's .git is outside the mount - minus the internal-only documents
// enumerated below. scanVocabulary and scanForbidden both walk that one list, through walkShipped.
//
// WHY THE EXCLUSION IS A RULE AND NOT A LIST: the internal directory's own name is one of the
// forbidden tokens (rule 1), so a shipped file that enumerated the excluded paths would trip the
// prohibition it is implementing. It is stated instead as three named trees plus an allowlist of
// the documents under docs/ that ship: a new internal document needs no entry, and a new document
// that DOES ship has to be added here. That addition is visible, because every green run prints
// both counts - scanned and excluded - and the two are asserted to be exactly the tracked set.
//
// WHAT THE SURFACE DOES NOT DEPEND ON: no manifest, no internal document, nothing an exported tree
// lacks. A public and an internal tree of the same revision produce the same surface for every
// path they share, which is why one pin covers both modes.
//
// This file is INSIDE the surface it enforces, so its own prose obeys the rule: the forbidden
// tokens are assembled from pieces at run time rather than written as literals, for the same reason
// vocab_test.go assembles the identifiers it feeds the ratchet. A checker that shipped the tokens
// it forbids would fail its own gate.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// The shipped surface, as rules over the tracked set. See the SCOPE note above.
var (
	// vocabularyExcludedTrees are tracked trees that are internal process and never ship: the
	// team's git hook (the published package installs none) and the scripted acceptance
	// transcripts that `make compose-smoke` looks for.
	vocabularyExcludedTrees = []string{".githooks/", "scripts/transcripts/"}

	// vocabularyShippedDocs is every documentation path that ships. A tracked path under docs/
	// that is not one of these is internal process: the contract documents, the ruling records,
	// the acceptance records, the lane records and the status notes all live there and none of
	// them ship. The public-contract and media directories are listed whole, so a new fixture or
	// a new asset is in scope without an edit here.
	vocabularyShippedDocs = []string{"docs/building.md", "docs/media/", "docs/openapi.json", "docs/public-contract/"}

	// vocabularySurface is what the fixture records as its scope. A copy of the tracked set in
	// the pin would be a second list to keep in step, which is the defect this replaced, so the
	// pin records the rule and the gate measures the set.
	vocabularySurface = []string{
		"git-tracked (or the list make gate passes in), minus internal-only",
		"excluded trees: " + strings.Join(vocabularyExcludedTrees, " "),
		"docs/ ships only: " + strings.Join(vocabularyShippedDocs, " "),
	}
)

// internalOnly reports whether a tracked path is internal process and never ships. It is total: a
// path is either shipped or internal-only, never both and never neither, which is what lets the
// scan assert that scanned + excluded is the tracked set.
func internalOnly(rel string) bool {
	for _, tree := range vocabularyExcludedTrees {
		if strings.HasPrefix(rel, tree) {
			return true
		}
	}
	if !strings.HasPrefix(rel, "docs/") {
		return false
	}
	for _, shipped := range vocabularyShippedDocs {
		if rel == shipped || (strings.HasSuffix(shipped, "/") && strings.HasPrefix(rel, shipped)) {
			return false
		}
	}
	return true
}

// trackedPaths is the repository's answer to "what is in this tree", sorted. A list passed in wins
// (`make gate` passes one from the host, because a linked worktree's git dir is outside the
// container's mount); otherwise git is asked. Failing to learn the tracked set is an error and not
// an empty surface: a scan over nothing prints green and proves nothing.
func trackedPaths(root, list string) ([]string, error) {
	if list != "" {
		raw, err := os.ReadFile(list)
		if err != nil {
			return nil, fmt.Errorf("read the tracked-file list %s: %w", list, err)
		}
		return splitPaths(string(raw))
	}
	// -C so the answer is about the tree being graded, not the process's working directory.
	out, err := exec.Command("git", "-c", "safe.directory=*", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		return nil, fmt.Errorf("no tracked-file list was given and git cannot list %s: %w (run make gate, which passes the list in from the host)", root, err)
	}
	return splitPaths(string(out))
}

// splitPaths parses a newline- or NUL-separated path list. A duplicate is an error: two entries for
// one path would count it twice and let a third path go unread without changing either total.
func splitPaths(raw string) ([]string, error) {
	paths := strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\x00' })
	sort.Strings(paths)
	for i := 1; i < len(paths); i++ {
		if paths[i] == paths[i-1] {
			return nil, fmt.Errorf("the tracked-file list names %s twice", paths[i])
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("the tracked-file list is empty; a surface of nothing proves nothing")
	}
	return paths, nil
}

var (
	rulingRefRe = regexp.MustCompile(`\bD[0-9]{2,3}\b`)
	adrRefRe    = regexp.MustCompile(`\bADR-[0-9]{4}\b`)

	// Rule 1's three tokens. Each pattern is assembled so this file's SOURCE carries no matching
	// text: the review pattern would not match its own character class anyway (the source has
	// "[0-9]" after the hyphen, not a digit), but the other two would match themselves, and a
	// checker that trips on its own source is a checker nobody can keep green.
	reviewRefRe   = regexp.MustCompile("REVIEW" + `-[0-9]+`)
	laneLogRefRe  = regexp.MustCompile("CODER" + "-LOG")
	lanePathRefRe = regexp.MustCompile("docs" + "/" + "lanes/")
	// lanePathToken is what the failure message prints for a lane-path hit: the prefix the rule
	// names, spelled the way a reader of the rule would recognise it.
	lanePathToken = "docs" + "/" + "lanes/"
)

// vocabCounts is one file's pinned counts. A file with no references is absent from the fixture:
// the absence means zero, which is why falling is free and why a new clean file needs no entry.
type vocabCounts struct {
	Rulings int `json:"d"`
	ADRs    int `json:"adr"`
}

type vocabFixture struct {
	Scope []string               `json:"scope"`
	Total int                    `json:"total"`
	Files map[string]vocabCounts `json:"files"`
}

// surfaceScan is what one walk measured: the tracked paths it read and the tracked paths it left
// out because they are internal-only. Both are printed and both are checked against the tracked
// set, so "scanned 199" is never mistaken for the whole tree.
type surfaceScan struct {
	Scanned  int
	Excluded int
	// paths is the scanned set itself. checkVocabulary needs it to tell a pinned file whose
	// references all went away (a fall, which must fail) from a pinned file this tree does not
	// carry (not on the surface, which is a different thing).
	paths map[string]bool
}

// carries reports whether this tree scanned the path.
func (s surfaceScan) carries(rel string) bool { return s.paths[rel] }

// walkShipped enumerates the shipped surface and hands each file's bytes to visit, once. It is the
// single place the surface is realised, so both rules grade the same files. Nothing is filtered
// beyond the internal-only rule: a pin or a prohibition that quietly ignored *.md or testdata would
// be a guard with a hole shaped like itself, and binary assets are scanned as bytes for the same
// reason - the walk has no opinion about types.
func walkShipped(root, tracked string, visit func(rel string, body []byte)) (surfaceScan, error) {
	paths, err := trackedPaths(root, tracked)
	if err != nil {
		return surfaceScan{}, err
	}
	surface := surfaceScan{paths: map[string]bool{}}
	for _, rel := range paths {
		if internalOnly(rel) {
			surface.Excluded++
			continue
		}
		body, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			return surface, fmt.Errorf("tracked path %s: %w", rel, err)
		}
		surface.Scanned++
		surface.paths[rel] = true
		visit(rel, body)
	}
	// The assertion the two counts exist for: every tracked path was either read or deliberately
	// left out, so no file can fall outside both. It holds by construction today; it is checked
	// anyway, because the way this guard failed before was a path nobody had put in either set.
	if got, want := surface.Scanned+surface.Excluded, len(paths); got != want {
		return surface, fmt.Errorf("surface does not partition the tracked set: %d scanned + %d excluded = %d, but the tree tracks %d paths", surface.Scanned, surface.Excluded, got, want)
	}
	return surface, nil
}

// scanVocabulary walks the shipped surface and counts the two ratchet token families per file.
func scanVocabulary(root, tracked string) (map[string]vocabCounts, int, surfaceScan, error) {
	out := map[string]vocabCounts{}
	total := 0
	surface, err := walkShipped(root, tracked, func(rel string, body []byte) {
		d := len(rulingRefRe.FindAllIndex(body, -1))
		a := len(adrRefRe.FindAllIndex(body, -1))
		if d == 0 && a == 0 {
			return
		}
		out[rel] = vocabCounts{Rulings: d, ADRs: a}
		total += d + a
	})
	if err != nil {
		return nil, 0, surface, err
	}
	return out, total, surface, nil
}

// vocabHit is one forbidden token in one place. It is a location, not a count: the message names
// the file, the line and the token so a reader can go straight to it.
type vocabHit struct {
	File  string
	Line  int
	Token string
}

// String is the failure line. The rule's name is stated in full on every hit, because a message
// that says only "forbidden token" teaches the next author nothing about why it is forbidden.
func (h vocabHit) String() string {
	return fmt.Sprintf("%s:%d: %s - forbidden by the published vocabulary rule: internal process vocabulary never ships", h.File, h.Line, h.Token)
}

// forbiddenTokens is rule 1's token table. One table so a new forbidden token is one line here
// rather than a new branch in the scanner.
var forbiddenTokens = []struct {
	re *regexp.Regexp
	// name renders the token for the message: the matched text for identifiers (the number says
	// more than "a review identifier"), the rule's own spelling for the two fixed tokens.
	name func(found string) string
}{
	{reviewRefRe, func(found string) string { return found }},
	{laneLogRefRe, func(string) string { return laneLogRefRe.String() }},
	{lanePathRefRe, func(string) string { return lanePathToken }},
}

// scanBody is the scan itself: one split per file, then three cheap regexps per line. No
// per-file process, no second read, no allocation beyond the lines themselves - the scan is a walk
// over bytes already in hand, which is why it costs milliseconds over the whole surface.
func scanBody(rel string, body []byte) []vocabHit {
	var hits []vocabHit
	for i, line := range strings.Split(string(body), "\n") {
		for _, tok := range forbiddenTokens {
			for _, found := range tok.re.FindAllString(line, -1) {
				hits = append(hits, vocabHit{File: rel, Line: i + 1, Token: tok.name(found)})
			}
		}
	}
	return hits
}

// scanForbidden is rule 1: every hit in the shipped surface, in one pass over the same files the
// ratchet counts. All hits are returned rather than the first, because a gate that reports one
// violation per run costs a cycle per violation. The second return is the surface measurement, so a
// clean run can say what it actually looked at instead of reporting silence.
func scanForbidden(root, tracked string) ([]vocabHit, surfaceScan, error) {
	var hits []vocabHit
	surface, err := walkShipped(root, tracked, func(rel string, body []byte) {
		hits = append(hits, scanBody(rel, body)...)
	})
	if err != nil {
		return nil, surface, err
	}
	return hits, surface, nil
}

// writeVocabulary writes the pin. Deterministic by construction: the surface rule, map keys sorted
// by encoding/json, two-space indent, one trailing newline.
func writeVocabulary(root, outPath, tracked string) error {
	files, total, _, err := scanVocabulary(root, tracked)
	if err != nil {
		return err
	}
	fx := vocabFixture{Scope: vocabularySurface, Total: total, Files: files}
	body, err := json.MarshalIndent(fx, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if err := os.MkdirAll(dirOf(outPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(outPath, body, 0o644)
}

// checkVocabulary compares the tree against the pin and returns the report lines. Both directions
// fail: a rise means a published sentence may now depend on an identifier, and a fall means the pin
// no longer describes the tree, so a later change could climb back to the old allowance unseen. A
// sweep is never blocked - it regenerates the pin in the same change, and the lower number is the
// new floor.
//
// A pinned path that this tree does not carry contributes nothing: the surface is what THIS
// checkout ships, and an internal and a public tree of one revision legitimately differ outside it
// (the internal tree's extra documents are excluded, the public tree's extra sources are not). A
// path that IS on this tree carrying references with no pin entry is a rise from zero and fails.
func checkVocabulary(root, pinPath, tracked string) (failures []string, notes []string, err error) {
	raw, err := os.ReadFile(pinPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read the pin %s: %w — a missing fixture is a failure, not a skip", pinPath, err)
	}
	var pin vocabFixture
	if err := json.Unmarshal(raw, &pin); err != nil {
		return nil, nil, fmt.Errorf("decode the pin %s: %w", pinPath, err)
	}
	actual, total, surface, err := scanVocabulary(root, tracked)
	if err != nil {
		return nil, nil, err
	}

	// Compare over the pins this tree can answer for: every pinned path that is in the scanned
	// set, plus every path that carries references here. A pinned path that is not on the surface
	// at all is counted and reported instead, because a public and an internal tree of one
	// revision legitimately carry different paths outside the shipped set.
	seen := map[string]bool{}
	paths := make([]string, 0, len(actual)+len(pin.Files))
	for p := range actual {
		paths = append(paths, p)
		seen[p] = true
	}
	offSurface := 0
	for p := range pin.Files {
		switch {
		case seen[p]:
		case surface.carries(p):
			paths = append(paths, p)
			seen[p] = true
		default:
			offSurface++
		}
	}
	sort.Strings(paths)

	moved, falls := false, 0
	for _, p := range paths {
		was, is := pin.Files[p], actual[p]
		for _, kind := range []struct {
			name     string
			was, now int
		}{
			{"Dnn", was.Rulings, is.Rulings},
			{"ADR-nnnn", was.ADRs, is.ADRs},
		} {
			switch {
			case kind.now > kind.was:
				moved = true
				failures = append(failures, fmt.Sprintf("%s: %s count rose from %d to %d (pin %d)", p, kind.name, kind.was, kind.now, kind.was))
			case kind.now < kind.was:
				moved = true
				falls++
				failures = append(failures, fmt.Sprintf("%s: %s count fell from %d to %d — regenerate the pin in this change (make contract-fixture) so the lower number becomes the floor", p, kind.name, kind.was, kind.now))
			}
		}
	}
	if !moved {
		absent := ""
		if offSurface > 0 {
			absent = fmt.Sprintf(", %d pinned path(s) not carried by this tree", offSurface)
		}
		notes = append(notes, fmt.Sprintf("ok: the tree matches the pin exactly (%d references, pinned %d, falls %d%s)", total, pin.Total, falls, absent))
	}
	return failures, notes, nil
}

// runVocabulary dispatches the two flags. Kept here so main stays a flag table. -vocab-check runs
// both rules: the prohibition first (it is absolute and needs no fixture), then the ratchet. Both
// report in one run - a gate that stops at the first failing rule wastes the same cycle per rule
// that reporting one hit per run wastes per hit.
func runVocabulary(root, outPath, checkPath, tracked string) error {
	switch {
	case outPath != "" && checkPath != "":
		return fmt.Errorf("-vocab-out and -vocab-check are different operations; give one")
	case outPath != "":
		return writeVocabulary(root, outPath, tracked)
	case checkPath != "":
		hits, surface, err := scanForbidden(root, tracked)
		if err != nil {
			return err
		}
		ratchet, notes, err := checkVocabulary(root, checkPath, tracked)
		if err != nil {
			return err
		}
		failures := make([]string, 0, len(hits)+len(ratchet))
		for _, h := range hits {
			failures = append(failures, h.String())
		}
		failures = append(failures, ratchet...)
		if len(hits) == 0 {
			notes = append([]string{fmt.Sprintf("ok: no forbidden vocabulary in %d of %d tracked paths (%d internal-only excluded; review identifiers, lane-log names, lane paths)",
				surface.Scanned, surface.Scanned+surface.Excluded, surface.Excluded)}, notes...)
		}
		for _, n := range notes {
			_, _ = fmt.Fprintln(os.Stdout, n)
		}
		if len(failures) > 0 {
			_, _ = fmt.Fprintln(os.Stderr, strings.Join(failures, "\n"))
			switch {
			case len(hits) > 0 && len(ratchet) > 0:
				return fmt.Errorf("vocabulary: %d forbidden token(s) and %d ratchet count(s) moved - both rules failed", len(hits), len(ratchet))
			case len(hits) > 0:
				return fmt.Errorf("vocabulary: %d forbidden token(s) in the published surface", len(hits))
			default:
				return fmt.Errorf("vocabulary ratchet: %d count(s) moved away from the pin", len(ratchet))
			}
		}
		return nil
	}
	return nil
}
