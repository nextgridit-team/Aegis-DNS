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
// SCOPE, and why it is these paths: the fixture must count what SHIPS, and it must mean the same
// thing in both tree modes (docs/building.md). The public manifest is not readable from inside the
// repository, so the scope is stated here as shipped paths instead: everything under cmd/ and
// internal/, plus docs/openapi.json and docs/building.md. That is exact rather than approximate -
// every tracked file under cmd/ and internal/ is in the manifest and no manifest entry under those
// trees is untracked (158 = 158 at the commit that introduced this, checked with comm against
// `git ls-files cmd internal`), and both docs files are manifest entries. In an exported tree the
// same two trees and the same two files exist, so the count covers the same surface without the
// export needing a manifest it does not have.
//
// BOTH RULES WALK THAT SAME LIST, through walkShipped. That is the whole point of the scope
// statement above: a prohibition measured on a different surface than the ratchet would sooner or
// later disagree with it, and the tree that ships is the intersection the gate has to grade. The
// walk realises the surface as the filesystem under those paths - no git index, no manifest, no
// internal lane directory, nothing that an exported tree lacks. Both rules therefore run
// identically in an exported tree, where the internal lane directory does not exist at all
// (vocab_test.go's scratch tree has exactly that shape).
//
// This file is INSIDE the surface it enforces, so its own prose obeys the rule: the forbidden
// tokens are assembled from pieces at run time rather than written as literals, for the same reason
// vocab_test.go assembles the identifiers it feeds the ratchet. A checker that shipped the tokens
// it forbids would fail its own gate.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// vocabularyScope is the shipped surface both rules cover, relative to the module root.
var vocabularyScope = []string{"cmd", "internal", "docs/openapi.json", "docs/building.md"}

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

// walkShipped enumerates the shipped surface and hands each file's bytes to visit, once. It is the
// single place the surface is realised, so both rules grade the same files: a scope entry is
// stat'd, a regular entry is read whole, a directory is walked. Nothing is filtered - a pin or a
// prohibition that quietly ignored *.md or testdata would be a guard with a hole shaped like
// itself. Returns the number of files visited.
func walkShipped(root string, visit func(rel string, body []byte)) (int, error) {
	seen := 0
	for _, entry := range vocabularyScope {
		full := filepath.Join(root, entry)
		info, err := os.Stat(full)
		if err != nil {
			return seen, fmt.Errorf("scope entry %s: %w", entry, err)
		}
		if !info.IsDir() {
			body, err := os.ReadFile(full)
			if err != nil {
				return seen, err
			}
			seen++
			visit(entry, body)
			continue
		}
		err = filepath.WalkDir(full, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			body, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			seen++
			visit(filepath.ToSlash(rel), body)
			return nil
		})
		if err != nil {
			return seen, err
		}
	}
	return seen, nil
}

// scanVocabulary walks the shipped scope and counts the two ratchet token families per file.
func scanVocabulary(root string) (map[string]vocabCounts, int, error) {
	out := map[string]vocabCounts{}
	total := 0
	_, err := walkShipped(root, func(rel string, body []byte) {
		d := len(rulingRefRe.FindAllIndex(body, -1))
		a := len(adrRefRe.FindAllIndex(body, -1))
		if d == 0 && a == 0 {
			return
		}
		out[rel] = vocabCounts{Rulings: d, ADRs: a}
		total += d + a
	})
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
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
// violation per run costs a cycle per violation. The second return is the file count, so a clean
// run can say what it actually looked at instead of reporting silence.
func scanForbidden(root string) ([]vocabHit, int, error) {
	var hits []vocabHit
	scanned, err := walkShipped(root, func(rel string, body []byte) {
		hits = append(hits, scanBody(rel, body)...)
	})
	if err != nil {
		return nil, scanned, err
	}
	return hits, scanned, nil
}

// writeVocabulary writes the pin. Deterministic by construction: a fixed scope list, map keys sorted
// by encoding/json, two-space indent, one trailing newline.
func writeVocabulary(root, outPath string) error {
	files, total, err := scanVocabulary(root)
	if err != nil {
		return err
	}
	fx := vocabFixture{Scope: vocabularyScope, Total: total, Files: files}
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
func checkVocabulary(root, pinPath string) (failures []string, notes []string, err error) {
	raw, err := os.ReadFile(pinPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read the pin %s: %w — a missing fixture is a failure, not a skip", pinPath, err)
	}
	var pin vocabFixture
	if err := json.Unmarshal(raw, &pin); err != nil {
		return nil, nil, fmt.Errorf("decode the pin %s: %w", pinPath, err)
	}
	actual, total, err := scanVocabulary(root)
	if err != nil {
		return nil, nil, err
	}

	paths := make([]string, 0, len(actual)+len(pin.Files))
	seen := map[string]bool{}
	for p := range actual {
		if !seen[p] {
			paths = append(paths, p)
			seen[p] = true
		}
	}
	for p := range pin.Files {
		if !seen[p] {
			paths = append(paths, p)
			seen[p] = true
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
		notes = append(notes, fmt.Sprintf("ok: the tree matches the pin exactly (%d references, pinned %d, falls %d)", total, pin.Total, falls))
	}
	return failures, notes, nil
}

// runVocabulary dispatches the two flags. Kept here so main stays a flag table. -vocab-check runs
// both rules: the prohibition first (it is absolute and needs no fixture), then the ratchet. Both
// report in one run - a gate that stops at the first failing rule wastes the same cycle per rule
// that reporting one hit per run wastes per hit.
func runVocabulary(root, outPath, checkPath string) error {
	switch {
	case outPath != "" && checkPath != "":
		return fmt.Errorf("-vocab-out and -vocab-check are different operations; give one")
	case outPath != "":
		return writeVocabulary(root, outPath)
	case checkPath != "":
		hits, scanned, err := scanForbidden(root)
		if err != nil {
			return err
		}
		ratchet, notes, err := checkVocabulary(root, checkPath)
		if err != nil {
			return err
		}
		failures := make([]string, 0, len(hits)+len(ratchet))
		for _, h := range hits {
			failures = append(failures, h.String())
		}
		failures = append(failures, ratchet...)
		if len(hits) == 0 {
			notes = append([]string{fmt.Sprintf("ok: no forbidden vocabulary in %d shipped files (review identifiers, lane-log names, lane paths)", scanned)}, notes...)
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
