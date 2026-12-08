package main

// The identifier ratchet: pinned counts of ruling references per shipped file.
//
// A published file may name a ruling as a parenthesis after a sentence that already states the rule;
// it may not depend on the identifier to be understood. No grep can tell those two cases apart, so
// the rule is enforced by a ratchet rather than by a sweep: the per-file counts of Dnn and ADR-nnnn
// tokens under the shipped paths are pinned in a fixture, the check fails when any count RISES, and
// falling is free. A published surface therefore cannot silently accumulate references a public
// reader cannot resolve, and nobody has to rewrite the comments that already read correctly.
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

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// vocabularyScope is the shipped surface the ratchet covers, relative to the module root.
var vocabularyScope = []string{"cmd", "internal", "docs/openapi.json", "docs/building.md"}

var (
	rulingRefRe = regexp.MustCompile(`\bD[0-9]{2,3}\b`)
	adrRefRe    = regexp.MustCompile(`\bADR-[0-9]{4}\b`)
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

// scanVocabulary walks the shipped scope and counts the two token families per file.
func scanVocabulary(root string) (map[string]vocabCounts, int, error) {
	out := map[string]vocabCounts{}
	total := 0
	add := func(rel string, body []byte) {
		d := len(rulingRefRe.FindAllIndex(body, -1))
		a := len(adrRefRe.FindAllIndex(body, -1))
		if d == 0 && a == 0 {
			return
		}
		out[rel] = vocabCounts{Rulings: d, ADRs: a}
		total += d + a
	}
	for _, entry := range vocabularyScope {
		full := filepath.Join(root, entry)
		info, err := os.Stat(full)
		if err != nil {
			return nil, 0, fmt.Errorf("scope entry %s: %w", entry, err)
		}
		if !info.IsDir() {
			body, err := os.ReadFile(full)
			if err != nil {
				return nil, 0, err
			}
			add(entry, body)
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
			add(filepath.ToSlash(rel), body)
			return nil
		})
		if err != nil {
			return nil, 0, err
		}
	}
	return out, total, nil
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

// runVocabulary dispatches the two flags. Kept here so main stays a flag table.
func runVocabulary(root, outPath, checkPath string) error {
	switch {
	case outPath != "" && checkPath != "":
		return fmt.Errorf("-vocab-out and -vocab-check are different operations; give one")
	case outPath != "":
		return writeVocabulary(root, outPath)
	case checkPath != "":
		failures, notes, err := checkVocabulary(root, checkPath)
		if err != nil {
			return err
		}
		for _, n := range notes {
			_, _ = fmt.Fprintln(os.Stdout, n)
		}
		if len(failures) > 0 {
			_, _ = fmt.Fprintln(os.Stderr, strings.Join(failures, "\n"))
			return fmt.Errorf("vocabulary ratchet: %d count(s) moved away from the pin", len(failures))
		}
		return nil
	}
	return nil
}
