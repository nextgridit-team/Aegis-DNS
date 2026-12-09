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
// in this tree" - `git ls-files` (the index, which is the set the next commit carries), or the
// list `make gate` hands the container from the host, because a linked worktree's .git is outside
// the mount - minus the internal-only paths enumerated below. scanVocabulary and scanForbidden
// both walk that one list, through walkShipped.
//
// WHY THE EXCLUSION IS NAMED ONE PATH AT A TIME, AND WHY THAT IS THE RULE: the internal directory's
// own name is one of the forbidden tokens (rule 1), so a shipped file that wrote the excluded
// paths out as literals would trip the prohibition it is implementing; they are assembled from
// pieces for that reason and no other. But the SHAPE of the list is the whole rule, and the shape
// is what this guard got wrong twice. A default exclusion - "every path under docs/ that is not
// one of these four" - is still a subset guard: a committed docs/release-notes.md carrying a
// review identifier was excluded BY RULE without being named, and a full gate passed over it. So
// there is no default. A path is internal-only because an entry below names it; every other path
// in the tree, a new document under docs/ included, is scanned. A directory is named only where
// the collection grows by round and not by decision (the lane records, the acceptance records, the
// ADRs); a single document is named as a document.
//
// WHAT THE PARTITION ASSERTION CANNOT DO is decide WHERE the line falls: scanned + excluded equals
// the tracked set for any exclusion rule at all, including one widened to "docs". So the pin is the
// second check (checkVocabulary): a path the ratchet pin records as shipped, that this tree tracks
// and the exclusion did not read, is a failure. That is what makes widening an entry toward the
// root fail loudly instead of quietly moving a hundred documents to the excluded side. The one case
// left over is an entry widened over a directory that carries no pinned reference; that one is
// caught by the excluded side being printed BY NAME on every run that excludes anything, so a
// widened entry costs a line in the log rather than a green.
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
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/nextgridit-team/aegis-dns/internal/jsonkeys"
)

// The shipped surface, as rules over the tracked set. See the SCOPE note above.
var (
	// vocabularyExcludedPaths are the internal-only documents, named one tracked path at a time.
	// They sit beside documents that DO ship, so none of them may be named as a directory: that is
	// the default-exclude shape, one level down. The six docs/ entries are the internal contract
	// documents and status notes that live beside the documents that ship.
	//
	// The last two are NOT under docs/, which is why each carries its reason here rather than
	// leaning on the sentence above: .githooks/pre-commit is the team's git hook, and
	// scripts/transcripts/deploy-drive.sh is the scripted acceptance transcript. Both are internal
	// process that a public export does not carry, and both sit in directories whose other files DO
	// ship (a new hook, or a second transcript, therefore fails the guard and has to be named by
	// hand). Neither path exists in the public tree, so each excludes zero paths there and appears
	// in no run's summary - a count would never have told a reader either was here, and the next
	// editor is the one who needs to know.
	vocabularyExcludedPaths = []string{
		"docs/architecture.md",
		"docs/benchmarks.md",
		"docs/feed-risk-register.md",
		"docs/milestones.md",
		"docs/service-interfaces.md",
		"docs/status.md",
		".githooks/pre-commit",
		"scripts/transcripts/deploy-drive.sh",
	}

	// vocabularyExcludedTrees are whole directories that are internal process and never ship, and
	// they are named because the collection grows by round rather than by decision: one lane
	// record, one acceptance record or one ADR per round would otherwise need an edit here, and an
	// entry that has to be typed by hand every round is an entry that gets widened instead. Each is
	// matched on a path-component boundary - the directory itself, or the directory plus "/" - and
	// never as a bare string prefix, so naming the lane records does not also name a sibling
	// document whose filename merely begins with the same letters. The internal directory's name is
	// assembled from pieces because it is one of the tokens rule 1 forbids and this file is inside
	// the surface it grades.
	//
	// IF YOU ARE ADDING A FILE INSIDE ONE OF THESE DIRECTORIES, read this: it is internal-only
	// because the whole tree is, so it will not be scanned and will not ship - naming it in the
	// list above would be a second, wrong entry. Everywhere else under docs/ the opposite holds: a
	// new document is on the surface the moment it exists and must be clean or named above by
	// hand. The same sentence is in the shipped prose (docs/building.md, "The published vocabulary
	// check"); it is repeated here because this is where the list is defined, and a reader inside
	// docs/acceptance, docs/adr or the lane directory is standing where the answer is not.
	vocabularyExcludedTrees = []string{
		"docs/acceptance",
		"docs/adr",
		laneDir,
	}

	// vocabularySurface is what the fixture records as its scope. A copy of the tracked set in the
	// pin, or a copy of the exclusion list in the pin, would be a second list to keep in step -
	// which is the defect this replaced - so the pin records the rule and the gate measures the
	// set. It also may not name the excluded directories: this file ships, and one of them is a
	// forbidden token.
	vocabularySurface = []string{
		"every tracked path: the git index, or the list make gate passes in from the host",
		"minus the internal-only paths enumerated in cmd/contractgen/vocab.go",
		"no default exclusion: a path is internal-only only by being named there",
	}
)

// exclusionFor returns the enumerated entry that makes a tracked path internal-only, and reports
// whether there is one. It is total - every path is either shipped or internal-only, never both and
// never neither, which is what lets the scan assert that scanned + excluded is the tracked set - and
// it has NO default: a path no entry names is shipped, whether or not it sits beside one that is.
func exclusionFor(rel string) (string, bool) {
	for _, p := range vocabularyExcludedPaths {
		if rel == p {
			return p, true
		}
	}
	for _, dir := range vocabularyExcludedTrees {
		if rel == dir || strings.HasPrefix(rel, dir+"/") {
			return dir, true
		}
	}
	return "", false
}

// validateExclusions refuses a list that cannot fail closed. The partition assertion below holds for
// any exclusion rule at all, including one that names the repository root, so the list's shape is
// checked here rather than inferred from counts: an entry is a tracked path or a directory with no
// leading or trailing separator, and no two entries may overlap, because a path excluded by two
// entries lets either one be widened without the logs showing a path appear from nowhere.
func validateExclusions() error {
	entries := make([]string, 0, len(vocabularyExcludedPaths)+len(vocabularyExcludedTrees))
	entries = append(entries, vocabularyExcludedPaths...)
	entries = append(entries, vocabularyExcludedTrees...)
	seen := make([]string, 0, len(entries))
	for _, e := range entries {
		if e == "" || e == "." || e == "/" || strings.HasPrefix(e, "/") || strings.HasSuffix(e, "/") ||
			strings.Contains(e, "//") || strings.Contains(e, "..") {
			return fmt.Errorf("the internal-only list names %q: an entry is a tracked path or a directory written without a leading or trailing separator, because a bare separator excludes a whole tree", e)
		}
		for _, prev := range seen {
			if prev == e || strings.HasPrefix(e, prev+"/") || strings.HasPrefix(prev, e+"/") {
				return fmt.Errorf("the internal-only list names %q and %q, which overlap: one path would be excluded twice and widening either entry would be invisible in the counts", e, prev)
			}
		}
		seen = append(seen, e)
	}
	return nil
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

// splitPaths parses the NUL-separated path list `git ls-files -z` writes. NUL is the ONLY
// separator, and that is the whole point: a path may contain a newline, so a line-separated list
// cannot say where one path ends and the next begins. The version this replaced split on newline as
// well as NUL, and `make gate` fed it `git ls-files -z | tr '\0' '\n'`; one tracked path whose name
// contained a newline became two phantom paths, one read from an untracked shadow of its first half
// and one excluded by tree, so a full gate passed over a committed file carrying every forbidden
// token while reporting "204 of 205". The stream is unambiguous as git writes it - NUL cannot occur
// in a path - so a list is refused rather than guessed at when it arrives in any other shape:
//
//   - no NUL at all is the old line-oriented list, and it is rejected with the command to run;
//   - a truncated list (no trailing NUL) cannot be told from one whose last path is fine, so the
//     terminator is required;
//   - an empty entry is a path that does not exist, listed as if it did;
//   - a duplicate is an error: two entries for one path would count it twice and let a third path go
//     unread without changing either total.
func splitPaths(raw string) ([]string, error) {
	if raw == "" {
		return nil, fmt.Errorf("the tracked-file list is empty; a surface of nothing proves nothing")
	}
	if !strings.Contains(raw, "\x00") {
		return nil, fmt.Errorf("the tracked-file list is not NUL-separated: a path may contain a newline, so a newline-separated list cannot say where one path ends and the next begins (write `git ls-files -z` to it, with no `tr`)")
	}
	entries := strings.Split(raw, "\x00")
	if last := entries[len(entries)-1]; last != "" {
		return nil, fmt.Errorf("the tracked-file list is truncated: it ends with %q, not with the NUL that terminates a path, so the last entry cannot be trusted to be whole", last)
	}
	paths := entries[:len(entries)-1]
	for _, p := range paths {
		if p == "" {
			return nil, fmt.Errorf("the tracked-file list names an empty path; an empty entry is a path that does not exist, listed as if it did")
		}
	}
	sort.Strings(paths)
	for i := 1; i < len(paths); i++ {
		if paths[i] == paths[i-1] {
			return nil, fmt.Errorf("the tracked-file list names %s twice", paths[i])
		}
	}
	return paths, nil
}

var (
	rulingRefRe = regexp.MustCompile(`\bD[0-9]{2,3}\b`)
	adrRefRe    = regexp.MustCompile(`\bADR-[0-9]{4}\b`)

	// laneDir is the internal lane directory's NAME, spelled once. It is assembled from pieces
	// because the name is one of the tokens rule 1 forbids and this file is inside the surface it
	// grades, and it is one constant because it was three strings in three places (the exclusion
	// entry, the pattern and the message token): renaming the directory meant editing all three and
	// hoping, and the pattern and the message disagreeing is a hit reported against a name the rule
	// does not print.
	laneDir = "docs" + "/" + "lanes"

	// Rule 1's three tokens. Each pattern is assembled so this file's SOURCE carries no matching
	// text: the review pattern would not match its own character class anyway (the source has
	// "[0-9]" after the hyphen, not a digit), but the other two would match themselves, and a
	// checker that trips on its own source is a checker nobody can keep green.
	// registerRe is rule 1's prose arm. The three tokens above are identifiers a grep finds; the
	// register that produced twenty-two shipped citations in one round is a sentence, and a person
	// has to read it: a decision record named as the authority for a behaviour, a reviewer credited
	// with discovering something, a finder list numbered, a round of work cited as the reason a
	// field exists. Each names a document a public reader cannot open without saying which one,
	// which is why no identifier rule sees it. The pattern is the definite article followed by one
	// of four role nouns. The article is what turns a role into a citation of this project's
	// records, so the indefinite form (the generic software sense of a reader) stays legal simply
	// because the pattern demands "the"; the word boundary and the optional plural are what make it
	// match the whole word - a sentence-initial capital, "THE", a plural and a double space all count,
	// because a rule fitted to the shape of the sentences it was written from is a rule an author
	// walks around without meaning to.
	//
	// Assembled from pieces for the same reason as the tokens above: this file is inside the surface
	// it grades, so the source may not carry the phrases it forbids.
	registerRe = regexp.MustCompile(`(?i)\bthe[\s\p{Zs}]+(?:` + strings.Join(registerNouns, "|") + `)s?\b`)

	// registerNouns are the role nouns the prose arm watches. Assembled one word at a time so the
	// source does not spell any of them next to a definite article.
	registerNouns = []string{"ru" + "ling", "review" + "er", "block" + "er", "mile" + "stone"}
	reviewRefRe   = regexp.MustCompile("REVIEW" + `-[0-9]+`)
	// bareReviewRefRe matches the same citation written as prose: the word (or its plural, since a
	// comment cites two records as readily as one), then any run of the separators a writer reaches
	// for - hyphen, underscore, space, hash, slash - then a three-digit number.
	//
	// Three digits rather than two is the first thing that keeps the rule narrow: a comment that
	// says how many files to read says two digits or a round number, and record numbers are three.
	// The second is the range, unpadded: only 100-209 is a number this project has used, and a
	// comment that says "500" or "750" says a quantity. A padded form is a record number at any
	// value, because nobody pads a count with a leading zero.
	//
	// The cost is recorded rather than hidden: an ordinary sentence that puts this word in front of
	// "200 lines" is refused, because 200 is inside the range. A rule that cannot tell a count from
	// a citation has to pick, and refusing a rewrite of one sentence is cheaper than shipping a
	// citation. (This comment cannot spell the sentence it describes - it ships inside the surface
	// it grades, which is why the fixture assembles its phrases at run time.)
	// A citation can list several numbers, and then it is one finding that quotes them all - a
	// report naming only the first would leave the rest for a later round to find. The join
	// between two numbers is any run of separators, or the word a writer puts before the last one,
	// with or without the comma that often precedes it; nothing else is a join, so a sentence that
	// merely mentions this word and then a count stays clean.
	bareReviewRefRe = regexp.MustCompile(`(?i)\breviews?[-_ #/]*(?:0[0-9]{2}|1[0-9]{2}|20[0-9])` +
		`(?:(?:\s*,?\s*and\s+|[-_ #/,]+)(?:0[0-9]{2}|1[0-9]{2}|20[0-9]))*\b`)
	// reviewRefExactRe is the identifier spelling reviewRefRe already reports, used only so the
	// prose arm can stay silent on a match the identifier arm owns.
	reviewRefExactRe = regexp.MustCompile(`^REVIEW-[0-9]+$`)

	// workItemRefRe matches a work-item label: a capital letter from the two series findings and
	// blockers were tracked under, followed by one or two digits. A shipped comment that says "is"
	// and then such a label names a record the reader of a public export cannot open. A failure
	// message is the worst place for one, because it appears at the moment the reader has least
	// context.
	//
	// This arm grades TEXT only (see textOnly): a label is a token in a sentence, and a binary asset
	// is scanned as bytes by the walk, where a letter and a digit fall out of compressed data by
	// chance. Matching those would make the rule refuse a video for its entropy.
	//
	// R is deliberately not in the class. No shipped file uses an R-label, and R1 is a shape that
	// ordinary identifiers and register names take; a rule that refuses a variable named R2 is a
	// rule someone switches off.
	workItemRefRe = regexp.MustCompile(`\b(?:N|B)[0-9]{1,2}\b`)

	// slabRefRe matches a work-item name of the other spelling: the word "slab" and a number, with a
	// space or a hyphen between, since both spellings were used.
	slabRefRe = regexp.MustCompile(`(?i)\bslab[ -][0-9]+\b`)
	// sepRun is the run of separators the two lane arms allow between their words. It is not \s,
	// which would also match a newline: these arms grade one line at a time, so a name split across
	// two lines is out of reach for any pattern here, and a class that pretended otherwise would
	// only be a comment promising something the scanner cannot do. It does cover every space
	// separator the prose arm already accepts (a no-break space included) plus the tab, because a
	// name that differs only in the whitespace between its words is the same name, and a dash that
	// is not the hyphen-key is one too — the em dash in particular, in a tree whose comments use it.
	sepRun = `(?:[\p{Zs}\t\p{Pd}]|[ _./-])+`
	// The inflection is taken on both words, because the two spellings compose: a name can be
	// plural on its first word and possessive on its second, or singular in front and plural
	// behind. The cost is that a phrase whose second word is a third-person verb is refused as
	// well; that sentence does not appear in a shipped tree, and a rule that let the plural through
	// would miss the record name. This comment names no spelling, because the check this package
	// defines is run against its own source.
	// laneLogRefRe matches the name of a per-lane work log wherever it appears, in every spelling the
	// tree has used. The arm saw one spelling only - the two words joined by a hyphen - which made it
	// a guard on a spelling rather than on the name: a shipped comment naming the same document with
	// a space between its two words passed, because the separator was not the one the pattern
	// expected. A reader of a public export can open neither spelling, which is the property the rule
	// is about. The words are assembled from pieces here for the same reason the fixed spelling was:
	// this file ships and is inside the surface it grades.
	laneLogRefRe = regexp.MustCompile(`(?i)\b` + "CODER" + `(?:['\x{2019}]?s['\x{2019}]?)?` + sepRun + "LOG" + `s?\b`)
	// laneLaneRefRe matches a phrase that names an internal build lane: the words "review" and
	// "lane", joined by any separator the tree has used. It is a second spelling of the same
	// subject, found the same way: a shipped Makefile comment named that lane to say a host run is
	// not accepted there, and no arm knew the phrase. The single word "lane" is deliberately not in
	// the class: it is ordinary English, and a rule that refused it would be switched off.
	laneLaneRefRe = regexp.MustCompile(`(?i)\b` + "REVIEW" + `(?:['\x{2019}]?s['\x{2019}]?)?` + sepRun + "LANE" + `s?\b`)
	// lanePathRefRe matches the lane directory's name, not one spelling of a path into it: the rule
	// is about naming a document a public reader cannot have, and the directory name with no
	// trailing slash names it exactly as well as a path below it does. A pattern that insisted on
	// the slash was walked around by dropping one character - a comment saying "nothing here opens
	// <the directory>:" passed the guard while still naming it - so the match ends where a path
	// component ends: a separator, the end of the line, or a character that cannot continue a name.
	// Not on a bare word boundary, which "-" satisfies: a sibling file called "lanes-and-ties.md" is
	// a different name and stays clean, as does "lanestash.md".
	lanePathRefRe = regexp.MustCompile(laneDir + `(/|$|[^-\w])`)
	// lanePathToken is what the failure message prints for a lane-path hit: the directory, spelled
	// the way a reader of the rule would recognise it, without the separator the match consumed.
	lanePathToken = laneDir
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

// surfaceScan is what one walk measured: the tracked paths it read, the tracked paths it left out
// because they are internal-only, and which enumerated entry left each one out. Both counts are
// printed and checked against the tracked set, so "199 scanned" is never mistaken for the whole
// tree, and the excluded paths are named per entry, so a new internal document and a new shipped
// one do not both read as "one more excluded".
type surfaceScan struct {
	Scanned  int
	Excluded int
	// paths is the scanned set itself. checkVocabulary needs it to tell a pinned file whose
	// references all went away (a fall, which must fail) from a pinned file this tree does not
	// carry (not on the surface, which is a different thing).
	paths map[string]bool
	// tracked is the set the walk was handed, so a later check can ask whether a path the pin
	// records as shipped was tracked here and still not read (checkVocabulary).
	tracked map[string]bool
	// excludedBy is how many paths each enumerated entry excluded, so the excluded side can be
	// printed by name and not only by size.
	excludedBy map[string]int
}

// carries reports whether this tree scanned the path.
func (s surfaceScan) carries(rel string) bool { return s.paths[rel] }

// summary renders the excluded side by name. A count alone cannot tell a new internal document from
// a new shipped one - both turn "203 of 203" into "203 of 204" - so every run that excludes
// anything says which entry excluded how many paths. An entry that excludes nothing in this tree is
// omitted: a public tree legitimately carries none of the internal documents.
func (s surfaceScan) summary() string {
	names := make([]string, 0, len(s.excludedBy))
	for name, n := range s.excludedBy {
		if n > 0 {
			names = append(names, fmt.Sprintf("%s (%d)", name, n))
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return ""
	}
	return strings.Join(names, ", ")
}

// isTextLine reports whether a line is text a person could have written: valid UTF-8 with no
// control characters other than a tab. An arm restricted to text says so, because a byte sequence
// that is not text cannot carry a sentence, and the walk reads every tracked path as bytes on
// purpose - a rule graded on entropy finds letters and digits inside a video.
func isTextLine(line string) bool {
	if !utf8.ValidString(line) {
		return false
	}
	for _, r := range line {
		if r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// walkShipped enumerates the shipped surface and hands each file's bytes to visit, once. It is the
// single place the surface is realised, so both rules grade the same files. Nothing is filtered
// beyond the internal-only rule: a pin or a prohibition that quietly ignored *.md or testdata would
// be a guard with a hole shaped like itself, and binary assets are scanned as bytes for the same
// reason - the walk has no opinion about types.
func walkShipped(root, tracked string, visit func(rel string, body []byte)) (surfaceScan, error) {
	if err := validateExclusions(); err != nil {
		return surfaceScan{}, err
	}
	paths, err := trackedPaths(root, tracked)
	if err != nil {
		return surfaceScan{}, err
	}
	surface := surfaceScan{paths: map[string]bool{}, tracked: map[string]bool{}, excludedBy: map[string]int{}}
	for _, rel := range paths {
		surface.tracked[rel] = true
		if entry, excluded := exclusionFor(rel); excluded {
			surface.Excluded++
			surface.excludedBy[entry]++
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
//
// IT COUNTS THE BODY AS WRITTEN, which makes the two rules grade the same surface and different
// text - and that difference is deliberate, not the leftover of the rewrite rule 1 now also reads.
// A count is a statement about what the file says, so it is taken from the file; grading the
// rewritten spelling instead would let "<identifier>/.." - the same four-character suffix that used
// to hide a name from rule 1 - lower a pinned number without the pin (and therefore the ratchet)
// noticing, which is the one drop the pin exists to refuse. The families are disjoint at the top:
// rule 1 forbids review identifiers, lane-log names, lane paths and the definite-article register,
// and neither Dnn nor ADR-nnnn is
// one of them, so no hit can escape by being in the other rule's text.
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
// that says only "forbidden token" teaches the next author nothing about why it is forbidden. A path
// that contains a newline is quoted: git allows one in a filename, and a raw one would wrap the
// failure over two lines and read as two paths - the same confusion that let the split-on-newline
// version pass. Every other path is printed verbatim so it can be copied into a shell.
func (h vocabHit) String() string {
	name := h.File
	if strings.ContainsAny(name, "\n\r	") {
		name = strconv.Quote(name)
	}
	return fmt.Sprintf("%s:%d: %s - forbidden by the published vocabulary rule: internal process vocabulary never ships", name, h.Line, h.Token)
}

// forbiddenTokens is rule 1's token table. One table so a new forbidden token is one line here
// rather than a new branch in the scanner.
var forbiddenTokens = []struct {
	re *regexp.Regexp
	// name renders the token for the message: the matched text for identifiers (the number says
	// more than "a review identifier"), the rule's own spelling for the two fixed tokens.
	name func(found string) string
	// textOnly restricts an arm to lines that are text. Two arms have alphabets that occur in
	// compressed bytes by chance, and a rule that refused a video for its entropy would be turned
	// off; every other arm keeps grading bytes, because a path or a lane name is a byte sequence
	// wherever it appears.
	textOnly bool
}{
	{reviewRefRe, func(found string) string { return found }, false},
	// The prose arm and the identifier arm overlap on the identifier itself: an uppercase REVIEW
	// with a hyphen and a three-digit number is also "a number after the word", so both entries
	// would name it and a file with one citation would report two findings. The identifier arm
	// owns that spelling and names it precisely; this arm stays silent on it, because one
	// citation is one finding.
	{bareReviewRefRe, func(found string) string {
		if reviewRefExactRe.MatchString(found) {
			return ""
		}
		return found
	}, false},
	{laneLogRefRe, func(found string) string { return found }, false},
	{laneLaneRefRe, func(found string) string { return found }, false},
	{lanePathRefRe, func(string) string { return lanePathToken }, false},
	// The prose arm reports the phrase it matched, not a rule name: the definite form in a comment
	// says more to the person fixing it than "an internal process register" does.
	{registerRe, func(found string) string { return found }, false},
	// Work-item labels report the label they matched: the label in the message tells the author
	// exactly which token to remove, and the message does not have to describe the shape.
	{workItemRefRe, func(found string) string { return found }, true},
	{slabRefRe, func(found string) string { return found }, true},
}

// normaliseSpellings rewrites the POSIX-equivalent spellings of a path - a repeated separator, a "."
// component, and a "component/.." pair - so the lane-name pattern sees one spelling of the directory
// and not a list of them. It runs on the LINE, immediately before the one match, for two reasons:
//
//   - Where the hole is. The spellings the pattern missed were typed into a file's CONTENT
//     (a comment naming the directory as docs/./<dir>/ or docs//<dir>). The tracked set never
//     carries them: git refuses a pathspec spelled docs/./x or docs//x, and `git ls-files` reports
//     the canonical path, so there is nothing at collection to normalise. Anything collected comes
//     from the index, which is already in this form.
//   - One matcher. The pattern is the only place the directory's name is recognised. This function
//     changes what the pattern is given, not how it decides, so there is no second rule to keep in
//     step and no spelling that one of them accepts and the other does not.
//
// It is a textual collapse, not a resolution: nothing is stat'd, and a "component/.." pair is
// dropped by pair. That can only join a line together, never split one, and the rule fails closed on
// a join - a ".." with nothing to pop is dropped rather than kept, so ../<dir> names the directory
// too. A line with nothing to collapse is returned as it arrived.
func normaliseSpellings(line string) string {
	segments := strings.Split(line, "/")
	out := make([]string, 0, len(segments))
	for _, seg := range segments {
		switch seg {
		case "", ".":
			continue
		case "..":
			if n := len(out); n > 0 && out[n-1] != ".." {
				out = out[:n-1]
			}
			continue
		default:
			out = append(out, seg)
		}
	}
	if len(out) == len(segments) {
		return line
	}
	return strings.Join(out, "/")
}

// scanBody is the scan itself: one split per file, then three cheap regexps per line. No
// per-file process, no second read, no allocation beyond the lines themselves - the scan is a walk
// over bytes already in hand, which is why it costs milliseconds over the whole surface.
//
// BOTH TEXTS ARE GRADED, and the raw one is not optional. The rewrite only ever ADDS a spelling of
// the directory - it is here to see docs/./<dir>, docs//<dir> and docs/../docs/<dir> - but a
// "component/.." pair is dropped by deleting the component in front of it, and that deletion can be
// the token: "docs/<dir>/../status.md" collapses to "docs/status.md" and
// "<review identifier>/../../zz" collapses to "zz", so a line a reader can see carried two
// forbidden names while its rewritten spelling carries neither. A normaliser must never remove text
// a reader can see, so the matcher runs over the line AS WRITTEN as well as over the rewritten
// spelling and the hits are unioned, at the price of the raw pass being able to produce a hit the
// rewrite already produced. That cost - a line reported twice - is the accepted one: the rewrite
// REPLACING the raw text was a four-character suffix ("/..") that put every token in the table past
// the guard. The union is deduplicated by token and by occurrence, so the occurrence both texts can
// see is reported once and the finding stays on the line and the file the reader has open.
func scanBody(rel string, body []byte) []vocabHit {
	var hits []vocabHit
	for i, line := range strings.Split(string(body), "\n") {
		// A line with no "//" and no "/." is already in the spelling the pattern was written for,
		// so it has one text. Only a line that can be hiding a name has a second, and it is a
		// second text, never a replacement.
		raw, rewritten := line, ""
		if strings.Contains(line, "//") || strings.Contains(line, "/.") {
			if n := normaliseSpellings(line); n != line {
				rewritten = n
			}
		}
		textLine := isTextLine(line)
		for _, tok := range forbiddenTokens {
			if tok.textOnly && !textLine {
				continue
			}
			// Every hit in the line as written. These are the findings: they are the text a
			// reader sees, and no rewrite of it may take one away. A name of "" means another
			// entry in this table already owns this occurrence, and one citation is one finding.
			onRaw := tok.re.FindAllStringIndex(raw, -1)
			for _, at := range onRaw {
				if name := tok.name(raw[at[0]:at[1]]); name != "" {
					hits = append(hits, vocabHit{File: rel, Line: i + 1, Token: name})
				}
			}
			if rewritten == "" {
				continue
			}
			// The rewritten spelling contributes only the occurrences the raw line did not
			// already carry: it exists to see a spelling the pattern was not written for, so an
			// occurrence it shares with the raw line is the same one, and reporting it twice
			// would double the hit count for every Go comment that names the directory.
			onRewritten := tok.re.FindAllStringIndex(rewritten, -1)
			for j := len(onRaw); j < len(onRewritten); j++ {
				at := onRewritten[j]
				if name := tok.name(rewritten[at[0]:at[1]]); name != "" {
					hits = append(hits, vocabHit{File: rel, Line: i + 1, Token: name})
				}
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
//
// IT REFUSES TO DROP A PINNED PATH IT CANNOT SEE, unless the caller names that path in drops. The
// pin exists to make a shipped file's disappearance loud, and regenerating it in the same change is
// exactly the move that makes the disappearance quiet: delete docs/openapi.json, regenerate, and the
// gate reports "354 references, pinned 354, falls 0" over a tree that lost a shipped document. So a
// path the OLD pin records as shipped, that this tree no longer carries, stops the regeneration by
// name; the operator names it with -vocab-drop in the change that removes it, and that name is then
// in the diff for a reviewer to read. A pinned path that is still in the tree and simply lost its
// references is not a drop: that is a fall, and a fall is what a sweep is for.
func writeVocabulary(root, outPath, tracked string, drops []string) error {
	files, total, surface, err := scanVocabulary(root, tracked)
	if err != nil {
		return err
	}
	if err := refuseUnnamedDrops(outPath, surface, drops); err != nil {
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

// refuseUnnamedDrops is writeVocabulary's guard: every pinned path the new surface does not carry is
// either named in drops or the write is refused. Both directions of a bad drop are refused too - a
// name the old pin does not record (a typo, which would drop nothing and read as if it had) and a
// name this tree still carries (nothing is being removed, so the flag is describing a change that is
// not in the diff). A pin that does not exist yet is a first generation and has nothing to lose.
func refuseUnnamedDrops(outPath string, surface surfaceScan, drops []string) error {
	raw, err := os.ReadFile(outPath)
	if err != nil {
		if os.IsNotExist(err) {
			if len(drops) > 0 {
				return fmt.Errorf("refusing to regenerate: -vocab-drop names %s, but there is no pin at %s to drop it from", strings.Join(drops, ", "), outPath)
			}
			return nil
		}
		return fmt.Errorf("read the pin being replaced, %s: %w", outPath, err)
	}
	var old vocabFixture
	if err := jsonkeys.Reject(raw); err != nil {
		return fmt.Errorf("decode the pin being replaced, %s: %v", outPath, err)
	}
	if err := json.Unmarshal(raw, &old); err != nil {
		return fmt.Errorf("decode the pin being replaced, %s: %w", outPath, err)
	}
	named := map[string]bool{}
	for _, d := range drops {
		if _, pinned := old.Files[d]; !pinned {
			return fmt.Errorf("refusing to regenerate: -vocab-drop names %s, which the pin at %s does not record as shipped, so there is nothing to drop (a drop that names nothing is a rename no diff would show)", d, outPath)
		}
		if surface.tracked[d] {
			return fmt.Errorf("refusing to regenerate: -vocab-drop names %s, which this tree still tracks - a drop removes a path from the surface, and a path that is still in the surface is not being removed (a file that only lost its references needs a sweep, not a drop)", d)
		}
		named[d] = true
	}
	gone := make([]string, 0, len(old.Files))
	for p := range old.Files {
		if !surface.tracked[p] && !named[p] {
			gone = append(gone, p)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	sort.Strings(gone)
	seen := "them"
	if len(gone) == 1 {
		seen = "it"
	}
	return fmt.Errorf("refusing to regenerate the pin: it records %s as shipped and this tree no longer carries %s - regenerating over a vanished path is how a shipped document's disappearance leaves no record; if the removal is intended, name %s with -vocab-drop in this change so the deletion is in the diff",
		strings.Join(gone, ", "), seen, strings.Join(gone, ", "))
}

// pinSum is what the pin's own entries add up to. Kept beside the fixture rather than inline so
// the check reads as one sentence: the number the record claims is compared with the numbers it
// carries.
func pinSum(files map[string]vocabCounts) int {
	sum := 0
	for _, c := range files {
		sum += c.Rulings + c.ADRs
	}
	return sum
}

// checkVocabulary compares the tree against the pin and returns the report lines. Both directions
// fail: a rise means a published sentence may now depend on an identifier, and a fall means the pin
// no longer describes the tree, so a later change could climb back to the old allowance unseen. A
// sweep is never blocked - it regenerates the pin in the same change, and the lower number is the
// new floor. So does a pinned path that has VANISHED from the tree, which is not a fall and not a
// mode difference: see the block below.
//
// widened names each failure that a count cannot express - an internal-only entry that swallowed a
// pinned shipped path, a pinned path that has vanished from the tree, or a pin whose total
// disagrees with its own per-file counts - one clause per failure, so the run's last line can name
// the rule and the path instead of reporting a count that did not move.
func checkVocabulary(root, pinPath, tracked string) (failures []string, notes []string, widened []string, err error) {
	raw, err := os.ReadFile(pinPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read the pin %s: %w — a missing fixture is a failure, not a skip", pinPath, err)
	}
	var pin vocabFixture
	if err := jsonkeys.Reject(raw); err != nil {
		return nil, nil, nil, fmt.Errorf("decode the pin %s: %v", pinPath, err)
	}
	if err := json.Unmarshal(raw, &pin); err != nil {
		return nil, nil, nil, fmt.Errorf("decode the pin %s: %w", pinPath, err)
	}
	// The fixture's headline number is checked against its own per-file records before anything is
	// compared with the tree. A pin whose total disagrees with the sum of the counts it carries is
	// inconsistent with itself, and the per-path comparison below cannot see that: it compares one
	// path at a time, so a total that was never regenerated agrees with every individual entry. The
	// ok line would print two numbers that can never be equal ("N references, pinned M") and call
	// it a match, which is how a stale rollup shipped once already.
	//
	// The failure is added to widened as well as to failures: it is not a count that moved, and the
	// run's last line must name the inconsistency rather than report a movement no entry produced.
	if sum := pinSum(pin.Files); sum != pin.Total {
		msg := fmt.Sprintf("%s: the pin's total is %d but its per-file counts sum to %d — a fixture that disagrees with itself cannot be checked path by path, because every entry can match while the headline number is stale; regenerate it with -vocab-out", pinPath, pin.Total, sum)
		failures = append(failures, msg)
		widened = append(widened, msg)
	}
	actual, total, surface, err := scanVocabulary(root, tracked)
	if err != nil {
		return nil, nil, nil, err
	}

	// Compare over the pins this tree can answer for: every pinned path that is in the scanned
	// set, plus every pinned path the walk read and counted zero references in (that one is a fall,
	// and the comparison below fails it). A pinned path the walk did not read at all is neither: it
	// is not a mode difference, because every path the pin records is a SHIPPED path and the
	// internal-only list does not depend on the tree's mode, so a public and an internal tree of one
	// revision both read it. It is either excluded by an entry - reported below, with the entry
	// named - or the file is gone. Gone fails here, by name: a shipped file that vanishes silently
	// is the exact failure the pin exists to catch, and deleting one is the cheapest way to move a
	// number without sweeping the pin.
	seen := map[string]bool{}
	paths := make([]string, 0, len(actual)+len(pin.Files))
	for p := range actual {
		paths = append(paths, p)
		seen[p] = true
	}
	pinned := make([]string, 0, len(pin.Files))
	for p := range pin.Files {
		pinned = append(pinned, p)
	}
	sort.Strings(pinned)
	vanished, excludedShipped := 0, 0
	for _, p := range pinned {
		// The exclusion rule may not swallow a path the pin records as shipped. The partition
		// assertion in walkShipped holds for ANY exclusion rule - scanned + excluded is the tracked
		// set even if the rule named the repository root - so it cannot say where the line falls and
		// was never meant to. This can: the pin is the record of what ships with a reference
		// in it, and a pinned path this tree tracks but did not read means an entry was widened over
		// a shipped document. It fails here rather than printing falls, because nothing was swept.
		if entry, excluded := exclusionFor(p); surface.tracked[p] && excluded {
			excludedShipped++
			failures = append(failures, fmt.Sprintf("%s: the pin records this path as shipped and this tree tracks it, but the internal-only entry %q excluded it from the scan - an exclusion entry may not be widened over a document the pin counts; remove %q from vocabularyExcludedPaths in cmd/contractgen/vocab.go so the file is scanned again", p, entry, entry))
			widened = append(widened, fmt.Sprintf("entry %q covers %s", entry, p))
			continue
		}
		switch {
		case seen[p]:
		case surface.carries(p):
			// Read by the walk with no reference left in it: a fall, and the comparison below fails it.
			paths = append(paths, p)
			seen[p] = true
		default:
			vanished++
			refs := pin.Files[p].Rulings + pin.Files[p].ADRs
			failures = append(failures, fmt.Sprintf("%s: the pin records this path as shipped with %d reference(s) and this tree does not carry it - a shipped file that vanishes silently is the failure the pin exists to catch; restore it, or, if the removal is intended, regenerate the pin in that change with -vocab-drop %s so the deletion is in the diff", p, refs, p))
			widened = append(widened, fmt.Sprintf("pinned path %s is no longer in this tree (%d reference(s) in the pin)", p, refs))
		}
	}
	sort.Strings(paths)

	// Both sides of an accounting failure are reported in one run, and the arrival side is why.
	// This used to return here when a pinned path had vanished, which told a rename - or a pin
	// whose path was mistyped - as a simple disappearance, and told it with advice ("restore it")
	// that is wrong in two of the three cases. The comparison below is over the paths this tree
	// still answers for, so it prints the new spelling's "count rose from 0 to N (pin 0)" beside
	// the vanished line: together they read "this moved", which is the diagnosis an operator needs
	// and the one piece of evidence the early return suppressed.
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
	if !moved && len(failures) == 0 {
		notes = append(notes, fmt.Sprintf("ok: the tree matches the pin exactly (%d references, pinned %d, falls %d)", total, pin.Total, falls))
	}
	return failures, notes, widened, nil
}

// runVocabulary dispatches the two flags. Kept here so main stays a flag table. -vocab-check runs
// both rules: the prohibition first (it is absolute and needs no fixture), then the ratchet. Both
// report in one run - a gate that stops at the first failing rule wastes the same cycle per rule
// that reporting one hit per run wastes per hit.
//
// drop belongs to -vocab-out only: it is the operator's name for a shipped path this change removes,
// and it is what lets the pin be regenerated over a deletion (writeVocabulary). With -vocab-check it
// would name a change to the record rather than to the tree, so it is refused there by name.
func runVocabulary(root, outPath, checkPath, tracked, drop string) error {
	drops := []string{}
	if drop != "" {
		if checkPath != "" {
			return fmt.Errorf("-vocab-drop belongs to -vocab-out: it names a path this change removes, so that the regenerated pin may drop it; a check does not rewrite the pin")
		}
		for _, d := range strings.Split(drop, ",") {
			d = strings.TrimSpace(d)
			if d == "" {
				return fmt.Errorf("-vocab-drop names an empty path; an empty entry is a path that does not exist, named as if it did")
			}
			drops = append(drops, d)
		}
	}
	switch {
	case outPath != "" && checkPath != "":
		return fmt.Errorf("-vocab-out and -vocab-check are different operations; give one")
	case outPath != "":
		return writeVocabulary(root, outPath, tracked, drops)
	case checkPath != "":
		hits, surface, err := scanForbidden(root, tracked)
		if err != nil {
			return err
		}
		ratchet, notes, widened, err := checkVocabulary(root, checkPath, tracked)
		if err != nil {
			return err
		}
		failures := make([]string, 0, len(hits)+len(ratchet))
		for _, h := range hits {
			failures = append(failures, h.String())
		}
		failures = append(failures, ratchet...)
		if len(hits) == 0 {
			line := []string{fmt.Sprintf("ok: no forbidden vocabulary in %d of %d tracked paths (%d internal-only excluded; review identifiers, lane names, lane paths, objects of the definite article, work-item labels)",
				surface.Scanned, surface.Scanned+surface.Excluded, surface.Excluded)}
			// The identity of the excluded side, not just its size: a new internal document and a
			// new shipped one both read as "+1 excluded" in the line above, and only this line can
			// tell a reader which one moved.
			if named := surface.summary(); named != "" {
				line = append(line, "internal-only, by enumerated entry: "+named)
			}
			notes = append(line, notes...)
		}
		if len(failures) > 0 {
			// A failing run prints no `ok:` line at all. The ratchet may genuinely have matched the
			// pin while rule 1 failed - the two rules are independent - but a reader scanning a
			// failed log must not meet a verdict before the hits, which is exactly what the old
			// order did: "ok: the tree matches the pin exactly" was the first line of a run that
			// exited 1. What the reader needs first is scope, stated as a measurement rather than a
			// verdict, then every hit.
			_, _ = fmt.Fprintf(os.Stderr, "surface: scanned %d of %d tracked paths (%d internal-only excluded)\n",
				surface.Scanned, surface.Scanned+surface.Excluded, surface.Excluded)
			_, _ = fmt.Fprintln(os.Stderr, strings.Join(failures, "\n"))
			switch {
			case len(hits) > 0 && len(ratchet) > 0:
				return fmt.Errorf("vocabulary: %d forbidden token(s) and %d ratchet failure(s) - both rules failed", len(hits), len(ratchet))
			case len(hits) > 0:
				return fmt.Errorf("vocabulary: %d forbidden token(s) in the published surface", len(hits))
			default:
				// Name the rule that failed, not a count. An exclusion widened over a pinned
				// shipped path used to end the run on "ratchet: N count(s) moved away from the
				// pin", which names a measurement that did not move and leaves the operator
				// looking for a drift that does not exist. Each failure that is not a count names
				// its entry and path; a count movement is reported only for counts that moved.
				parts := make([]string, 0, 2)
				if len(widened) > 0 {
					parts = append(parts, strings.Join(widened, "; "))
				}
				if moved := len(ratchet) - len(widened); moved > 0 {
					parts = append(parts, fmt.Sprintf("%d count(s) moved away from the pin", moved))
				}
				return fmt.Errorf("vocabulary: %s", strings.Join(parts, "; "))
			}
		}
		for _, n := range notes {
			_, _ = fmt.Fprintln(os.Stdout, n)
		}
		return nil
	}
	return nil
}
