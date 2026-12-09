package intelligence

import (
	"bufio"
	"io"
	"sort"
	"strings"
)

// Warnings counts what an adapter could not honour but did not drop: a redirect flattened to
// NXDOMAIN is still a live rule, so it is not a drop, but an operator has to be told the answer
// differs from what the list asked for (criterion 8).
type Warnings struct {
	// RedirectCollapsed counts entries that asked for a walled garden and will be answered
	// NXDOMAIN instead.
	RedirectCollapsed uint64
}

// scannerAdapter is the shared plumbing of the line-oriented adapters: read a line, let the
// format parse it, hand entries out one at a time. A parse that returns an error refuses the
// whole document: the entries already handed out are discarded by the caller and nothing is
// written, which is the only safe answer when a line is not a line of this document.
type scannerAdapter struct {
	sc    *bufio.Scanner
	src   Source
	line  int
	queue []Entry
	drops Drops
	warns Warnings
	parse func(line string, lineNo int) ([]Entry, error)
	names []string // unknown modifiers, for the sync row's detail
	// dialect and shape name the parser for a refusal: the line number, which dialect, and the
	// line shape it did not match, so the sentence an operator reads is the grammar that was
	// enforced.
	dialect string
	shape   string
	// inParens counts the unclosed '(' of a parenthesised record body, which only a zone
	// format uses. It lives here because the bracket state spans lines.
	inParens int
	err      error
	done     bool
}

func newScanner(r io.Reader, src Source, max int, dialect, shape string, parse func(string, int) ([]Entry, error)) *scannerAdapter {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), max)
	return &scannerAdapter{sc: sc, src: src, parse: parse, dialect: dialect, shape: shape}
}

func (a *scannerAdapter) Next() (Entry, error) {
	for {
		if len(a.queue) > 0 {
			e := a.queue[0]
			a.queue = a.queue[1:]
			return e, nil
		}
		if a.done {
			if a.err != nil {
				return Entry{}, a.err
			}
			return Entry{}, io.EOF
		}
		if !a.sc.Scan() {
			a.done = true
			if err := a.sc.Err(); err != nil {
				a.err = err
				return Entry{}, err
			}
			return Entry{}, io.EOF
		}
		a.line++
		line := stripLeadingBOM(a.sc.Text(), a.line)
		// A byte-order mark anywhere after the leading one is not a line of any dialect; it
		// refuses the document rather than becoming a counted drop.
		if err := refuseEmbeddedBOM(a.dialect, a.line, a.shape, line); err != nil {
			a.done = true
			a.err = err
			return Entry{}, err
		}
		q, err := a.parse(line, a.line)
		if err != nil {
			a.done = true
			a.err = err
			return Entry{}, err
		}
		a.queue = q
	}
}

func (a *scannerAdapter) Drops() Drops       { return a.drops }
func (a *scannerAdapter) Warnings() Warnings { return a.warns }
func (a *scannerAdapter) Err() error         { return a.err }

// UnknownModifiers reports, sorted and deduplicated, the modifiers a list used that this adapter
// does not understand. A list that grows a syntax we ignore must be visible rather than silently
// half-imported.
func (a *scannerAdapter) UnknownModifiers() []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range a.names {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

// AdblockAdapter reads the adblock-plus subset: `||name^`, optional `$modifiers`, `@@`
// exceptions, and the element-hiding and script rules it cannot use.
//
// The line grammar is strict in the one place a rule can carry words: an adblock rule is a
// single token — a domain or a URL pattern, then optionally `^` and `$modifiers` — so a line
// with whitespace in its pattern is prose that happens to arrive at a feed URL, not a rule.
// It is refused as the whole document's failure rather than tokenised, because "502 Bad
// Gateway" would otherwise import `bad` and `gateway` as domain rules and delete the feed's
// real blocks on the next publish.
type AdblockAdapter struct{ *scannerAdapter }

// NewAdblock returns a streaming adapter over an adblock-format source.
func NewAdblock(r io.Reader, src Source) *AdblockAdapter {
	var self *AdblockAdapter
	a := newScanner(r, src, hostsMaxLine, "adblock", adblockLineShape,
		func(line string, n int) ([]Entry, error) { return self.parseLine(line, n) })
	self = &AdblockAdapter{a}
	return self
}

// knownModifiers are the modifiers that do not change what the entry matches. They are accepted
// and ignored; anything else is refused by name.
var knownModifiers = map[string]bool{
	"third-party": true,
	"third_party": true,
	"3p":          true,
	"all":         true,
	"document":    true,
	"popup":       true,
}

func (a *AdblockAdapter) parseLine(raw string, lineNo int) ([]Entry, error) {
	line := strings.TrimSpace(raw)
	if line == "" {
		a.drops.add(DropBlank)
		return nil, nil
	}
	// Markup is not a rule in any dialect, whatever its first token is. Refusing it here means a
	// caller reading the adapter directly gets the same answer the sync layer gives a feed URL
	// that answered with an error page.
	if strings.HasPrefix(line, "<") {
		return nil, unparsableLine("adblock", lineNo, adblockLineShape, raw)
	}
	if strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[Adblock") {
		a.drops.add(DropComment)
		return nil, nil
	}
	// Element hiding and script injection are not DNS rules at all.
	if strings.Contains(line, "##") || strings.Contains(line, "#@#") || strings.Contains(line, "#$#") {
		a.drops.add(DropElementRule)
		return nil, nil
	}
	// A list that mixes hosts-style comments into adblock syntax is common enough that a
	// '#' line is read as a note rather than refused: a comment cannot invent a rule, so
	// tolerating it costs nothing a reader has to act on.
	if strings.HasPrefix(line, "#") {
		a.drops.add(DropComment)
		return nil, nil
	}
	// An exception cannot be honoured: the M2 evaluator has no allow rules, so honouring
	// nothing and dropping it silently would widen enforcement without saying so.
	if strings.HasPrefix(line, "@@") {
		a.drops.add(DropException)
		return nil, nil
	}

	hadAnchor := strings.HasPrefix(line, "||")
	line = strings.TrimPrefix(line, "||")
	if i := strings.IndexByte(line, '$'); i >= 0 {
		mods := line[i+1:]
		line = line[:i]
		for _, m := range strings.Split(mods, ",") {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			name := m
			if j := strings.IndexByte(m, '='); j >= 0 {
				name = m[:j]
			}
			if !knownModifiers[name] {
				a.names = append(a.names, name)
				a.drops.add(DropUnknownModifier)
				return nil, nil
			}
		}
	}
	// A space before the anchor is tolerated: some lists align their modifiers, and the token
	// that follows is still one token.
	line = strings.TrimSpace(line)
	line = strings.TrimSuffix(line, "^")
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSpace(line)

	// The pattern must be one token. This is the rule that keeps prose out: a rule has no
	// spaces, so a line that has them is not a rule, and tokenising it would import the
	// words as domain rules.
	if line == "" || hasSpace(line) {
		return nil, unparsableLine("adblock", lineNo, adblockLineShape, raw)
	}

	// A path, a scheme or a port is not a name; a bare domain line is.
	if strings.ContainsAny(line, "/:") || strings.Contains(line, "*") {
		a.drops.add(DropPathOrPort)
		return nil, nil
	}
	pattern, reason := normalize(line)
	if reason != 0 {
		a.drops.add(reason)
		return nil, nil
	}
	// Match follows the shape of the line, never registrability: an anchored `||name^` is a
	// domain rule (subdomains), and a bare name is the same shape hosts uses for a domain entry.
	match := MatchSubdomains
	if !hadAnchor && !strings.Contains(line, ".") {
		match = MatchExact
	}
	return []Entry{{
		Pattern: pattern, Match: match, Action: ActionNXDomain,
		Serial: a.src.Serial, Line: lineNo,
	}}, nil
}

// RPZAdapter reads an RPZ zone's owner-name rules.
//
// The line grammar is `<owner> [TTL] [class] <type> <data>`, where the type is CNAME — the
// record this dialect blocks with — or one of the local-data records an RPZ policy owner uses
// to answer for a name (A, AAAA, MX, TXT). `;` comments and the zone furniture (a $directive,
// the apex `@`, SOA and NS lines) are counted as notes. A line that is not one of those is
// refused as the whole document's failure rather than searched for a record type and then for
// anything after it: a proxy's "502 Bad Gateway" page carries no record type, and a parser that
// answered "one malformed line" for it would leave the operator reading an emptiness verdict
// about a body that was never a zone.
type RPZAdapter struct{ *scannerAdapter }

// NewRPZ returns a streaming adapter over an RPZ-format source.
func NewRPZ(r io.Reader, src Source) *RPZAdapter {
	var self *RPZAdapter
	a := newScanner(r, src, hostsMaxLine, "RPZ", rpzLineShape,
		func(line string, n int) ([]Entry, error) { return self.parseLine(line, n) })
	self = &RPZAdapter{a}
	return self
}

func (a *RPZAdapter) parseLine(raw string, lineNo int) ([]Entry, error) {
	line := strings.TrimSpace(raw)
	if line == "" {
		a.drops.add(DropBlank)
		return nil, nil
	}
	// A ';' starts a comment anywhere on the line, not only at the front: a record's trailing
	// note is not part of the record.
	if i := strings.IndexByte(line, ';'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if line == "" {
		a.drops.add(DropComment)
		return nil, nil
	}
	// A parenthesised record body spans lines. Everything between the '(' and the ')' is the
	// one record's continuation, so those lines are notes and never rules — a multi-line SOA
	// is a zone's header, not evidence about a blocked name.
	if a.inParens > 0 {
		a.inParens += strings.Count(line, "(") - strings.Count(line, ")")
		if a.inParens < 0 {
			a.inParens = 0
		}
		a.drops.add(DropComment)
		return nil, nil
	}
	fields := strings.Fields(line)
	// Markup is not a zone record in any form, and an error page served at a zone's URL is the
	// case this refusal exists for.
	if strings.HasPrefix(line, "<") {
		return nil, unparsableLine("RPZ", lineNo, rpzLineShape, raw)
	}
	// Zone furniture: $directives, the apex, and SOA/NS records say what the zone is, not what
	// it blocks. Counted as comments rather than drops, because nothing was refused.
	if strings.HasPrefix(fields[0], "$") || fields[0] == "@" || rpzFurniture(fields) {
		a.drops.add(DropComment)
		// The opening parenthesis of a multi-line SOA usually sits on this very line.
		if a.inParens = strings.Count(line, "(") - strings.Count(line, ")"); a.inParens < 0 {
			a.inParens = 0
		}
		return nil, nil
	}
	if strings.HasSuffix(line, "(") {
		a.inParens = 1
		a.drops.add(DropComment)
		return nil, nil
	}

	// <owner> [TTL] [class] <type> <data>. CNAME is the record this dialect blocks with;
	// A, AAAA, MX and TXT are the local-data records a policy owner uses to answer for a
	// name, which is a walled garden by another name. Both are read here, so the type is
	// located before anything is taken from the line.
	typeIdx := -1
	for i := 1; i < len(fields)-1; i++ {
		if rpzRecordType(fields[i]) {
			typeIdx = i
			break
		}
	}
	if typeIdx < 0 {
		return nil, unparsableLine("RPZ", lineNo, rpzLineShape, raw)
	}
	for _, mid := range fields[1:typeIdx] {
		if !rpzTTLOrClass(mid) {
			return nil, unparsableLine("RPZ", lineNo, rpzLineShape, raw)
		}
	}
	rrType := strings.ToUpper(fields[typeIdx])
	// A CNAME carries exactly one target; a local-data record carries its data from here to
	// the end of the line. Anything else in the type position is a shape this dialect cannot
	// read, and the strictness is the same one that keeps an error page out.
	if rrType == "CNAME" && typeIdx != len(fields)-2 {
		return nil, unparsableLine("RPZ", lineNo, rpzLineShape, raw)
	}
	owner := fields[0]

	match := MatchExact
	if strings.HasPrefix(owner, "*.") {
		match = MatchSubdomains
		owner = owner[2:]
	}
	pattern, reason := normalize(owner)
	if reason != 0 {
		a.drops.add(reason)
		return nil, nil
	}

	// Local data at a policy owner. The owner is a block, and the record's data is the answer
	// the zone asked for: a walled garden, which M2 cannot serve. It is the same collapse a
	// CNAME to a non-root target takes — same counter, same warning, same rule — so a policy
	// owner is treated one way whatever record type states the garden, and the data is kept
	// as Sink for provenance.
	if rrType != "CNAME" {
		a.warns.RedirectCollapsed++
		return []Entry{{
			Pattern: pattern, Match: match, Action: ActionNXDomain,
			Sink: strings.Join(fields[typeIdx+1:], " "), Serial: a.src.Serial, Line: lineNo,
		}}, nil
	}

	rawTarget := strings.ToLower(fields[len(fields)-1])
	// The root target "." means NXDOMAIN and must be read before the trailing dot is trimmed,
	// which would turn it into the empty string.
	target := strings.TrimSuffix(rawTarget, ".")

	switch {
	case rawTarget == ".":
		// The root target names no address: it says "block", and Sink stays empty.
		return []Entry{{Pattern: pattern, Match: match, Action: ActionNXDomain, Serial: a.src.Serial, Line: lineNo}}, nil
	case target == "rpz-passthru":
		// An explicit exception. M2 has no allow rules, so it is refused and counted.
		a.drops.add(DropException)
		return nil, nil
	default:
		// A walled garden. M2 answers NXDOMAIN, so the entry is imported with the action the
		// data plane can actually take, and the collapse is counted as a warning.
		a.warns.RedirectCollapsed++
		// The target is kept as Sink even though the action collapses to NXDOMAIN: it is the
		// address the list asked for, it is the provenance of the entry, and the collapse count
		// needs a line to point at.
		return []Entry{{Pattern: pattern, Match: match, Action: ActionNXDomain, Sink: target, Serial: a.src.Serial, Line: lineNo}}, nil
	}
}

// rpzFurniture reports whether a record is part of the zone's own header — an SOA or an NS —
// rather than a rule about a name. It looks at the record's type position, the first few fields
// after the owner.
//
// Only those two types are furniture. CNAME and the local-data records (A, AAAA, MX, TXT) are
// policy records, not header: at a policy owner the local data is the answer the zone asked for,
// which is a walled garden, and parseLine reads it as one. Counting local data as notes is what
// let such a body answer "ok, 0 entries, deleted N"; refusing it is what froze a feed whose
// mixed document carried one local-data line. It is neither, so it is read.
func rpzFurniture(fields []string) bool {
	limit := len(fields)
	if limit > 4 {
		limit = 4
	}
	for _, f := range fields[1:limit] {
		switch strings.ToUpper(f) {
		case "SOA", "NS":
			return true
		}
	}
	return false
}

// rpzRecordType reports whether a field is a record type this dialect reads at a policy owner.
// CNAME is the record it blocks with; A, AAAA, MX and TXT are the local-data records a policy
// owner uses to answer for a name, which this build reads as a walled garden and collapses.
func rpzRecordType(field string) bool {
	switch strings.ToUpper(field) {
	case "CNAME", "A", "AAAA", "MX", "TXT":
		return true
	}
	return false
}

// rpzTTLOrClass reports whether a field between the owner and the record type is a TTL or a
// class, the only two things that may stand there. Accepting anything else would let a word from
// an error page travel the same path as a zone record.
func rpzTTLOrClass(field string) bool {
	switch strings.ToUpper(field) {
	case "IN", "CH", "HS":
		return true
	}
	if field == "" {
		return false
	}
	for i := 0; i < len(field); i++ {
		if field[i] < '0' || field[i] > '9' {
			return false
		}
	}
	return true
}
