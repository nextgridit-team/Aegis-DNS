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
// format parse it, hand entries out one at a time.
type scannerAdapter struct {
	sc    *bufio.Scanner
	src   Source
	line  int
	queue []Entry
	drops Drops
	warns Warnings
	parse func(line string, lineNo int) []Entry
	names []string // unknown modifiers, for the sync row's detail
	err   error
	done  bool
}

func newScanner(r io.Reader, src Source, max int, parse func(string, int) []Entry) *scannerAdapter {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), max)
	return &scannerAdapter{sc: sc, src: src, parse: parse}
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
		a.queue = a.parse(a.sc.Text(), a.line)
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
type AdblockAdapter struct{ *scannerAdapter }

// NewAdblock returns a streaming adapter over an adblock-format source.
func NewAdblock(r io.Reader, src Source) *AdblockAdapter {
	var self *AdblockAdapter
	a := newScanner(r, src, hostsMaxLine, func(line string, n int) []Entry { return self.parseLine(line, n) })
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

func (a *AdblockAdapter) parseLine(raw string, lineNo int) []Entry {
	line := strings.TrimSpace(raw)
	if line == "" {
		a.drops.add(DropBlank)
		return nil
	}
	if strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[Adblock") {
		a.drops.add(DropComment)
		return nil
	}
	// Element hiding and script injection are not DNS rules at all.
	if strings.Contains(line, "##") || strings.Contains(line, "#@#") || strings.Contains(line, "#$#") {
		a.drops.add(DropElementRule)
		return nil
	}
	// An exception cannot be honoured: the M2 evaluator has no allow rules, so honouring
	// nothing and dropping it silently would widen enforcement without saying so.
	if strings.HasPrefix(line, "@@") {
		a.drops.add(DropException)
		return nil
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
				return nil
			}
		}
	}
	line = strings.TrimSuffix(line, "^")
	line = strings.TrimPrefix(line, "|")

	// A path, a scheme or a port is not a name; a bare domain line is.
	if strings.ContainsAny(line, "/:") || strings.Contains(line, "*") {
		a.drops.add(DropPathOrPort)
		return nil
	}
	pattern, reason := normalize(line)
	if reason != 0 {
		a.drops.add(reason)
		return nil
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
	}}
}

// RPZAdapter reads an RPZ zone's owner-name rules.
type RPZAdapter struct{ *scannerAdapter }

// NewRPZ returns a streaming adapter over an RPZ-format source.
func NewRPZ(r io.Reader, src Source) *RPZAdapter {
	var self *RPZAdapter
	a := newScanner(r, src, hostsMaxLine, func(line string, n int) []Entry { return self.parseLine(line, n) })
	self = &RPZAdapter{a}
	return self
}

func (a *RPZAdapter) parseLine(raw string, lineNo int) []Entry {
	line := strings.TrimSpace(raw)
	if line == "" {
		a.drops.add(DropBlank)
		return nil
	}
	if strings.HasPrefix(line, ";") {
		a.drops.add(DropComment)
		return nil
	}
	fields := strings.Fields(line)
	// Zone furniture: TTL/SOA/NS lines say what the zone is, not what it blocks. Counted as
	// comments rather than drops, because nothing was refused.
	if strings.HasPrefix(fields[0], "$") || fields[0] == "@" ||
		(len(fields) > 2 && (fields[2] == "SOA" || fields[2] == "NS")) {
		a.drops.add(DropComment)
		return nil
	}

	// <owner> [TTL] CNAME <target>
	i := 1
	for i < len(fields) && strings.TrimSpace(fields[i]) != "CNAME" {
		i++
	}
	if i+1 >= len(fields) {
		a.drops.add(DropMalformed)
		return nil
	}
	owner := fields[0]
	rawTarget := strings.ToLower(fields[i+1])
	// The root target "." means NXDOMAIN and must be read before the trailing dot is trimmed,
	// which would turn it into the empty string.
	target := strings.TrimSuffix(rawTarget, ".")

	match := MatchExact
	if strings.HasPrefix(owner, "*.") {
		match = MatchSubdomains
		owner = owner[2:]
	}
	pattern, reason := normalize(owner)
	if reason != 0 {
		a.drops.add(reason)
		return nil
	}

	switch {
	case rawTarget == ".":
		// The root target names no address: it says "block", and Sink stays empty.
		return []Entry{{Pattern: pattern, Match: match, Action: ActionNXDomain, Serial: a.src.Serial, Line: lineNo}}
	case target == "rpz-passthru":
		// An explicit exception. M2 has no allow rules, so it is refused and counted.
		a.drops.add(DropException)
		return nil
	default:
		// A walled garden. M2 answers NXDOMAIN, so the entry is imported with the action the
		// data plane can actually take, and the collapse is counted as a warning.
		a.warns.RedirectCollapsed++
		// The target is kept as Sink even though the action collapses to NXDOMAIN: it is the
		// address the list asked for, it is the provenance of the entry, and the collapse count
		// needs a line to point at (review 066 N).
		return []Entry{{Pattern: pattern, Match: match, Action: ActionNXDomain, Sink: target, Serial: a.src.Serial, Line: lineNo}}
	}
}
