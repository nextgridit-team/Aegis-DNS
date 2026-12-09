package intelligence

import (
	"bufio"
	"io"
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// hostsMaxLine is one source line's ceiling. A hosts line is a sink and a handful of
// names, and the input is third-party, so the reader does not grow without bound.
const hostsMaxLine = 64 << 10

// selfEntryNames are the hosts-file self lines: they exist so a resolver does not send
// localhost to the network, and importing one would block the machine from itself.
var selfEntryNames = map[string]bool{
	"localhost":             true,
	"localhost.localdomain": true,
	"local":                 true,
	"broadcasthost":         true,
	"ip6-localhost":         true,
	"ip6-loopback":          true,
	"ip6-localnet":          true,
	"ip6-mcastprefix":       true,
	"ip6-allnodes":          true,
	"ip6-allrouters":        true,
	"ip6-allhosts":          true,
}

// HostsAdapter reads the hosts-file format: `sink name [name…]`, `#` comments, CRLF or
// LF, and bare `name` lines for a bare-domain list.
//
// Match is decided by the line's shape, not by how the name looks: a line that names a
// sink is a hosts mapping, so its names are Exact; a line with no sink is a domain entry,
// so it is Subdomains. Nothing is widened — an exact host block never becomes a domain
// block — and the public-suffix test is used only to drop an entry, never to choose a
// match.
//
// The line grammar is strict, and that is what keeps a proxy's error page out of the rule
// set. A line is a comment, a blank line, a sink address with one or more names, or exactly
// one bare domain name — a bare list names one domain per line. A line that is none of those
// is refused as the whole document's failure (parse_failed) rather than scanned for
// name-shaped tokens: a body reading "502 Bad Gateway" is three words of an error page, not
// three subdomain blocks, and importing it would delete the rules the feed exists to serve.
//
// Two lines are read without becoming entries, and neither is a refusal: a sink with no name
// (`0.0.0.0` alone) is a truncated mapping, and a name the normaliser rejects — an address, a
// path or port, a public suffix, a hosts-file self entry — is a name this dialect read and
// declined. Both are counted drops, because a drop is a decision about a name the dialect
// read, while a refusal is a statement that the line was never read at all. A line carrying a
// byte-order mark anywhere after a leading one falls on the refusal side: U+FEFF defines no
// hosts line, so it refuses the document (see refuseEmbeddedBOM).
type HostsAdapter struct {
	sc    *bufio.Scanner
	src   Source
	drops Drops
	line  int
	queue []Entry // names from the current line, still to hand out
	err   error
	done  bool
}

// NewHosts returns a streaming adapter over a hosts-format source. It reads lazily: no
// bytes are consumed until the first Next.
func NewHosts(r io.Reader, src Source) *HostsAdapter {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), hostsMaxLine)
	return &HostsAdapter{sc: sc, src: src}
}

// Next implements Adapter. It yields one entry per name on a line, then reads the next
// line; a line with no usable name yields nothing and is counted under one reason.
func (h *HostsAdapter) Next() (Entry, error) {
	for {
		if len(h.queue) > 0 {
			e := h.queue[0]
			h.queue = h.queue[1:]
			return e, nil
		}
		if h.done {
			if h.err != nil {
				return Entry{}, h.err
			}
			return Entry{}, io.EOF
		}
		if !h.sc.Scan() {
			h.done = true
			if err := h.sc.Err(); err != nil {
				h.err = err
				return Entry{}, err
			}
			return Entry{}, io.EOF
		}
		h.line++
		line := stripLeadingBOM(h.sc.Text(), h.line)
		// A byte-order mark anywhere after the leading one is not a hosts line; it refuses
		// the document rather than becoming a counted drop.
		if err := refuseEmbeddedBOM("hosts", h.line, hostsLineShape, line); err != nil {
			h.done = true
			h.err = err
			return Entry{}, err
		}
		h.parseLine(line)
		if h.err != nil {
			// The line was not a line of this document. Stop here: the entries already
			// handed out are discarded by the caller, and the document is refused whole.
			h.done = true
			return Entry{}, h.err
		}
	}
}

// Drops implements Adapter. The counts are monotone and complete once Next returns
// io.EOF.
func (h *HostsAdapter) Drops() Drops { return h.drops }

// Err reports a read failure, if any. A source that stops mid-way is a fetch failure to
// be retried, not a set of drops to be reported.
func (h *HostsAdapter) Err() error { return h.err }

// parseLine turns one line into entries or into counted drops, or refuses the document. A line
// with several names yields one entry per name, because a hosts line blocks each name it lists.
// The refusal is recorded on the adapter's error rather than as a drop: a drop is a decision
// about a name the dialect read, and an unreadable line is not evidence about any name.
func (h *HostsAdapter) parseLine(raw string) {
	line := raw
	wasComment := false
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
		wasComment = true
	}
	line = strings.TrimSpace(line)
	if line == "" {
		// A comment is a statement ("nothing to import"); a blank line is an absence. They are
		// counted apart because a later stage may act on the first and must not act on the
		// second (D58), and counting both keeps entries + drops equal to the line count.
		if wasComment {
			h.drops.add(DropComment)
		} else {
			h.drops.add(DropBlank)
		}
		return
	}

	fields := strings.Fields(line)
	// Markup is not a line of any dialect, whatever token it starts with. The sync layer refuses
	// a markup body on its first byte, but a caller that reads an adapter directly gets the same
	// answer here instead of a malformed-line drop.
	if strings.HasPrefix(line, "<") {
		h.err = unparsableLine("hosts", h.line, hostsLineShape, raw)
		return
	}
	sink := ""
	names := fields
	if _, err := netip.ParseAddr(fields[0]); err == nil {
		sink = fields[0]
		names = fields[1:]
		if len(names) == 0 {
			// A sink and no name is a truncated line, not a block.
			h.drops.add(DropMalformed)
			return
		}
	} else if len(fields) != 1 {
		// No sink and more than one field: a bare list names one domain per line, so this
		// is two or more words where a name belongs. It is not a hosts mapping and not a
		// bare name, and no token on it is evidence about what the source blocks.
		h.err = unparsableLine("hosts", h.line, hostsLineShape, raw)
		return
	}

	// The shape decides the match: a sinks line names hosts, a bare line names domains.
	match := MatchSubdomains
	if sink != "" {
		match = MatchExact
	}
	for _, field := range names {
		pattern, reason := normalize(field)
		if reason != 0 {
			h.drops.add(reason)
			continue
		}
		h.queue = append(h.queue, Entry{
			Pattern: pattern,
			Match:   match,
			Action:  ActionNXDomain,
			Sink:    sink,
			Serial:  h.src.Serial,
			Line:    h.line,
		})
	}
}

// normalize returns the entry form of a name, or the reason it cannot be one.
func normalize(name string) (string, DropReason) {
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	if n == "" {
		return "", DropMalformed
	}
	// An address used as a name is labelled as one before the path-or-port test, because
	// an IPv6 literal contains ':' and would otherwise be reported under the wrong reason.
	if _, err := netip.ParseAddr(n); err == nil {
		return "", DropIPLiteral
	}
	if strings.ContainsAny(n, "/:") {
		return "", DropPathOrPort
	}
	if selfEntryNames[n] {
		return "", DropSelfEntry
	}
	if !validName(n) {
		return "", DropMalformed
	}
	// A name that IS a public suffix is dropped. The icann flag is what makes this a
	// judgement about the DNS rather than a dot count: an unknown single-label name is not
	// a suffix and is not dropped here.
	if suffix, icann := publicsuffix.PublicSuffix(n); icann && suffix == n {
		return "", DropPublicSuffix
	}
	return n, 0
}

// validName reports whether n is a usable DNS name: labels of 1–63 characters from the
// host-label alphabet, at most 253 characters in total.
func validName(n string) bool {
	if len(n) > 253 {
		return false
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}
