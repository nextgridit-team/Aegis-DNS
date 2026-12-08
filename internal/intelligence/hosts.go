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
		h.parseLine(h.sc.Text())
	}
}

// Drops implements Adapter. The counts are monotone and complete once Next returns
// io.EOF.
func (h *HostsAdapter) Drops() Drops { return h.drops }

// Err reports a read failure, if any. A source that stops mid-way is a fetch failure to
// be retried, not a set of drops to be reported.
func (h *HostsAdapter) Err() error { return h.err }

// parseLine turns one line into entries or into counted drops. A line with several names
// yields one entry per name, because a hosts line blocks each name it lists.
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
	sink := ""
	if _, err := netip.ParseAddr(fields[0]); err == nil {
		sink = fields[0]
		fields = fields[1:]
		if len(fields) == 0 {
			// A sink and no name is a truncated line, not a block.
			h.drops.add(DropMalformed)
			return
		}
	}

	// The shape decides the match: a sinks line names hosts, a bare line names domains.
	match := MatchSubdomains
	if sink != "" {
		match = MatchExact
	}
	for _, field := range fields {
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
