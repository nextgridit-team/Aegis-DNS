package intelligence

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// maxExcerpt bounds how much of an unreadable line is quoted back to the operator. A refusal
// is written to a sync row and read by a person, so it names the line by number and quotes a
// prefix of it; an error page can be large, and a log line that carries a whole document is a
// log line nobody reads. The quote is escaped, so control bytes, a stray NUL and a byte that
// is not UTF-8 appear as their escapes instead of breaking the row.
const maxExcerpt = 96

// The three line shapes, stated once each, so the refusal an operator reads and the grammar the
// parser enforces are the same sentence.
const (
	hostsLineShape = "a sink address followed by one or more names, one bare domain name, a " +
		"# comment or a blank line"
	adblockLineShape = "a ||name^ rule with optional $modifiers, one bare name, a ! or # " +
		"comment, or a rule this build deliberately drops"
	rpzLineShape = "an owner name, an optional TTL and class, then CNAME and a target or one of " +
		"the local-data record types (A, AAAA, MX, TXT) and its data"
)

// byteOrderMark is the UTF-8 BOM (U+FEFF) a publisher's editor may leave at the head of a
// file, and which some web servers add when they serve text as UTF-8. It is not content: a
// hosts list that opens with one is still that hosts list, so the mark is stepped over on the
// first line. Anywhere else it is a byte in the middle of a document, and no dialect defines a
// line that carries one — see refuseEmbeddedBOM.
const byteOrderMark = "\ufeff"

// stripLeadingBOM removes a byte-order mark from a document's first line. The line is what a
// publisher's editor wrote, not what the feed asked to block, so it must not reach the line
// grammar: without this a valid list refuses whole with "line 1 … is not a sink address",
// and a feed that would otherwise sync freezes on its last good copy.
func stripLeadingBOM(line string, lineNo int) string {
	if lineNo == 1 {
		return strings.TrimPrefix(line, byteOrderMark)
	}
	return line
}

// refuseEmbeddedBOM is the document-level refusal for a line that carries a byte-order mark
// after the leading one stripLeadingBOM removes. line is the line as the grammar would read it.
//
// A mark in the middle of a document has already lost the meaning a byte-order mark has at the
// head of one, and U+FEFF is not whitespace to any of the three dialects: it defines no line
// that carries it. So the line is unreadable and the document is refused whole, named by
// number, in every dialect. The alternative is the destructive one: a one-token line whose
// name the normaliser rejects is a counted drop, so a BOM'd bare name would be dropped, the
// rest of the body applied, and on the next publish the entries the feed exists to serve would
// be deleted by a document nobody meant as a list.
func refuseEmbeddedBOM(dialect string, lineNo int, shape, line string) error {
	if !strings.Contains(line, byteOrderMark) {
		return nil
	}
	return unparsableLine(dialect, lineNo, shape, line)
}

// unparsableLine is the document-level refusal for one line the dialect cannot read.
//
// It exists because the failure it replaces was silent and destructive: a line the parser did
// not understand was scanned for name-shaped tokens, and every token it found became a rule.
// A proxy's "502 Bad Gateway" page therefore imported three subdomain rules and, on the next
// publish, deleted the rules the feed was there to serve. A line is either a shape the dialect
// defines — and then each name on it is either an entry or a counted drop — or it is not a line
// of this document, and the whole document is refused so the previous one keeps serving.
//
// The error wraps ErrUnparsable, so a caller can tell a body that is the wrong format from a
// read failure without matching on text.
func unparsableLine(dialect string, lineNo int, shape, line string) error {
	return fmt.Errorf("%w: line %d of this %s document is not %s; it reads %s",
		ErrUnparsable, lineNo, dialect, shape, excerpt(line))
}

// excerpt renders a bounded, escaped view of one source line for a refusal. Escaped rather
// than quoted raw because an unreadable line is, by definition, a line whose bytes are not
// text: a NUL, a cut lead byte or a control character would otherwise be invisible in the
// message that is supposed to identify it.
func excerpt(line string) string {
	if len(line) > maxExcerpt {
		return strconv.Quote(line[:maxExcerpt]) + " (truncated)"
	}
	return strconv.Quote(line)
}

// hasSpace reports whether a single-token grammar's token carries any character a field
// separator would have removed. It is unicode.IsSpace, not the ASCII set, for the same reason
// the markup test uses it: a no-break space between two words still makes two words, and a
// rule that only saw ASCII would import the second one.
func hasSpace(s string) bool {
	return strings.IndexFunc(s, unicode.IsSpace) >= 0
}
