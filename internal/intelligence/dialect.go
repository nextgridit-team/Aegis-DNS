package intelligence

import (
	"fmt"
	"io"
)

// The source shapes this package has a parser for. Dialects is the list both faces - the REST
// document in docs/openapi.json and the MCP tool catalogue - advertise for a feed's dialect,
// so a shape can never be offered that this build cannot read.
const (
	// DialectHosts is the hosts-file shape, and the shape an omitted dialect means.
	DialectHosts = "hosts"
	// DialectAdblock is the adblock-rule-list shape.
	DialectAdblock = "adblock"
	// DialectRPZ is the response-policy-zone shape.
	DialectRPZ = "rpz"
)

// Dialects is every source shape this build parses, in the order the faces list it. It is the
// authority the REST and MCP schemas are held to, and TestEveryDialectBuilds proves each entry
// selects an adapter here rather than merely being named.
var Dialects = []string{DialectHosts, DialectAdblock, DialectRPZ}

// Parseable reports whether dialect names a shape this build parses. The comparison is exact:
// a dialect is a parser name, not free text, so "Hosts" selects nothing and is refused rather
// than guessed at.
func Parseable(dialect string) bool {
	for _, known := range Dialects {
		if dialect == known {
			return true
		}
	}
	return false
}

// NewByDialect builds the adapter for one declared dialect. The aliases it still accepts are
// values earlier builds could store, not shapes a registration may choose now: "" and "auto"
// meant hosts, and "adblockplus" meant adblock. They are honoured here so a row written before
// registration refused them keeps syncing as what it always meant.
func NewByDialect(dialect string, r io.Reader, src Source) (Adapter, error) {
	switch dialect {
	case "", DialectHosts, "auto":
		return NewHosts(r, src), nil
	case DialectAdblock, "adblockplus":
		return NewAdblock(r, src), nil
	case DialectRPZ:
		return NewRPZ(r, src), nil
	default:
		return nil, fmt.Errorf("feed %q declares dialect %q, which this build cannot parse", src.ID, dialect)
	}
}
