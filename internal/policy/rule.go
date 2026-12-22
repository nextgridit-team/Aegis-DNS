package policy

import (
	"net/netip"
	"time"
)

// Rule is one immutable compiled entry. A rule is never edited in place; a change
// produces a new CompiledSet with a new generation.
type Rule struct {
	ID       string     `json:"id"`
	Pattern  string     `json:"pattern"` // punycode ASCII, lowercase, no trailing dot
	Match    MatchType  `json:"match"`
	Action   Action     `json:"action"`
	Category string     `json:"category,omitempty"`
	Source   SourceKind `json:"source"`
	// FeedID names the feed that WON this rule when several feeds published the same
	// (pattern, match): the smallest feed id by lexical order, chosen deterministically so a
	// generation does not depend on which feed synced first (D64). It is not an exclusive
	// source — one rule per (pattern, match) is the law, and a losing feed's overlap is
	// recorded in the generation's provenance rather than as a second rule.
	FeedID   string `json:"feed_id,omitempty"`
	PolicyID string `json:"policy_id,omitempty"` // authoring object that produced the rule
	Priority int32  `json:"priority"`            // higher wins ties at equal specificity
	// Clients are the client tags this rule is scoped to (D38(a)); empty means every
	// client. A tag no config binding produces is a compile error, not a dead rule
	// (D38(c)): a blocklist scoped to a typo'd tag reads exactly like a working one.
	Clients []string `json:"clients,omitempty"`
	// Networks are the source-address prefixes this rule is scoped to, as canonical
	// CIDR strings (masked, sorted, deduplicated); empty means every source. The
	// scope is the packet's source address, not the client identity: a rule scoped
	// to 10.0.0.0/8 applies to every query from that prefix regardless of which
	// client binding, if any, the address resolves to. A prefix that does not parse
	// is a compile error, not a dead rule — a rule scoped to a typo'd prefix reads
	// exactly like a working one, which is the failure the scope exists to prevent.
	Networks  []string  `json:"networks,omitempty"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"` // zero value means "no expiry"
}

// CompiledSet is the immutable artefact the data plane evaluates. Generation is
// monotonic per installation and is the only value the API may use to prove that a
// change reached the engine (ADR-0008). It is never written to disk bare: the
// snapshot file is always a policy.SnapshotFile envelope.
type CompiledSet struct {
	Generation  uint64    `json:"generation"`
	CompiledAt  time.Time `json:"compiled_at"`
	Compiler    string    `json:"compiler"` // semver of the compiler that produced this set
	Rules       []Rule    `json:"rules"`    // in the evaluation total order; the evaluator must not rely on slice order
	ContentHash Hash      `json:"content_hash"`

	// index is the immutable match index built by Compile and used by Evaluate.
	// It is unexported, so it never appears in JSON, and a set decoded from a
	// snapshot file has a nil index until it is compiled. A nil index is what
	// tells Evaluate that the set came from somewhere other than Compile.
	//
	// index holds the unscoped rules only: it is what a question with no client
	// tag is answered from.
	index *matchIndex

	// tagIndexes holds one index per client tag the compile knew about, each over
	// that tag's rules plus every unscoped rule. Compile builds all of them in the
	// same call and nothing rebuilds one later: a lazily built index would leave a
	// rule live for one tag and absent for another within one generation, which is
	// the same fail-quiet D24(a) names. Unexported for the same reason as index.
	tagIndexes map[string]*matchIndex

	// netScopes holds each network-scoped rule's prefixes parsed once, keyed by
	// rule id, so Evaluate's scope check is a lookup and bit compares rather than a
	// CIDR parse per candidate. It is built by Compile in the same call as the
	// indexes and is nil when no rule carries a network scope, which is the common
	// set. Unexported for the same reason as index.
	netScopes map[string][]netip.Prefix
}

// CompileSpec is the input to Compile: the rules to compile plus the metadata that
// cannot be derived from them. There is deliberately no separate "Set" type — an
// authored set is a []Rule, and CompiledSet is its only compiled form, so a second
// name would be a second shape for the same thing.
type CompileSpec struct {
	Generation uint64    `json:"generation"`  // 0 is permitted only for an in-memory preview set, never for a published file
	Compiler   string    `json:"compiler"`    // semver of the producing compiler; must equal SnapshotFile.Compiler on publish
	CompiledAt time.Time `json:"compiled_at"` // the caller's clock; Compile never reads one
	Rules      []Rule    `json:"rules"`       // any order; Compile establishes the total order
	// Tags is the client-tag universe this set is compiled against — the distinct
	// tags the config's clients[] bindings produce. Every tag in it gets its own
	// index, and a rule that names a tag outside it is a compile error (D38(c)), so
	// an empty Tags refuses every scoped rule. A caller that does not know the tag
	// universe must not be able to publish a scope nothing can resolve to.
	Tags []string `json:"tags,omitempty"` // not part of the snapshot file; supplied by the caller
}

// SnapshotFile is the on-disk envelope of one compiled generation. The file is
// ALWAYS this envelope; a bare CompiledSet is neither written nor accepted. The
// compiler semver appears twice — here and in Set.Compiler — and the two must be
// equal: the envelope copy is what the engine checks before it trusts the payload,
// because a reader that cannot parse the payload must still be able to decide
// whether it understands the format.
type SnapshotFile struct {
	// FormatVersion names the highest format the file's content uses, and is the
	// compatibility gate both directions: 1 carries no client scope, 2 adds
	// Rule.Clients (D38(d)) and 3 adds Rule.Networks. A build reading a version
	// above its own refuses the file rather than reading it as "no scope",
	// because a silently mis-scoped blocklist is worse than a refused generation
	// (the loader serves last-known-good); an older build that does not know
	// Networks therefore refuses every file this build writes. A build reading a
	// version BELOW its own may still read it when the added field is simply
	// absent from that format — version 2 files decode with Networks nil
	// everywhere, which is their exact meaning — and must refuse it when the
	// older format would silently drop a scope the reader does apply, which is
	// why 1 is refused by every build that knows Clients.
	FormatVersion int         `json:"format_version"`
	Compiler      string      `json:"compiler"` // semver; must equal Set.Compiler
	WrittenAt     time.Time   `json:"written_at"`
	Set           CompiledSet `json:"set"`
}

// MatchInput is everything the evaluator may look at. QType, QClass and DO do not
// narrow matching in M1–M6 — no rule carries a qtype predicate — but they are part
// of the input so that adding one is not a signature change.
type MatchInput struct {
	QName  string    `json:"qname"` // lowercase punycode ASCII, no trailing dot
	QType  uint16    `json:"qtype"`
	QClass uint16    `json:"qclass"`
	DO     bool      `json:"do"`
	Now    time.Time `json:"now"` // the clock the evaluator must use; never time.Now() inside
	// ClientTag is the identity tag the listener resolved from the source address
	// (D38(b)). The evaluator uses it to choose the unscoped index or that tag's
	// index; the tag itself is resolved by the caller, not the evaluator, because
	// the bindings are the caller's state. "" means no binding matched and only
	// unscoped rules apply.
	ClientTag string `json:"client_tag,omitempty"`
	// SourceAddr is the source address the listener answered, unmasked by any
	// identity resolution: a network-scoped rule (Rule.Networks) applies to a query
	// from inside its prefixes whatever tag the same address resolves to. The zero
	// value means the address is unknown — a preview replay of history that did not
	// record one, or a probe that did not name one — and a network-scoped rule does
	// not apply, for the same reason a tag-scoped rule does not apply to an empty
	// tag: "every source we know about is outside this scope" is the only reading
	// that cannot over-block.
	SourceAddr netip.Addr `json:"source_addr,omitempty"`
}

// Evaluation is the complete, transport-neutral outcome of one decision. It is what
// dns.Resolution and dns.Verification are built from, so the API, MCP and the packet
// path can never disagree about why a name was blocked.
type Evaluation struct {
	Action     Action `json:"action"`
	RuleID     string `json:"rule_id,omitempty"` // empty when no rule matched
	Matched    []Rule `json:"matched"`           // full match list in the evaluation total order; winner first
	Generation uint64 `json:"generation"`
	Reason     string `json:"reason"` // no_match | exact | subdomains | wildcard
}

// RuleID derives a rule's stable identifier from its own canonical encoding: the content
// digest, truncated for readability. It is one function so the compiler, a preview and any
// future face cannot disagree about what a rule is called.
func RuleID(rule Rule) (string, error) {
	bare := rule
	bare.ID = ""
	hash, err := ContentHash([]Rule{bare})
	if err != nil {
		return "", err
	}
	s := string(hash)
	if len(s) < 24 {
		return "feed-" + s, nil
	}
	return "feed-" + s[:24], nil
}
