package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// SourceRef is one feed's contribution to a published generation, recorded beside the
// snapshot so a live rule can be traced to the bytes it came from.
type SourceRef struct {
	FeedID   int64  `json:"feed_id"`
	FeedName string `json:"feed_name"`
	SyncID   int64  `json:"sync_id"`
	Digest   string `json:"digest"`
	Entries  int    `json:"entries"`
	// Deduped is how many of this feed's entries collapsed into another feed's rule for the
	// same (pattern, match). Without it, overlap between two feeds is invisible: an operator
	// sees a generation of N rules and cannot tell that half of feed B was already covered by
	// feed A, which is exactly the signal a second feed is supposed to provide (D64).
	Deduped int `json:"deduped"`
}

// Compiler builds a rule set from stored entries and publishes it as a snapshot generation.
//
// It lives here rather than in internal/policy because it reads storage; the boundary test
// keeps this package out of the shipped binary, so the compiler cannot reach the answer path.
type Compiler struct {
	store *storage.Store
	dir   string
	// compiler is the semver of this writer, equal to the envelope's and the set's.
	compiler string
	// clients is the resolver's client vocabulary, read from the resolver's own config file:
	// the tags it answers sources with, and the binding ids a policy's client_ids resolve
	// through. One file, so the universe a policy is compiled against is the universe the
	// data plane actually produces.
	clients  config.ClientIdentity
	tags     []string // clients.Tags(), sorted
	now      func() time.Time
	maxBytes int64
}

// NewCompiler wires a compiler. clients is the client identity the resolver's config file
// declares (D38(c)): a rule scoped to a tag outside it is a compile error, so passing an
// empty identity here refuses every scoped rule rather than building per-tag indexes nothing
// can resolve. Feeds contribute no tags in M2 — every rule a feed builds is unscoped.
func NewCompiler(store *storage.Store, dir, compiler string, clients config.ClientIdentity, now func() time.Time) *Compiler {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Compiler{store: store, dir: dir, compiler: compiler, clients: clients, tags: clients.Tags(), now: now, maxBytes: 256 << 20}
}

// CompileResult reports what a compile did.
type CompileResult struct {
	Generation  uint64      `json:"generation"`
	Rules       int         `json:"rules"`
	ContentHash policy.Hash `json:"content_hash"`
	// Unchanged is true when the candidate hashed the same as the live generation: nothing
	// was written and the generation did not move, because a publication that changes
	// nothing must be invisible.
	Unchanged bool `json:"unchanged"`
	// Refused is set when the candidate was built but not published, with the reason.
	Refused string `json:"refused,omitempty"`
	// Repaired is true when a no-op publication rewrote the live generation's provenance
	// because it was missing or stale (D60). Unchanged means the generation and its content
	// did not move; it never means nothing was written.
	Repaired bool        `json:"repaired,omitempty"`
	Sources  []SourceRef `json:"sources,omitempty"`
	// MonitorDropped names each monitor policy whose rules the restored generation carried
	// and the revert did not restore, with the count. A generation published while monitor
	// policies still compiled carries their rules; the revert drops them, because monitor
	// rules must never reach the rule table, and reports the drop rather than failing
	// quietly or restoring them.
	MonitorDropped []MonitorDrop `json:"monitor_dropped,omitempty"`
}

// ErrRefused reports that a compile ran and declined to publish: the candidate was built and
// rejected, so nothing was written and the data plane still serves the previous generation. It
// exists because a caller that only reads the error return cannot tell that outcome from a
// publication, and that difference is the whole point of returning it.
var ErrRefused = errors.New("ingest: publication refused")

// Refusal reports a refused compile as the failure it is, nil when the compile did not refuse.
// A caller asking "does the data plane now reflect the policy table?" must consult this as well
// as the error: Compile's non-error outcomes are a written generation, an identical one already
// current, and a refusal, and only the first two mean the expiry reached the resolver.
func (r CompileResult) Refusal() error {
	if r.Refused == "" {
		return nil
	}
	return &refusedError{reason: r.Refused}
}

// refusedError carries the compiler's own reason, which names the silent feed: an operator
// reading the log gets the feed to sync, not just "refused".
type refusedError struct{ reason string }

func (e *refusedError) Error() string { return "ingest: publication refused: " + e.reason }
func (e *refusedError) Unwrap() error { return ErrRefused }

// CompileAndReport compiles one generation and reports the outcome as the yes/no answer a
// background publisher needs: nil means the data plane will see the table as it now stands, and
// every other outcome -- a busy directory, an unwritable snapshot, a refusal, a loader that
// would not accept the candidate -- is an error. It is the one place the three-way compile
// outcome is collapsed to two, so a caller cannot accidentally treat a refusal as a publication.
func (c *Compiler) CompileAndReport(ctx context.Context) error {
	res, err := c.Compile(ctx)
	if err != nil {
		return err
	}
	return res.Refusal()
}

// ruleGroup is one authoring source's full contribution, in the order the publisher applies
// it: policies first (an explicit rule wins a contested (pattern, match) over a feed), then
// feeds by id. It keeps a source's own rules together so a refusal can attribute the rules a
// compile keeps back to the sources that contributed them.
type ruleGroup struct {
	policyID   string
	policyName string
	feed       *storage.Feed
	rules      []policy.Rule
}

// ruleGroups reads every active policy and every feed's stored entries into one ordered list
// of sources. BuildRules and the revert guard both read this list, so the rules a publish
// would write and the rules a refusal says it would write cannot drift apart.
func (c *Compiler) ruleGroups(ctx context.Context) ([]ruleGroup, error) {
	policies, err := c.store.ActivePolicies(ctx)
	if err != nil {
		return nil, err
	}
	groups := make([]ruleGroup, 0, len(policies))
	for _, p := range policies {
		// A monitor policy never reaches the rule table: its rules are authoring material
		// for the preview (what would match), not for the data plane, so only enforce
		// policies compile. Skipping them here also keeps them out of the (pattern,
		// match) contest and out of the revert guard's blocks, which read these same
		// groups - a monitor rule must never decide, shadow, or pin a live answer.
		if p.Mode == policy.ModeMonitor.String() {
			continue
		}
		var authored []policy.Rule
		if err := json.Unmarshal([]byte(p.RulesJSON), &authored); err != nil {
			return nil, fmt.Errorf("ingest: policy %q: decode rules: %w", p.ID, err)
		}
		// The policy-level scope is applied HERE, not when the policy was written: a row
		// stored before this compiler existed, a revert that restored an old body, and an
		// authored one all reach the data plane through this function, and a scope expanded
		// only at authoring time would silently disappear on the other two paths.
		scope, err := c.policyScope(p)
		if err != nil {
			return nil, err
		}
		nets, err := policyNetworks(p)
		if err != nil {
			return nil, err
		}
		rules := make([]policy.Rule, 0, len(authored))
		for _, r := range authored {
			r.ID = ""
			r.Source = policy.SourceManual
			r.PolicyID = p.ID
			if r.Priority == 0 {
				r.Priority = p.Priority
			}
			if r.Match == 0 {
				return nil, fmt.Errorf("ingest: policy %q rule %q has no match type", p.ID, r.Pattern)
			}
			if err := policy.RestrictClients(&r, scope); err != nil {
				return nil, fmt.Errorf("ingest: policy %q rule %q: %w", p.ID, r.Pattern, err)
			}
			// The network scope is re-read from the stored row for the same reason the
			// client scope is: both must survive every path into the data plane.
			if err := policy.RestrictNetworks(&r, nets); err != nil {
				return nil, fmt.Errorf("ingest: policy %q rule %q: %w", p.ID, r.Pattern, err)
			}
			id, err := ruleID(r)
			if err != nil {
				return nil, err
			}
			r.ID = id
			rules = append(rules, r)
		}
		groups = append(groups, ruleGroup{policyID: p.ID, policyName: p.Name, rules: rules})
	}

	feeds, err := c.store.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	// Order by feed id as text before anything else, so the first writer of a (pattern, match)
	// pair is decided by identity and not by query order.
	sort.Slice(feeds, func(i, j int) bool {
		return strconv.FormatInt(feeds[i].ID, 10) < strconv.FormatInt(feeds[j].ID, 10)
	})
	for i := range feeds {
		feed := &feeds[i]
		entries, err := c.store.Entries(ctx, feed.ID)
		if err != nil {
			return nil, err
		}
		rules := make([]policy.Rule, 0, len(entries))
		for _, e := range entries {
			match, ok := matchType(e.Match)
			if !ok {
				return nil, fmt.Errorf("ingest: feed %q entry %q has unknown match %q", feed.Name, e.Pattern, e.Match)
			}
			rule := policy.Rule{
				Pattern:  e.Pattern,
				Match:    match,
				Action:   policy.ActionNXDomain,
				Source:   policy.SourceFeed,
				FeedID:   strconv.FormatInt(feed.ID, 10),
				Category: feed.Class,
			}
			id, err := ruleID(rule)
			if err != nil {
				return nil, err
			}
			rule.ID = id
			rules = append(rules, rule)
		}
		groups = append(groups, ruleGroup{feed: feed, rules: rules})
	}
	return groups, nil
}

// ruleDedupeKey is the publisher's contest key: one rule per (pattern, match), and the first
// source in ruleGroups order wins.
func ruleDedupeKey(r policy.Rule) string { return r.Pattern + "\x00" + r.Match.String() }

// BuildRules turns every feed's stored entries into rules.
//
// Determinism is the property: rules come out in a stable order derived from their content,
// never from map iteration, and a rule's ID is a digest of its own canonical encoding rather
// than a counter or a random value. Two feeds publishing the same (pattern, match) produce ONE
// rule — never two, never a rejected generation — and Rule.FeedID names the winning feed, the
// smallest id by lexical order. The losing feed's collapse is counted in its SourceRef.Deduped,
// so overlap between feeds stays visible.
func (c *Compiler) BuildRules(ctx context.Context) ([]policy.Rule, []SourceRef, error) {
	groups, err := c.ruleGroups(ctx)
	if err != nil {
		return nil, nil, err
	}
	return c.buildRules(ctx, groups)
}

// buildRules is BuildRules over an already-read source list. It is the one implementation of
// the compile's contest, and the revert guard calls it with the same groups it judges, so "what
// a publish would write" and "what a refusal says would be written" are the same computation
// rather than two that agree by inspection.
func (c *Compiler) buildRules(ctx context.Context, groups []ruleGroup) ([]policy.Rule, []SourceRef, error) {
	seen := make(map[string]struct{})
	rules := make([]policy.Rule, 0, 1024)
	var sources []SourceRef
	for _, g := range groups {
		if g.feed == nil {
			for _, r := range g.rules {
				if _, dup := seen[ruleDedupeKey(r)]; dup {
					continue
				}
				seen[ruleDedupeKey(r)] = struct{}{}
				rules = append(rules, r)
			}
			continue
		}
		// A feed that never synced contributes nothing and is not an error (D57).
		sync, serr := c.store.LastSuccessfulSync(ctx, g.feed.ID)
		if serr != nil {
			sync = storage.SyncRecord{}
		}
		ref := SourceRef{FeedID: g.feed.ID, FeedName: g.feed.Name, SyncID: sync.ID, Digest: sync.Digest, Entries: len(g.rules)}
		for _, r := range g.rules {
			if _, dup := seen[ruleDedupeKey(r)]; dup {
				// Collapsed into the winning source's rule: counted here so the overlap is
				// visible in the generation's provenance rather than only in a rule count
				// that looks low.
				ref.Deduped++
				continue
			}
			seen[ruleDedupeKey(r)] = struct{}{}
			rules = append(rules, r)
		}
		sources = append(sources, ref)
	}
	return rules, sources, nil
}

// policyScope resolves a stored policy's client_ids through the resolver's bindings into the
// tags its rules compile to. An id no binding declares is an error naming the policy and the
// id: the alternative — dropping the unknown part of a scope — would widen the policy to
// every client, which is worse than refusing to publish.
func (c *Compiler) policyScope(p storage.PolicyRow) ([]string, error) {
	if strings.TrimSpace(p.ClientIDs) == "" {
		return nil, nil
	}
	var ids []string
	for _, id := range strings.Split(p.ClientIDs, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	tags, err := c.clients.TagsForIDs(ids)
	if err != nil {
		return nil, fmt.Errorf("ingest: policy %q: client_ids: %w", p.ID, err)
	}
	return tags, nil
}

// policyNetworks splits a stored policy's network scope into its prefixes, validating the
// spelling through the same canonicaliser the compiler runs: a row whose scope does not
// parse refuses the publish (naming the policy), because a dropped prefix would widen the
// policy to every source, which is the worse failure.
func policyNetworks(p storage.PolicyRow) ([]string, error) {
	if strings.TrimSpace(p.Networks) == "" {
		return nil, nil
	}
	var nets []string
	for _, n := range strings.Split(p.Networks, ",") {
		if n = strings.TrimSpace(n); n != "" {
			nets = append(nets, n)
		}
	}
	canonical, err := policy.CanonicalNetworks(nets, "networks")
	if err != nil {
		return nil, fmt.Errorf("ingest: policy %q: networks: %w", p.ID, err)
	}
	return canonical, nil
}

// ruleID derives a rule's identifier from its own canonical encoding, using policy's encoder
// so there is one definition of a rule's bytes. It is stable across processes, machines and
// compiles; two identical rules always share an ID, and two different rules never do.
//
// The id is PROVENANCE-BEARING, not a content address (D65): the digest covers the rule
// including its winning FeedID, so a name that moves from one feed to another keeps its pattern
// and action and still changes its id. Anything diffing two generations for content must
// compare (pattern, match, action) rather than the id.
//
// A per-source SEQUENCE was the original criterion 11 wording and is deliberately not used
// (D64): a sequence is order-dependent by construction, so it would fail the reverse-order
// determinism this compiler exists to guarantee. What the criterion wanted — a globally unique,
// source-scoped, stable ID — a content digest gives without a counter. Do not "fix" this back
// to a counter; the requirement that asked for one has been withdrawn.
func ruleID(rule policy.Rule) (string, error) {
	id, err := policy.RuleID(rule)
	if err != nil {
		return "", fmt.Errorf("ingest: derive rule id: %w", err)
	}
	return id, nil
}

func matchType(m string) (policy.MatchType, bool) {
	switch m {
	case "exact":
		return policy.MatchExact, true
	case "subdomains":
		return policy.MatchSubdomains, true
	}
	return 0, false
}
