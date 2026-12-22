package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// ErrNoGeneration reports that a revert named a generation the snapshot directory does not
// hold. It is separate from every other revert failure so a caller can answer "that history
// does not exist" instead of turning a store or decode failure into a missing generation.
var ErrNoGeneration = errors.New("ingest: no such generation")

// RevertBlockedError reports a revert the compiler refused because active stored sources still
// compile rules the target generation does not carry. A policy is one such source; a feed's
// stored entries are another, and an uncorrected feed re-asserts them on its own schedule. The
// next ordinary publish would build exactly those rules, so accepting the revert would let that
// publish silently undo it. It names every blocking source and the rules it would restore.
type RevertBlockedError struct {
	Generation uint64
	Sources    []PolicyBlock
}

// BlockerKind separates the two things that can hold a rule: a policy an operator authored, or
// a feed's stored entries.
type BlockerKind string

const (
	BlockerPolicy BlockerKind = "policy"
	BlockerFeed   BlockerKind = "feed"
)

// PolicyBlock names one blocking source whose rules the target generation lacks. Kind says
// which remedy applies; ID is the policy id or the feed id as text.
type PolicyBlock struct {
	Kind  BlockerKind          `json:"kind"`
	ID    string               `json:"id"`
	Name  string               `json:"name"`
	Rules []policy.BlockedRule `json:"rules"`
}

// Error names the blocking sources by kind and id, which are the stable handles a caller acts on.
func (e *RevertBlockedError) Error() string {
	refs := make([]string, 0, len(e.Sources))
	for _, b := range e.Sources {
		refs = append(refs, string(b.Kind)+" "+b.ID)
	}
	return fmt.Sprintf("ingest: revert to generation %d refused: %d active %s would re-apply rules "+
		"the generation does not carry: %s", e.Generation, len(e.Sources),
		plural(len(e.Sources), "source"), strings.Join(refs, ", "))
}

// MonitorDrop records one monitor policy whose rules a stored generation carried and a
// revert did not restore. Generations published while monitor policies still compiled
// carry their rules, and restoring such a generation verbatim would put monitor rules back
// on the wire, so the revert drops them and reports the drop here rather than failing
// quietly or restoring them.
type MonitorDrop struct {
	PolicyID   string `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	Rules      int    `json:"rules"`
}

// dropMonitorRules removes the rules a stored set carries for policies that are monitor
// mode now. The compile-side skip in ruleGroups keeps monitor rules out of every new
// generation, but a snapshot written before that skip existed still carries them, and
// RevertRuleset republishes stored rules verbatim: restoring one of those sets would
// replay monitor rules onto the wire — the exact exclusion this tree enforces, undone by
// the recovery gesture meant to escape a bad generation. The mode is read at revert time,
// not from the snapshot, because the question is what is monitor now: that is what the
// next publish will decline to carry.
//
// Rules name their owner through PolicyID, so the filter needs no second copy of the
// ownership mapping — a rule dropped here is a rule whose policy is monitor mode at this
// moment, decided the same way ruleGroups decides it.
func (c *Compiler) dropMonitorRules(ctx context.Context, rules []policy.Rule) ([]policy.Rule, []MonitorDrop, error) {
	policies, err := c.store.ActivePolicies(ctx)
	if err != nil {
		return nil, nil, err
	}
	monitor := make(map[string]string, len(policies))
	for _, p := range policies {
		if p.Mode == policy.ModeMonitor.String() {
			monitor[p.ID] = p.Name
		}
	}
	if len(monitor) == 0 {
		return rules, nil, nil
	}
	kept := make([]policy.Rule, 0, len(rules))
	counts := make(map[string]int, len(monitor))
	for _, r := range rules {
		if _, owned := monitor[r.PolicyID]; owned {
			counts[r.PolicyID]++
			continue
		}
		kept = append(kept, r)
	}
	if len(counts) == 0 {
		return rules, nil, nil
	}
	drops := make([]MonitorDrop, 0, len(counts))
	for id, n := range counts {
		drops = append(drops, MonitorDrop{PolicyID: id, PolicyName: monitor[id], Rules: n})
	}
	sort.Slice(drops, func(i, j int) bool { return drops[i].PolicyID < drops[j].PolicyID })
	return kept, drops, nil
}

// RevertRuleset restores a whole compiled rule set to a prior generation.
//
// It does not rewrite history and it does not copy the old file over the live one: it reads
// the requested generation, recompiles its rules into a NEW generation (so the data plane's
// loader accepts it and the generation stays monotonic) and publishes that. The result is a
// forward commit whose content equals the old generation — which is what makes a revert
// observable as an ordinary publication, and what lets an operator revert the revert.
//
// One exception to "content equals": rules owned by policies that are monitor mode now are
// dropped, because a stored generation can predate the monitor exclusion and restoring it
// verbatim would re-apply monitor rules the next publish would refuse to carry.
func (c *Compiler) RevertRuleset(ctx context.Context, generation uint64) (CompileResult, error) {
	unlock, err := c.lock()
	if err != nil {
		return CompileResult{}, err
	}
	defer unlock()

	if generation == 0 {
		return CompileResult{}, errors.New("ingest: revert to generation 0: there is no such generation")
	}
	path := filepath.Join(c.dir, fmt.Sprintf("snapshot-%020d.json", generation))
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return CompileResult{}, fmt.Errorf("ingest: revert to generation %d: %w", generation, ErrNoGeneration)
		}
		return CompileResult{}, fmt.Errorf("ingest: read generation %d: %w", generation, err)
	}
	var file policy.SnapshotFile
	if err := json.Unmarshal(body, &file); err != nil {
		return CompileResult{}, fmt.Errorf("ingest: decode generation %d: %w", generation, err)
	}

	// A stored generation can carry rules for policies that are monitor mode now: every
	// generation published while monitor policies still compiled does. Republishing those
	// verbatim would put monitor rules back on the wire, so they are dropped here — before
	// the guard and the compile, so both see the set the revert would actually publish.
	// The guard is over the filtered set for the same reason it exists at all: the revert
	// must last past the next publish, and monitor policies contribute nothing to one.
	rules, monitorDropped, err := c.dropMonitorRules(ctx, file.Set.Rules)
	if err != nil {
		return CompileResult{}, err
	}

	_, liveGen, err := c.live(ctx)
	if err != nil {
		return CompileResult{}, err
	}
	if liveGen == 0 {
		liveGen = generation
	}

	// A revert rewinds the data plane, not the policy store. Before publishing, ask what the
	// next ordinary publish would compile from the policies that are active now and refuse if
	// it would carry a rule this generation does not: that publish would re-apply exactly the
	// rules the rollback removes, so the revert would last only until somebody published.
	blocking, err := c.contradictingSources(ctx, rules)
	if err != nil {
		return CompileResult{}, err
	}
	if len(blocking) > 0 {
		return CompileResult{}, &RevertBlockedError{Generation: generation, Sources: blocking}
	}

	next := liveGen + 1
	set, err := policy.Compile(policy.CompileSpec{
		Generation: next,
		Compiler:   c.compiler,
		CompiledAt: c.now(),
		Rules:      rules,
		Tags:       c.tags,
	})
	if err != nil {
		return CompileResult{}, fmt.Errorf("ingest: compile revert: %w", err)
	}

	written, err := c.write(ctx, set, nil)
	if err != nil {
		return CompileResult{}, err
	}
	return CompileResult{
		Generation:     written,
		Rules:          len(set.Rules),
		ContentHash:    set.ContentHash,
		Sources:        nil,
		Refused:        "",
		Unchanged:      false,
		MonitorDropped: monitorDropped,
	}, nil
}

// GenerationInfo describes one published generation without loading it into an engine.
type GenerationInfo struct {
	Generation  uint64      `json:"generation"`
	Rules       int         `json:"rules"`
	ContentHash policy.Hash `json:"content_hash,omitempty"`
	WrittenAt   string      `json:"written_at,omitempty"`
	Compiler    string      `json:"compiler,omitempty"`
}

// Generation reads one generation's envelope. It is how the publish status surface reports
// what is actually on disk rather than what a process remembers writing.
func (c *Compiler) Generation(ctx context.Context, generation uint64) (GenerationInfo, error) {
	path := filepath.Join(c.dir, fmt.Sprintf("snapshot-%020d.json", generation))
	body, err := os.ReadFile(path)
	if err != nil {
		return GenerationInfo{}, err
	}
	var file policy.SnapshotFile
	if err := json.Unmarshal(body, &file); err != nil {
		return GenerationInfo{}, err
	}
	return GenerationInfo{
		Generation:  file.Set.Generation,
		Rules:       len(file.Set.Rules),
		ContentHash: file.Set.ContentHash,
		WrittenAt:   file.WrittenAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		Compiler:    file.Compiler,
	}, nil
}

// RulesAt returns the rules a published generation carries, as stored: no monitor
// filtering, no compile-side exclusion. It is the generation's own record. A dry run that
// must match what a revert would publish reads RevertRulesAt instead.
func (c *Compiler) RulesAt(ctx context.Context, generation uint64) ([]policy.Rule, error) {
	path := filepath.Join(c.dir, fmt.Sprintf("snapshot-%020d.json", generation))
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file policy.SnapshotFile
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, err
	}
	return file.Set.Rules, nil
}

// RevertRulesAt returns the rules a revert to generation would publish now: the stored
// rules minus those owned by policies that are monitor mode at read time. RevertRuleset
// applies the same filter, so the dry-run diff and the published generation cannot disagree
// about monitor rules. Not-found and decode failures are RulesAt's own errors, so callers
// keep their existing mappings.
func (c *Compiler) RevertRulesAt(ctx context.Context, generation uint64) ([]policy.Rule, error) {
	rules, err := c.RulesAt(ctx, generation)
	if err != nil {
		return nil, err
	}
	kept, _, err := c.dropMonitorRules(ctx, rules)
	if err != nil {
		return nil, err
	}
	return kept, nil
}

// LatestGeneration reports the highest generation present in the snapshot directory that can
// still be read.
//
// The newest file is not automatically the live generation: a publisher that is interrupted
// between create and write leaves a truncated candidate, and the resolver refuses it while
// continuing to serve the generation before it. Reporting the refused candidate - or worse,
// failing with its decode error - would take the status endpoint down at the moment an
// operator needs it to say what is still being enforced. So a candidate that does not decode
// is skipped and the newest readable one is reported; the caller still gets the decode error
// of the newest candidate when nothing in the directory decodes.
func (c *Compiler) LatestGeneration(ctx context.Context) (GenerationInfo, error) {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return GenerationInfo{}, nil
		}
		return GenerationInfo{}, fmt.Errorf("ingest: read snapshot dir: %w", err)
	}
	gens := make([]uint64, 0, len(entries))
	for _, e := range entries {
		m := snapshotName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil {
			continue
		}
		gens = append(gens, n)
	}
	if len(gens) == 0 {
		return GenerationInfo{}, nil
	}
	sort.Slice(gens, func(i, j int) bool { return gens[i] > gens[j] })

	var newestErr error
	for _, gen := range gens {
		info, err := c.Generation(ctx, gen)
		if err == nil {
			return info, nil
		}
		if newestErr == nil {
			newestErr = err
		}
	}
	return GenerationInfo{}, newestErr
}

// SnapshotDir reports the directory this compiler publishes into, so the API can render it
// without a second configuration path.
func (c *Compiler) SnapshotDir() string { return c.dir }

// contradictingSources returns the active stored sources whose contribution a later publish
// would re-apply and the target generation does not carry. A source is a policy or a feed,
// because a feed's stored entries are what the next publish compiles just as much as a policy's
// rules are.
//
// The judgement is over the rule set a publish would compile, not over each stored row. Those
// differ: the compile keeps one rule per (pattern, match) — the first source in ruleGroups
// order wins — so a policy whose rule is shadowed by an earlier source contributes nothing to
// the next generation. Judging that row on its own would refuse a rollback a publish cannot
// undo, and the hint would tell an operator to delete a policy that cannot affect the outcome.
// A source is therefore named only when at least one rule it contributes survives the compile
// and is absent from the target; if nothing it contributes survives, the refusal has no reason
// to name it.
//
// Two rules are the same rule only when every field that changes their behaviour agrees — scope,
// priority and time window included — because a publish that applies the same pattern with a
// different scope is a different rule and would undo the revert too.
func (c *Compiler) contradictingSources(ctx context.Context, target []policy.Rule) ([]PolicyBlock, error) {
	groups, err := c.ruleGroups(ctx)
	if err != nil {
		return nil, err
	}
	// Exactly what the next ordinary publish would write.
	compiled, _, err := c.buildRules(ctx, groups)
	if err != nil {
		return nil, err
	}
	carried := make(map[string]struct{}, len(target))
	for _, r := range target {
		carried[ruleContentKey(r)] = struct{}{}
	}
	survives := make(map[string]struct{}, len(compiled))
	for _, r := range compiled {
		survives[ruleContentKey(r)] = struct{}{}
	}

	var blocks []PolicyBlock
	for i := range groups {
		g := &groups[i]
		// A source that carries the same (pattern, match) twice in its own document still
		// restores one compiled rule for that pair.
		seen := make(map[string]bool, len(g.rules))
		var rules []policy.BlockedRule
		for _, r := range g.rules {
			dedupe := ruleDedupeKey(r)
			if seen[dedupe] {
				continue
			}
			seen[dedupe] = true
			key := ruleContentKey(r)
			// The compile dropped this source's rule in favour of an earlier source's: it
			// contributes nothing to the next generation, so it cannot undo the rollback.
			if _, kept := survives[key]; !kept {
				continue
			}
			if _, ok := carried[key]; ok {
				continue
			}
			rules = append(rules, blockedRule(r))
		}
		if len(rules) == 0 {
			continue
		}
		blocks = append(blocks, PolicyBlock{
			Kind: blockKind(g), ID: blockID(g), Name: blockName(g),
			Rules: sortedBlockedRules(rules),
		})
	}
	sort.Slice(blocks, func(i, j int) bool {
		if blocks[i].Kind != blocks[j].Kind {
			return blocks[i].Kind < blocks[j].Kind
		}
		return blocks[i].ID < blocks[j].ID
	})
	return blocks, nil
}

func blockKind(g *ruleGroup) BlockerKind {
	if g.feed != nil {
		return BlockerFeed
	}
	return BlockerPolicy
}

func blockID(g *ruleGroup) string {
	if g.feed != nil {
		return strconv.FormatInt(g.feed.ID, 10)
	}
	return g.policyID
}

func blockName(g *ruleGroup) string {
	if g.feed != nil {
		return g.feed.Name
	}
	return g.policyName
}

// blockedRule exposes the fields that made the rule a blocker, not only its content tuple. It is
// policy.BlockedRuleOf so the projection lives with the type it fills.
func blockedRule(r policy.Rule) policy.BlockedRule { return policy.BlockedRuleOf(r) }

// sortedBlockedRules orders a source's restored rules and removes exact duplicates, so a refusal
// body does not depend on document order.
func sortedBlockedRules(rules []policy.BlockedRule) []policy.BlockedRule {
	out := append([]policy.BlockedRule(nil), rules...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Pattern != b.Pattern {
			return a.Pattern < b.Pattern
		}
		if a.Match != b.Match {
			return a.Match < b.Match
		}
		if a.Action != b.Action {
			return a.Action < b.Action
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if ca, cb := strings.Join(a.Clients, ","), strings.Join(b.Clients, ","); ca != cb {
			return ca < cb
		}
		return a.Priority < b.Priority
	})
	deduped := out[:0]
	for i, r := range out {
		if i > 0 && sameBlockedRule(r, out[i-1]) {
			continue
		}
		deduped = append(deduped, r)
	}
	return deduped
}

// sameBlockedRule reports whether two reported rules are the same rule. It compares the same
// encoding the refusal compared the stored rules by, so a field that made a rule a blocker is
// also a field that keeps two printed rules apart.
func sameBlockedRule(a, b policy.BlockedRule) bool {
	return a.BehaviourKey() == b.BehaviourKey()
}

// ruleContentKey is the identity a revert compares a rule by. It is policy.RuleBehaviourKey,
// and a refusal prints the fields that key is built from: the comparison and the report are one
// list, so a field cannot decide a refusal and then be missing from the rule it prints.
func ruleContentKey(r policy.Rule) string { return policy.RuleBehaviourKey(r) }
