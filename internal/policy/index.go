package policy

import (
	"strings"
	"time"
)

// matchIndex is the immutable lookup structure attached to a compiled set by
// Compile. A query touches only the buckets on its own suffix chain, so the cost
// of a decision is (label depth × rules attached to those suffixes), never the
// total rule count.
//
// The index is built once, at load time, from the already-sorted rule slice, and
// never mutated afterwards: every field is read-only after buildIndex returns,
// which is what lets readers share a *matchIndex across goroutines with no lock
// (accumulate-then-publish, the same discipline as the snapshot swap itself).
//
// Because the rules are in total order when they are indexed, every bucket slice
// is itself in total order. That is what lets collect merge a handful of ordered
// runs instead of sorting, so Evaluate contains no sort.
type matchIndex struct {
	// buckets is keyed by the match key of a pattern: the pattern itself for
	// MatchExact and MatchSubdomains, and the pattern without its "*." prefix for
	// MatchWildcard ("*.example.com" is keyed "example.com").
	buckets map[string]*bucket
	// rules is the ordered rule slice the bucket indexes point into. It is shared
	// with CompiledSet.Rules and never modified here.
	rules []Rule
}

// bucket holds the rule indexes registered under one match key, split by match
// type so the lookup path does not re-test MatchType per candidate.
type bucket struct {
	exact []int // MatchExact: applies only when the key equals the query name
	sub   []int // MatchSubdomains: applies at the key and beneath it
	wild  []int // MatchWildcard: applies only strictly beneath the key
}

// buildIndex indexes the rules keep selects, by match key. It does not validate or
// reorder: Compile has already done both, so every index points into one ordered,
// validated slice and each bucket slice is in total order.
//
// One rules slice is shared by the unscoped index and every per-tag index; only the
// registered indices differ, so a per-tag index costs buckets and nothing else.
// keep is applied once, here, at build time — never per query.
func buildIndex(rules []Rule, keep func(*Rule) bool) *matchIndex {
	ix := &matchIndex{
		buckets: make(map[string]*bucket, len(rules)),
		rules:   rules,
	}
	for i := range rules {
		r := &rules[i]
		if keep != nil && !keep(r) {
			continue
		}
		key := r.Pattern
		switch r.Match {
		case MatchWildcard:
			key = strings.TrimPrefix(key, "*.")
		case MatchExact, MatchSubdomains:
			// key is the pattern
		default:
			// Compile rejects unknown match types; an unvalidated hand-built slice
			// still must not index garbage.
			continue
		}
		b := ix.buckets[key]
		if b == nil {
			b = &bucket{}
			ix.buckets[key] = b
		}
		switch r.Match {
		case MatchExact:
			b.exact = append(b.exact, i)
		case MatchSubdomains:
			b.sub = append(b.sub, i)
		case MatchWildcard:
			b.wild = append(b.wild, i)
		}
	}
	return ix
}

// collect appends every candidate for qname at now to dst, in the evaluation total
// order, and reports how many rule entries it examined.
//
// It walks the query name's suffix chain ("a.b.c" consults "a.b.c", "b.c", "c"),
// gathering up to three ordered runs per key — exact, subdomain and wildcard — and
// merging them. Because every run is already in total order, the merge is the
// ordering step: there is no sort here, and nothing is proportional to
// len(ix.rules).
//
// The merge advances each run's own head instead of keeping a parallel cursor
// array, so no part of this function carries a fixed bound on the number of runs.
// A DNS name may legally hold 127 labels and the chain length comes from the
// client's query, so a fixed-size array sized by that length would be a panic on
// attacker-chosen input rather than a defensive limit.
//
// The examined count is a deterministic measure of work for the scaling tests:
// no clock, no allocation accounting. Production callers ignore it.
func (ix *matchIndex) collect(qname string, now time.Time, dst []Rule) ([]Rule, int) {
	if qname == "" {
		return dst, 0
	}

	// runBuf is a stack fast path, not a bound: append grows it if a deep chain
	// produces more runs than it can hold.
	var runBuf [32][]int
	runs := runBuf[:0]
	first := true
	for s := qname; s != ""; {
		if b := ix.buckets[s]; b != nil {
			if first && len(b.exact) > 0 {
				// Exact rules apply only at the name itself.
				runs = append(runs, b.exact)
			}
			if len(b.sub) > 0 {
				// Subdomain rules apply at the key and beneath it.
				runs = append(runs, b.sub)
			}
			if !first && len(b.wild) > 0 {
				// Wildcard rules never match the name they are the apex of.
				runs = append(runs, b.wild)
			}
		}
		dot := strings.IndexByte(s, '.')
		if dot < 0 {
			break
		}
		s = s[dot+1:]
		first = false
	}
	if len(runs) == 0 {
		return dst, 0
	}

	// Merge the runs by advancing each run's own head. No cursor array, so no
	// length to overflow: the run count comes from the query name.
	examined := 0
	for {
		best := -1
		for r := range runs {
			for len(runs[r]) > 0 && !ix.rules[runs[r][0]].activeAt(now) {
				runs[r] = runs[r][1:]
				examined++
			}
			if len(runs[r]) == 0 {
				continue
			}
			if best < 0 {
				best = r
				continue
			}
			if CompareRules(ix.rules[runs[r][0]], ix.rules[runs[best][0]]) < 0 {
				best = r
			}
		}
		if best < 0 {
			break
		}
		dst = append(dst, ix.rules[runs[best][0]])
		runs[best] = runs[best][1:]
		examined++
	}
	return dst, examined
}
