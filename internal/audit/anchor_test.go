package audit

import (
	"testing"
	"time"
)

// anchorsFor builds the anchor chain a prune of the first cut entries would leave: one anchor
// per pass, each committing to the one before it.
func anchorsFor(entries []Entry, cut int) []Anchor {
	var out []Anchor
	prev := ""
	for i := 0; i < cut; i += 2 {
		end := i + 2
		if end > cut {
			end = cut
		}
		a := Anchor{
			Seq:      entries[end-1].Seq,
			Hash:     entries[end-1].Hash,
			Cutoff:   entries[end-1].At.Add(time.Minute),
			PrunedAt: entries[end-1].At.Add(2 * time.Minute),
			Rows:     end - i,
		}
		var prevHash Hash
		if prev != "" {
			p := Hash(prev)
			a.PrevAnchor = &p
			prevHash = p
		}
		a.AnchorHash = ComputeAnchorHash(prevHash, a)
		prev = a.AnchorHash.String()
		out = append(out, a)
	}
	return out
}

// TestAnchoredChainVerifiesFromTheAnchor is the happy path: the surviving entries continue
// from the newest anchor, and the answer says so rather than claiming genesis.
func TestAnchoredChainVerifiesFromTheAnchor(t *testing.T) {
	entries := chain(6)
	anchors := anchorsFor(entries, 4)
	retained := entries[4:]
	start, broken, intact := VerifyChainFrom(retained, anchors)
	if !intact {
		t.Fatalf("anchored chain reported broken at %q", broken)
	}
	if start.Kind != "anchor" {
		t.Fatalf("start kind = %q, want anchor", start.Kind)
	}
	if start.Seq != anchors[len(anchors)-1].Seq || start.Hash != anchors[len(anchors)-1].Hash.String() {
		t.Fatalf("start = %+v, want the newest anchor's seq and entry hash", start)
	}
	if start.Anchors != len(anchors) {
		t.Fatalf("start.Anchors = %d, want %d", start.Anchors, len(anchors))
	}
}

// TestChainWithNoAnchorMustStartAtGenesis is the truncation case: rows removed without an
// anchor leave a first entry naming a hash nothing carries, and that is reported at the entry.
func TestChainWithNoAnchorMustStartAtGenesis(t *testing.T) {
	entries := chain(6)
	_, broken, intact := VerifyChainFrom(entries[4:], nil)
	if intact {
		t.Fatal("a chain whose prefix is missing verified without an anchor")
	}
	if broken != entries[4].ID {
		t.Fatalf("broken at %q, want %q", broken, entries[4].ID)
	}
}

// TestAnchorThatDisagreesWithTheFirstEntryIsABreak covers an anchor that exists but names a
// different row: the chain must not verify just because an anchor is present.
func TestAnchorThatDisagreesWithTheFirstEntryIsABreak(t *testing.T) {
	entries := chain(6)
	anchors := anchorsFor(entries, 4)
	// A chain that lost a different prefix: the anchor's entry hash is another row's.
	anchors[len(anchors)-1].Hash = entries[1].Hash
	anchors[len(anchors)-1].AnchorHash = ComputeAnchorHash(*anchors[len(anchors)-1].PrevAnchor, anchors[len(anchors)-1])
	_, broken, intact := VerifyChainFrom(entries[4:], anchors)
	if intact {
		t.Fatal("an anchor naming a different row verified")
	}
	if broken != entries[4].ID {
		t.Fatalf("broken at %q, want the first retained entry %q", broken, entries[4].ID)
	}
}

// TestEditedAnchorBreaksAtItsOwnSeq is the anchor chain's tamper-evidence: an edited anchor is
// reported at that anchor, in the anchor chain's own numbering.
func TestEditedAnchorBreaksAtItsOwnSeq(t *testing.T) {
	entries := chain(6)
	anchors := anchorsFor(entries, 4)
	anchors[0].Rows = 99 // no digest recomputed: this is the edit the chain must catch
	_, broken, intact := VerifyChainFrom(entries[4:], anchors)
	if intact {
		t.Fatal("an edited anchor verified")
	}
	if broken != "anchor:"+itoa(anchors[0].Seq) {
		t.Fatalf("broken at %q, want anchor:%d", broken, anchors[0].Seq)
	}
}

// TestDeletingTheNewestAnchorIsDetected is rollback: removing the newest anchor makes the one
// before it the start, and the first retained entry then names a hash no surviving anchor
// carries.
func TestDeletingTheNewestAnchorIsDetected(t *testing.T) {
	entries := chain(6)
	anchors := anchorsFor(entries, 4)
	rolled := anchors[:len(anchors)-1]
	_, broken, intact := VerifyChainFrom(entries[4:], rolled)
	if intact {
		t.Fatal("a chain verified against an anchor that was rolled back")
	}
	if broken != entries[4].ID {
		t.Fatalf("broken at %q, want the first retained entry %q", broken, entries[4].ID)
	}
}

// TestRetainedEntryAtOrBelowTheAnchorIsABreak catches the two records disagreeing about what
// was removed, even when the entry hashes agree with each other.
func TestRetainedEntryAtOrBelowTheAnchorIsABreak(t *testing.T) {
	entries := chain(6)
	anchors := anchorsFor(entries, 4)
	_, broken, intact := VerifyChainFrom(entries[3:], anchors)
	if intact {
		t.Fatal("an entry at the anchor's own seq verified")
	}
	if broken != entries[3].ID {
		t.Fatalf("broken at %q, want %q", broken, entries[3].ID)
	}
}

// TestEmptyChainAfterAPruneVerifies says the honest thing about a log whose every row was
// pruned: there are no links left to check, so the answer is intact, and the start names the
// anchor so a reader is not told the log began empty.
func TestEmptyChainAfterAPruneVerifies(t *testing.T) {
	entries := chain(4)
	anchors := anchorsFor(entries, 4)
	start, broken, intact := VerifyChainFrom(nil, anchors)
	if !intact {
		t.Fatalf("empty pruned chain reported broken at %q", broken)
	}
	if start.Kind != "anchor" || start.Seq != anchors[len(anchors)-1].Seq {
		t.Fatalf("start = %+v, want the newest anchor", start)
	}
}

// TestEmptyChainWithNoAnchorIsIndistinguishableFromGenesis is the boundary of the anchor's
// protection, stated where it can be read rather than only in the runbook: a log that was fully
// pruned and then had its anchors deleted is an empty table with nothing in it, and an empty
// table verifies as a log that has never been used. No verifier reading only the tables can tell
// the two apart, and a fresh log must verify, so this is inherent - the anchor protects a chain
// that still has surviving rows.
func TestEmptyChainWithNoAnchorIsIndistinguishableFromGenesis(t *testing.T) {
	start, broken, intact := VerifyChainFrom(nil, nil)
	if !intact {
		t.Fatalf("an empty chain reported broken at %q; a fresh log must verify", broken)
	}
	if start.Kind != "genesis" || start.Seq != 0 || start.Anchors != 0 {
		t.Fatalf("start = %+v, want a bare genesis start", start)
	}
}

// TestRewrittenPrevAnchorIsCaughtByTheLinkNotTheDigest pins the division of labour the Anchor
// doc comment describes: AnchorHash covers the predecessor through the prev argument, not
// through the PrevAnchor field, so changing the field alone leaves the digest unchanged and the
// link check is what reports it. If this test ever needs the digest to change, the comment and
// every anchor already written in a store are both wrong.
func TestRewrittenPrevAnchorIsCaughtByTheLinkNotTheDigest(t *testing.T) {
	entries := chain(6)
	anchors := anchorsFor(entries, 4)
	if len(anchors) < 2 {
		t.Fatalf("fixture built %d anchors, want at least two", len(anchors))
	}

	// The digest does not read the field: same prev, different stored PrevAnchor, same hash.
	second := anchors[1]
	before := ComputeAnchorHash(*second.PrevAnchor, second)
	rewritten := second
	other := Hash("00000000000000000000000000000000000000000000000000000000000000ff")
	rewritten.PrevAnchor = &other
	if after := ComputeAnchorHash(*second.PrevAnchor, rewritten); after != before {
		t.Fatalf("ComputeAnchorHash moved when PrevAnchor did (%s -> %s): the comment says it does not", before, after)
	}

	// Stored as rewritten, with the digest left alone, the anchor chain reports the break at
	// that anchor's own sequence.
	anchors[1] = rewritten
	brokenSeq, ok := VerifyAnchors(anchors)
	if ok {
		t.Fatal("an anchor whose PrevAnchor was rewritten verified")
	}
	if brokenSeq != second.Seq {
		t.Fatalf("broken at anchor:%d, want anchor:%d", brokenSeq, second.Seq)
	}
}

// itoa keeps the assertions readable without pulling strconv into every line.
func itoa(i int64) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
