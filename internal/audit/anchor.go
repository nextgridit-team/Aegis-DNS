package audit

import (
	"crypto/sha256"
	"strconv"
	"time"
)

// The chain's head is the part a retention policy can remove. The entry sequence is the
// chain's only order, so a prune can only ever take a prefix of it, and the first row that
// survives names a predecessor that is no longer there. An Anchor is the durable record of
// that predecessor: the last pruned seq, that row's hash, the cutoff the prune applied and
// when it ran.
//
// Anchors are themselves a chain, in the same arithmetic as the entries. Each one commits to
// the anchor before it, so an anchor is edited only by rewriting every anchor that follows
// it, and the newest anchor is checked against the first retained entry. That is what makes
// the anchor a record rather than a note: deleting the newest anchor makes the previous one
// the start, and the first retained entry then names a hash no surviving anchor carries.
//
// What an anchor does not do: it is not a signature. An attacker who can rewrite the whole
// database can recompute the entry chain and the anchor chain together, exactly as they can
// recompute an unpruned entry chain - this is a tamper-evident log, not an unforgeable one.
// Nor does it cover the chain's tail: deleting the newest entries leaves a chain that ends
// earlier and still verifies, because nothing after the last row commits to it. Both limits
// are properties of a hash chain and are stated rather than papered over.
type Anchor struct {
	// Seq is the last pruned entry's seq, and the anchor's own identity: one prune pass
	// writes at most one anchor, for the prefix it removed.
	Seq int64 `json:"seq"`
	// Hash is that entry's chain hash. The first retained entry must name it as its
	// predecessor.
	Hash Hash `json:"hash"`
	// Cutoff is the instant the prune applied: rows with an earlier timestamp were removed.
	Cutoff time.Time `json:"cutoff"`
	// PrunedAt is when the pass ran, in UTC.
	PrunedAt time.Time `json:"pruned_at"`
	// Rows is how many entries this pass removed, so the anchor also accounts for the gap
	// between the last surviving seq and the one before it.
	Rows int `json:"rows"`
	// PrevAnchor is the anchor_hash of the anchor written by the previous pass, nil for the
	// first one.
	PrevAnchor *Hash `json:"prev_anchor,omitempty"`
	// AnchorHash commits to every field above except PrevAnchor itself, and to the hash of
	// the anchor before this one as the caller passes it in. See ComputeAnchorHash for why
	// the predecessor is bound through that argument rather than through the field.
	AnchorHash Hash `json:"anchor_hash"`
}

// anchorBytes is the exact byte sequence an anchor digest covers. Same construction as
// chainBytes and for the same reason: fixed order, a separator that cannot occur in a hex
// digest, no map iteration.
//
// The first part is prev, the predecessor anchor hash the caller supplies - not a.PrevAnchor
// read back off the struct. The two are the same value on a well-formed anchor: VerifyAnchors
// derives prev from the stored PrevAnchor of the anchor before, so a rewritten PrevAnchor
// fails the link check at its own sequence even though its bytes never entered this digest.
// Binding the field as well would buy no protection the link check does not already give, and
// it would change the digest of every anchor already written, so a store upgraded across the
// change would fail at anchor:1 with nothing having been tampered with.
func anchorBytes(prev Hash, a Anchor) []byte {
	parts := []string{
		prev.String(),
		strconv.FormatInt(a.Seq, 10),
		a.Hash.String(),
		a.Cutoff.UTC().Format(time.RFC3339Nano),
		a.PrunedAt.UTC().Format(time.RFC3339Nano),
		strconv.Itoa(a.Rows),
	}
	buf := make([]byte, 0, 256)
	for _, p := range parts {
		buf = append(buf, p...)
		buf = append(buf, 0x1f)
	}
	return buf
}

// ComputeAnchorHash returns the digest of an anchor given its predecessor's anchor hash. The
// first anchor uses the empty hash.
func ComputeAnchorHash(prev Hash, a Anchor) Hash {
	sum := sha256.Sum256(anchorBytes(prev, a))
	return HashFromDigest(sum)
}

// VerifyAnchors recomputes every anchor link, oldest first. It returns the seq of the first
// anchor whose stored digest does not match the recomputation, or whose PrevAnchor does not
// equal its predecessor's anchor hash.
func VerifyAnchors(anchors []Anchor) (brokenSeq int64, intact bool) {
	var prev Hash
	for _, a := range anchors {
		var wantPrev Hash
		if a.PrevAnchor != nil {
			wantPrev = *a.PrevAnchor
		}
		if wantPrev != prev {
			return a.Seq, false
		}
		if ComputeAnchorHash(prev, a) != a.AnchorHash {
			return a.Seq, false
		}
		prev = a.AnchorHash
	}
	return 0, true
}

// ChainStart names where the verified range begins. A caller that reads "intact" without
// reading this cannot tell a chain that starts at genesis from one that starts at a prune,
// and those are different claims: the second says nothing about the rows the anchor removed.
type ChainStart struct {
	// Kind is "genesis" for a chain that begins at seq 1 with no predecessor, "anchor" for
	// one that begins after a prune, or "range" for a bounded check that makes no claim
	// about the chain's head.
	Kind string `json:"kind"`
	// Seq, Hash, PrunedAt and Rows are the newest anchor the range was verified against;
	// absent for a genesis or range start.
	Seq      int64  `json:"seq,omitempty"`
	Hash     string `json:"hash,omitempty"`
	PrunedAt string `json:"pruned_at,omitempty"`
	Rows     int    `json:"rows,omitempty"`
	// Anchors is how many anchor links verified, so a reader can see the anchor chain is
	// more than the one row the start came from.
	Anchors int `json:"anchors"`
}

// VerifyChainFromEntries checks the links between entries only, beginning from the
// predecessor the caller supplies. It is what a bounded range can claim: the rows read agree
// with each other, and the link into the row before the range is taken as given because that
// row was not read. Use VerifyChainFrom for a check that starts at genesis or at an anchor.
func VerifyChainFromEntries(from Hash, entries []Entry) (broken string, intact bool) {
	return verifyChain(from, entries)
}

// VerifyChainFrom verifies a chain that may have been pruned. entries must be in seq order
// and must start at the first retained row; anchors must be in seq order.
//
// With no anchors the chain must begin at genesis: a first entry that names a predecessor
// fails at its own id, which is the report for rows deleted without an anchor. With anchors,
// the anchor chain is verified first, then the first retained entry must name the newest
// anchor's hash. Both failures are reported at a locatable place - an entry id, or
// "anchor:<seq>" for a broken anchor link.
func VerifyChainFrom(entries []Entry, anchors []Anchor) (ChainStart, string, bool) {
	if len(anchors) == 0 {
		broken, intact := VerifyChain(entries)
		return ChainStart{Kind: "genesis"}, broken, intact
	}
	if brokenSeq, ok := VerifyAnchors(anchors); !ok {
		return ChainStart{Kind: "anchor", Seq: brokenSeq}, "anchor:" + strconv.FormatInt(brokenSeq, 10), false
	}
	newest := anchors[len(anchors)-1]
	start := ChainStart{
		Kind:     "anchor",
		Seq:      newest.Seq,
		Hash:     newest.Hash.String(),
		PrunedAt: newest.PrunedAt.UTC().Format(time.RFC3339),
		Rows:     newest.Rows,
		Anchors:  len(anchors),
	}
	if len(entries) == 0 {
		return start, "", true
	}
	// An anchor claims to cover everything up to its seq. A retained entry at or below that
	// seq means the two records disagree about what was removed, which is a break even when
	// the entry hashes are internally consistent.
	if entries[0].Seq <= newest.Seq {
		return start, entries[0].ID, false
	}
	if entries[0].PrevHash == nil || *entries[0].PrevHash != newest.Hash {
		return start, entries[0].ID, false
	}
	broken, intact := verifyChain(newest.Hash, entries)
	return start, broken, intact
}
