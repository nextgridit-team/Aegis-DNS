// Package audit is the append-only actor log: the record of what an agent did, with the
// identity that did it.
//
// It owns the chain arithmetic and nothing else. Only the service layer writes entries,
// as a side effect of the operation being audited; storage serialises the chain under one
// transaction, and every reader sees the same order because seq is the chain order.
//
// Contract: the contract document, § package audit (v1.0.50). Scope and Route are
// additive fields required by D68(e): an agent's authority is an auditable fact, so
// an entry names the scope it used and the transport route it arrived on, not only the
// action it performed.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// Hash is a SHA-256 digest as 64 lowercase hex characters. It is an alias, not a second
// declaration: one type, one encoder.
type Hash = policy.Hash

// ValueError is an alias of policy.ValueError: same fields, same meaning.
type ValueError = policy.ValueError

// NewHash validates s as a hash, or returns the package's *ValueError.
func NewHash(s string) (Hash, error) {
	h, err := policy.NewHash(s)
	if err != nil {
		return "", &ValueError{Field: "Hash", Value: strconv.Quote(s), Reason: "must be 64 lowercase hex characters"}
	}
	return h, nil
}

// HashFromDigest returns the canonical hex form of a raw digest.
func HashFromDigest(raw [32]byte) Hash { return policy.HashFromDigest(raw) }

// Entry is one immutable audit record.
type Entry struct {
	ID         string    `json:"id"`
	Seq        int64     `json:"seq"`
	At         time.Time `json:"at"`
	ActorID    string    `json:"actor_id"`
	ActorKind  string    `json:"actor_kind"`
	TokenID    string    `json:"token_id,omitempty"`
	RemoteAddr string    `json:"remote_addr,omitempty"`
	Transport  string    `json:"transport"`
	// Scope is the authorization level the call required (read | respond | admin | none).
	// It is recorded even for a denial — especially for a denial.
	Scope string `json:"scope,omitempty"`
	// Route is the transport route the call arrived on, e.g. "POST /api/v1/policies".
	Route      string `json:"route,omitempty"`
	Method     string `json:"method,omitempty"`
	Action     string `json:"action"`
	ObjectType string `json:"object_type"`
	ObjectID   string `json:"object_id"`
	Outcome    string `json:"outcome"` // allowed | denied | failed | pending_approval
	Reason     string `json:"reason,omitempty"`
	Before     []byte `json:"before,omitempty"`
	After      []byte `json:"after,omitempty"`
	PrevHash   *Hash  `json:"prev_hash,omitempty"`
	Hash       Hash   `json:"hash"`
}

// Outcome values. A denial is a first-class outcome: the log is what makes "the agent was
// refused" a fact rather than an inference from an absent success.
const (
	OutcomeAllowed = "allowed"
	OutcomeDenied  = "denied"
	OutcomeFailed  = "failed"
	OutcomePending = "pending_approval"
)

// ChainInput is the exact byte sequence a chain digest covers. The order is fixed, every
// field is length-delimited by a separator that cannot appear in a hex digest or a
// timestamp, and no map iteration is involved — so two runs over the same entries compute
// the same hash on any machine.
func chainBytes(prev Hash, e Entry) []byte {
	parts := []string{
		prev.String(),
		e.ID,
		strconv.FormatInt(e.Seq, 10),
		e.At.UTC().Format(time.RFC3339Nano),
		e.ActorID,
		e.ActorKind,
		e.TokenID,
		e.RemoteAddr,
		e.Transport,
		e.Scope,
		e.Route,
		e.Method,
		e.Action,
		e.ObjectType,
		e.ObjectID,
		e.Outcome,
		e.Reason,
		string(e.Before),
		string(e.After),
	}
	buf := make([]byte, 0, 256)
	for _, p := range parts {
		buf = append(buf, p...)
		buf = append(buf, 0x1f)
	}
	return buf
}

// ComputeHash returns the chain digest of an entry given its predecessor's hash. The
// genesis entry uses the empty hash.
func ComputeHash(prev Hash, e Entry) Hash {
	sum := sha256.Sum256(chainBytes(prev, e))
	return HashFromDigest(sum)
}

// VerifyChain recomputes every link. It returns the id of the first entry whose stored hash
// does not match the recomputation, or whose PrevHash does not equal its predecessor's
// hash; both are a broken chain at the same offset.
func VerifyChain(entries []Entry) (broken string, intact bool) {
	return verifyChain("", entries)
}

// verifyChain is VerifyChain from an arbitrary predecessor: the empty hash for a chain that
// begins at genesis, an anchor's hash for one that begins after a prune.
func verifyChain(start Hash, entries []Entry) (broken string, intact bool) {
	prev := start
	for _, e := range entries {
		var wantPrev Hash
		if e.PrevHash != nil {
			wantPrev = *e.PrevHash
		}
		if wantPrev != prev {
			return e.ID, false
		}
		if ComputeHash(prev, e) != e.Hash {
			return e.ID, false
		}
		prev = e.Hash
	}
	return "", true
}

// Filter narrows an audit query. Time bounds are inclusive-exclusive.
type Filter struct {
	ActorID    string    `json:"actor_id,omitempty"`
	Action     string    `json:"action,omitempty"`
	ObjectType string    `json:"object_type,omitempty"`
	ObjectID   string    `json:"object_id,omitempty"`
	Outcome    string    `json:"outcome,omitempty"`
	From       time.Time `json:"from,omitempty"`
	To         time.Time `json:"to,omitempty"`
	Cursor     string    `json:"cursor,omitempty"`
	Limit      int       `json:"limit,omitempty"`
}

// Page is one audit window.
type Page struct {
	Entries []Entry `json:"entries"`
	Next    string  `json:"next,omitempty"`
}

// ChainCheck is the result of verifying hash continuity over a range.
//
// Start names where the verified chain begins, which is the difference between "the log as it
// stands is intact" and "these rows agree with each other": a chain that begins at a prune
// says nothing about the entries the prune removed, and a reader that cannot see which one it
// got cannot tell a whole-chain check from a partial one.
type ChainCheck struct {
	From      string      `json:"from"`
	To        string      `json:"to"`
	Entries   int         `json:"entries"`
	Intact    bool        `json:"intact"`
	BrokenAt  string      `json:"broken_at,omitempty"`
	CheckedAt string      `json:"checked_at"`
	Start     *ChainStart `json:"start,omitempty"`
}

// FormatHash renders a hash for an error message.
func FormatHash(h Hash) string { return h.String() }

// Hex encodes a raw digest, exposed for callers that hold one.
func Hex(raw []byte) string { return hex.EncodeToString(raw) }
