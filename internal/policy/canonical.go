package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
)

// canonicalSet is the pinned canonical set encoding ("Encoding rules" §7): a compact JSON array
// of the ordered rules, produced with HTML escaping disabled and the encoder's trailing newline
// stripped.
//
// It is the REFERENCE encoder, not the digest path: ContentHash streams the same bytes into
// sha256 rule by rule, and TestContentHashDigestAndBytes holds the two to each other. Keep it —
// it is what makes the streaming writer checkable against bytes rather than against a copied
// constant.
//
// Determinism comes from three things and nothing else:
//   - the field set and its order are Rule's declaration order (thirteen
//     members, five of them omitted when empty), because encoding/json follows
//     struct order;
//   - enums marshal their lowercase wire strings (types.go) and time.Time marshals
//     RFC3339Nano in UTC (Compile normalises the zone);
//   - json.Encoder with SetEscapeHTML(false) writes '<', '>' and '&' literally,
//     which json.Marshal's default does not.
//
// No Generation, CompiledAt, Compiler, ContentHash or index state is encoded: two
// generations with equal rules hash equally, by design.
func canonicalSet(rules []Rule) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	// Never nil: an empty set encodes as "[]", so the digest of zero rules is stable.
	if rules == nil {
		rules = []Rule{}
	}
	if err := enc.Encode(rules); err != nil {
		return nil, &ValueError{Field: "rules", Value: "", Reason: err.Error()}
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// ContentHash computes the digest of a rule slice under the canonical encoding.
// It is exported so a verification tool or a migration can reproduce a digest
// without re-implementing §7; the loader reaches it through Compile.
//
// It does NOT sort. The caller must pass a slice already in the documented total
// order — Compile sorts before calling, and a validation path must call
// ValidateOrder rather than sort a copy and compare, which would make its own
// check vacuous (§7(a)).
func ContentHash(rules []Rule) (Hash, error) {
	return contentDigestStreaming(rules)
}

// contentDigestStreaming hashes the canonical encoding one rule at a time.
//
// The criterion is about the encoded BYTES, not about the encoder's allocation strategy, so the
// bytes are what must not move: this writes '[' , each rule's JSON, ',' between them, and ']' into
// sha256 directly, where the earlier form built the whole array in one buffer first. A rule's JSON
// is produced by the same encoder with the same settings (HTML escaping off), so the byte stream
// and therefore the digest are identical — TestContentHashDigestAndBytes pins both.
//
// What it saves is the whole-array buffer — ~240 MB of JSON at one million rules — but the
// measurement says that buffer was not the peak: live heap after Compile was unchanged, and the
// remaining peak is allocation churn (the store read and the publication's validation, which
// decodes and recompiles the candidate). The streaming digest is kept because it removes a large
// transient and costs 23 MiB of churn, not because it moved the peak on its own.
func contentDigestStreaming(rules []Rule) (Hash, error) {
	h := sha256.New()
	_, _ = h.Write([]byte{'['})
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for i := range rules {
		buf.Reset()
		if err := enc.Encode(&rules[i]); err != nil {
			return "", &ValueError{Field: "rules", Value: "", Reason: err.Error()}
		}
		if i > 0 {
			_, _ = h.Write([]byte{','})
		}
		// The encoder terminates each value with a newline; the canonical form has none.
		_, _ = h.Write(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	}
	_, _ = h.Write([]byte{']'})
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return HashFromDigest(sum), nil
}
