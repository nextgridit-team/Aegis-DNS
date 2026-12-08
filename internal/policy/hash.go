package policy

import "encoding/hex"

// Hash is a SHA-256 digest as 64 lowercase hex characters — see
// docs/service-interfaces.md "Encoding rules" §1. The same declaration exists as
// dns.Hash and audit.Hash with identical text behaviour, because package dns and
// package audit must not import policy (ADR-0002 rule 1). Go-side equality is
// string equality; a value that fails Valid is an error at every boundary, never
// an empty match.
type Hash string

// NewHash is the only constructor a trust boundary may use ("Encoding rules"
// §1(d)): it validates s as exactly 64 lowercase hex characters and returns it as
// a Hash, or a *ValueError with Field "Hash". Snapshot files, config files,
// REST/MCP payloads and TEXT(64) columns read back out of storage all arrive here.
func NewHash(s string) (Hash, error) {
	h := Hash(s)
	if !h.Valid() {
		return "", &ValueError{
			Field:  "Hash",
			Value:  quote(s),
			Reason: "must be 64 lowercase hex characters",
		}
	}
	return h, nil
}

// HashFromDigest returns the canonical hex form of a raw digest, for code that
// computes a digest rather than parsing one: the compiler's ContentHash, the
// engine's file-change hash, the audit chain. It cannot fail.
func HashFromDigest(raw [32]byte) Hash {
	var buf [64]byte
	hex.Encode(buf[:], raw[:])
	return Hash(buf[:])
}

// Valid reports whether h is exactly 64 lowercase hex characters. It is the cheap
// pre-check for a value already in hand; it does not replace NewHash at a boundary.
func (h Hash) Valid() bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

// String returns the bare lowercase-hex form.
func (h Hash) String() string { return string(h) }

// MarshalText emits the bare hex string, rejecting an invalid value.
func (h Hash) MarshalText() ([]byte, error) {
	if !h.Valid() {
		return nil, &ValueError{
			Field:  "Hash",
			Value:  quote(string(h)),
			Reason: "must be 64 lowercase hex characters",
		}
	}
	return []byte(h), nil
}

// MarshalJSON emits the hash as a JSON string, never as an array of bytes.
func (h Hash) MarshalJSON() ([]byte, error) {
	b, err := h.MarshalText()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(b)+2)
	out = append(out, '"')
	out = append(out, b...)
	out = append(out, '"')
	return out, nil
}

// UnmarshalText accepts only 64 lowercase hex characters.
func (h *Hash) UnmarshalText(b []byte) error {
	candidate, err := NewHash(string(b))
	if err != nil {
		return err
	}
	*h = candidate
	return nil
}

// UnmarshalJSON accepts only a JSON string of 64 lowercase hex characters.
func (h *Hash) UnmarshalJSON(b []byte) error {
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return &ValueError{Field: "Hash", Value: quote(string(b)), Reason: "must be a JSON string"}
	}
	return h.UnmarshalText(b[1 : len(b)-1])
}
