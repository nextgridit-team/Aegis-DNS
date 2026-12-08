package api

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
)

// requestIDBytes is 128 bits: enough that a collision in one operator's lifetime is not a
// thing to reason about.
const requestIDBytes = 16

func newRequestID() string {
	var b [requestIDBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "req_unavailable"
	}
	return "req_" + hex.EncodeToString(b[:])
}

// validRequestID accepts an inbound id only if it is short and made of token characters, so
// a caller cannot inject control bytes into logs or response headers.
func validRequestID(id string) bool {
	if len(id) < 8 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
}

// parseRemote extracts the caller's address. It deliberately does not trust X-Forwarded-For:
// the audit log records what the socket says, and a proxy that wants to be believed is a
// deployment decision, not a header a client can set.
func parseRemote(remoteAddr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}
