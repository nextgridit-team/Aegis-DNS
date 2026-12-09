package app

import (
	"net/netip"
	"testing"
)

// TestAuditRemoteAddrIsObservationOrAbsence pins what an audit row may say about a peer. It is
// the record half of the audit-integrity rule: a valid observed address is written, a stdio
// session says so explicitly because it has no peer, and everything else is omitted rather than
// stamped with a zero address or an error string.
func TestAuditRemoteAddrIsObservationOrAbsence(t *testing.T) {
	cases := []struct {
		name string
		p    Principal
		want string
	}{
		{name: "observed peer", p: Principal{RemoteIP: netip.MustParseAddr("172.17.0.1")}, want: "172.17.0.1"},
		{name: "stdio has no peer", p: Principal{Transport: "mcp-stdio"}, want: "stdio"},
		{name: "system work has no peer", p: Principal{}, want: ""},
		{name: "zero address is absent, not invalid IP", p: Principal{Transport: "mcp-http"}, want: ""},
	}
	for _, c := range cases {
		if got := auditRemoteAddr(c.p); got != c.want {
			t.Errorf("%s: auditRemoteAddr = %q, want %q", c.name, got, c.want)
		}
	}
}
