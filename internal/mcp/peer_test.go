package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// TestParsePeerRecordsOnlyObservedAddress is the audit-integrity guard. The address an audit
// entry carries comes from the listener's RemoteAddr and nothing else: a forwarded header is a
// claim by the caller, and an address this process did not observe is never substituted.
func TestParsePeerRecordsOnlyObservedAddress(t *testing.T) {
	cases := []struct {
		in   string
		want string // "" means no address
	}{
		{in: "172.17.0.1:41234", want: "172.17.0.1"},
		{in: "127.0.0.1:80", want: "127.0.0.1"},
		{in: "[::1]:9999", want: "::1"},
		{in: "172.17.0.1", want: "172.17.0.1"},
		{in: "", want: ""},
		{in: "@", want: ""},
		{in: "not-an-address", want: ""},
	}
	for _, c := range cases {
		got, err := parsePeer(c.in)
		if c.want == "" {
			if err == nil {
				t.Errorf("parsePeer(%q) = %s, want an error", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parsePeer(%q): %v", c.in, err)
			continue
		}
		if got.String() != c.want {
			t.Errorf("parsePeer(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}

// TestObservePeerCarriesTheListenerAddress proves the middleware hands the handler the peer the
// listener actually accepted, and nothing when the listener address cannot be parsed or is
// absent. Removing observePeer from HTTPHandler makes the first case report no address.
func TestObservePeerCarriesTheListenerAddress(t *testing.T) {
	srv := &Server{}
	var seen []netip.Addr
	h := srv.observePeer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, ok := app.RemoteIPFrom(r.Context())
		if !ok {
			seen = append(seen, netip.Addr{})
			return
		}
		seen = append(seen, ip)
	}))

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "172.17.0.1:52321"
	h.ServeHTTP(httptest.NewRecorder(), req)

	if len(seen) != 1 || seen[0].String() != "172.17.0.1" {
		t.Fatalf("observed peer = %v, want 172.17.0.1", seen)
	}

	seen = nil
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "unix"
	h.ServeHTTP(httptest.NewRecorder(), req)
	if len(seen) != 1 || seen[0].IsValid() {
		t.Fatalf("observed peer = %v, want no address for an unparseable RemoteAddr", seen)
	}
}

// TestMCPHTTPAuditRecordsObservedPeer covers the write path and not just the parse: an HTTP MCP
// call must land an audit row carrying the peer the listener accepted, and no row may carry a
// substituted or placeholder address. A stdio session is covered separately by the auditRemoteAddr
// test: there is no peer, so the row says "stdio".
func TestMCPHTTPAuditRecordsObservedPeer(t *testing.T) {
	f := newFixture(t)
	f.server.opts.StdioToken = ""

	ts := httptest.NewServer(f.server.HTTPHandler())
	t.Cleanup(ts.Close)
	sess := connectHTTP(t, ts.URL, &http.Client{Transport: &bearerTransport{token: f.tokens["admin"]}})

	call(t, sess, "policies.create", map[string]any{
		"name": "audited-create", "mode": "enforce",
		"rules": []map[string]any{{"pattern": "audited.example.test", "match": "exact", "action": "nxdomain"}},
	})

	rows, err := f.store.ListAudit(context.Background(), storage.AuditListFilter{}, 50)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	var found audit.Entry
	for _, row := range rows {
		if row.Transport == "mcp-http" && row.Action == "policy.create" {
			found = row
			break
		}
	}
	if found.ID == "" {
		t.Fatalf("no mcp-http policy.create audit row among %d rows", len(rows))
	}
	if found.RemoteAddr != "127.0.0.1" {
		t.Fatalf("audit remote_addr = %q, want the observed peer 127.0.0.1", found.RemoteAddr)
	}
	for _, row := range rows {
		if row.RemoteAddr == "invalid IP" || row.RemoteAddr == "0.0.0.0" || row.RemoteAddr == "<nil>" {
			t.Fatalf("audit row %s carries a fabricated address %q", row.ID, row.RemoteAddr)
		}
	}
}
