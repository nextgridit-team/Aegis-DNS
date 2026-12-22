package webhook

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestCheckURLRefusesNonPublicTargets is the authoring-time half of the SSRF boundary: every
// shape a misconfigured or hostile registration can take is refused before the subscription is
// stored, and the refusal names the reason an operator can act on.
func TestCheckURLRefusesNonPublicTargets(t *testing.T) {
	cases := []struct {
		url  string
		want string
	}{
		{"http://127.0.0.1/x", "loopback"},
		{"https://10.1.2.3/x", "private range"},
		{"https://192.168.1.1/x", "private range"},
		{"https://169.254.169.254/latest/meta-data", "link-local"}, // cloud metadata
		{"http://100.64.0.1/x", "carrier-grade NAT"},
		{"https://[::1]/x", "loopback"},
		{"https://[fe80::1]/x", "link-local"},
		{"ftp://example.com/x", "scheme"},
		{"https://user:pass@example.com/x", "userinfo"},
		{"https://example.com/x#frag", "fragment"},
		{"file:///etc/passwd", "scheme"},
	}
	for _, tc := range cases {
		err := AddressPolicy{}.CheckURL(tc.url)
		if err == nil {
			t.Errorf("CheckURL(%q) was accepted", tc.url)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("CheckURL(%q) = %q, want a refusal naming %q", tc.url, err, tc.want)
		}
	}
}

// TestCheckURLAcceptsPublicAndOptedInTargets proves the two shapes that must pass: a public
// target always, and any target when the subscription recorded the private-address exception.
func TestCheckURLAcceptsPublicAndOptedInTargets(t *testing.T) {
	for _, url := range []string{
		"https://example.com/aegisd", "http://93.184.216.34/hook", "https://[2606:2800:220:1:248:1893:25c8:1946]/x",
	} {
		if err := (AddressPolicy{}).CheckURL(url); err != nil {
			t.Errorf("CheckURL(%q) = %v, want accepted", url, err)
		}
	}
	if err := (AddressPolicy{AllowPrivate: true}).CheckURL("http://127.0.0.1:9/hook"); err != nil {
		t.Errorf("CheckURL with the exception = %v, want accepted", err)
	}
}

// TestDialRefusesWhatAuthoringCannotSee is the TOCTOU half of the boundary: the transport's
// dial checks the resolved address, so a URL whose host is a name that resolves to a private
// address is refused at connection time even though authoring saw only the name. The dial is
// driven directly because the address the transport hands it is exactly the artifact a DNS
// rebinding would produce.
func TestDialRefusesWhatAuthoringCannotSee(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener: %v", err)
	}
	defer func() { _ = ln.Close() }()
	addr := ln.Addr().String()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = (AddressPolicy{}).dialContext(time.Second)(ctx, "tcp", addr)
	if err == nil {
		t.Fatal("the dial reached a loopback address the policy refuses")
	}

	// The same dial with the subscription's exception recorded connects: the exception is
	// visible on the subscription, not smuggled through the transport.
	conn, err := (AddressPolicy{AllowPrivate: true}).dialContext(time.Second)(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("opted-in dial: %v", err)
	}
	_ = conn.Close()
}

// TestCheckAddressCoversTheSpecialRanges is the range census behind both halves: every range the
// policy refuses is named, and a public address is not refused.
func TestCheckAddressCoversTheSpecialRanges(t *testing.T) {
	for s, want := range map[string]string{
		"127.0.0.1":   "loopback",
		"10.0.0.1":    "private range",
		"172.16.0.1":  "private range",
		"192.168.0.1": "private range",
		"169.254.1.1": "link-local",
		"100.64.0.1":  "carrier-grade NAT",
		"192.0.0.9":   "protocol assignment range",
		"198.18.0.1":  "benchmark range",
		"224.0.0.1":   "multicast",
		"0.0.0.0":     "unspecified",
		"::1":         "loopback",
		"fd00::1":     "private range",
		"fe80::1":     "link-local",
	} {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %s: %v", s, err)
		}
		got := privateReason(ip.Unmap())
		if got == "" {
			t.Errorf("%s was not refused", s)
			continue
		}
		if !strings.Contains(got, want) {
			t.Errorf("%s refused as %q, want %q", s, got, want)
		}
		if err := (AddressPolicy{AllowPrivate: true}).CheckAddress(ip); err != nil {
			t.Errorf("%s refused even with the exception: %v", s, err)
		}
	}
	for _, s := range []string{"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"} {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("ParseAddr(%s): %v", s, err)
		}
		if err := (AddressPolicy{}).CheckAddress(ip); err != nil {
			t.Errorf("public %s refused: %v", s, err)
		}
	}
}
