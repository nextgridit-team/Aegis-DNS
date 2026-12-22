package webhook

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// AddressPolicy is the SSRF boundary of one subscription (#62 criterion 4). It is applied twice:
// at authoring time against a literal IP host (fail fast on the obvious case), and at
// connection time against every address the resolver actually produced for this attempt - the
// check the TOCTOU gap between authoring and dialing cannot survive, because the transport
// resolves and then dials one candidate address per DialContext call.
//
// Redirects are not followed: a 3xx is returned to the dispatcher as the attempt's status, so a
// public URL that answers with a redirect to a private address never produces a second
// connection. Userinfo in a subscription URL is refused outright; it would reach access logs
// and the delivery table as part of the URL string.
type AddressPolicy struct {
	// AllowPrivate is the subscription's explicit choice to point at a private range. It is
	// stored per subscription, not set process-wide, so the exception is visible in the
	// subscription itself and an audit entry names who made it.
	AllowPrivate bool
}

// privateReason reports why an address is not public, or "" when it is.
func privateReason(addr netip.Addr) string {
	addr = addr.Unmap()
	switch {
	case !addr.IsValid():
		return "not an address"
	case addr.IsLoopback():
		return "loopback"
	case addr.IsPrivate():
		return "private range"
	case addr.IsLinkLocalUnicast():
		return "link-local (169.254.0.0/16, fe80::/10)"
	case addr.IsLinkLocalMulticast():
		return "link-local multicast"
	case addr.IsMulticast():
		return "multicast"
	case addr.IsUnspecified():
		return "unspecified"
	}
	// The reserved ranges still unnamed are v4-only; v6 has none beyond the shared walk above.
	if addr.Is4() {
		return privateV4Reason(addr)
	}
	return ""
}

// privateV4Reason names the reserved v4 ranges the family-independent checks do not cover.
func privateV4Reason(addr netip.Addr) string {
	b := addr.As4()
	switch {
	case isCGNAT(addr):
		return "carrier-grade NAT range (100.64.0.0/10)"
	case b[0] == 192 && b[1] == 0 && b[2] == 0:
		return "protocol assignment range (192.0.0.0/24)"
	case b[0] == 198 && (b[1] == 18 || b[1] == 19):
		return "benchmark range (198.18.0.0/15)"
	}
	return ""
}

// isCGNAT reports whether the address is inside 100.64.0.0/10, the shared carrier range
// netip.IsPrivate does not cover.
func isCGNAT(addr netip.Addr) bool {
	b := addr.As4()
	return b[0] == 100 && b[1] >= 64 && b[1] <= 127
}

// CheckAddress refuses an address the policy does not allow.
func (p AddressPolicy) CheckAddress(addr netip.Addr) error {
	if p.AllowPrivate {
		return nil
	}
	if reason := privateReason(addr); reason != "" {
		return fmt.Errorf("webhook: address %s is %s; point the subscription at a public address or set allow_private_addresses", addr, reason)
	}
	return nil
}

// CheckURL validates a subscription URL at authoring time: scheme, no userinfo, no fragment,
// a host, and - when the host is a literal address rather than a name - the address policy.
// A hostname is checked again at dial time on every attempt; this pass only exists so the
// obvious misconfiguration fails at creation instead of on the first delivery.
func (p AddressPolicy) CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("webhook: url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("webhook: url scheme must be http or https, got %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("webhook: url must not carry userinfo (user:password@)")
	}
	if u.Host == "" {
		return errors.New("webhook: url must name a host")
	}
	if u.Fragment != "" {
		return errors.New("webhook: url must not carry a fragment")
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return p.CheckAddress(ip)
	}
	return nil
}

// Client builds the HTTP client for one subscription's deliveries. Redirects are refused
// (the 3xx response is surfaced to the dispatcher instead of producing a second request) and
// every dial is checked against the resolved address, which is where a re-resolved name or a
// rebinding DNS answer is actually caught.
func (p AddressPolicy) Client(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           p.dialContext(timeout),
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          1,
			ResponseHeaderTimeout: timeout,
		},
		// A 3xx is a delivery result, not an instruction: not following it is what keeps the
		// address policy a property of the subscription rather than of wherever the endpoint
		// points next.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (p AddressPolicy) dialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("webhook: dial %q: %w", addr, err)
		}
		// The transport hands the dialer resolved addresses. A hostname here would mean the
		// transport was replaced; refusing it keeps the check honest rather than dialing a name
		// nobody validated.
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return nil, fmt.Errorf("webhook: dial %q: the address is not an IP; the check exists to see it", addr)
		}
		if err := p.CheckAddress(ip); err != nil {
			return nil, err
		}
		return dialer.DialContext(ctx, network, addr)
	}
}
