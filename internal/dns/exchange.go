package dns

import (
	"context"
	"time"

	mdns "github.com/miekg/dns"
)

// ClientExchanger is the simplest correct Exchanger: one dial per query over the
// transport the query arrived on. It exists so the listener is runnable before the
// connection pool lands; the pool replaces it behind the same interface (ADR-0001
// gap 3 — miekg/dns does not reuse connections).
type ClientExchanger struct {
	// Address is the upstream host:port.
	Address string
	// Timeout bounds one exchange. Zero means 2s.
	Timeout time.Duration
}

// Exchange sends req over proto and returns the reply.
func (c *ClientExchanger) Exchange(ctx context.Context, req *mdns.Msg, proto Protocol, _ string) (*mdns.Msg, string, error) {
	network := "udp"
	if proto == ProtoTCP {
		network = "tcp"
	}
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	client := &mdns.Client{Net: network, Timeout: timeout}
	resp, _, err := client.ExchangeContext(ctx, req, c.Address)
	if err != nil {
		return nil, "", err
	}
	return resp, c.Address, nil
}
