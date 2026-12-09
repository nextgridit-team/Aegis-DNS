package dns

import (
	mdns "github.com/miekg/dns"
)

// udpPayloadCeiling is the largest UDP response this listener may send to one client.
// It is the smaller of two stated limits: the listener's own udp_size, and the buffer
// the client advertised in its OPT record. A client that sent no OPT record has an
// implied 512-byte buffer (RFC 1035 §4.2.1), and RFC 6891 §6.2.5 says an advertised
// size below 512 is treated as 512, which is why miekg's MinMsgSize is the floor.
//
// The listener's udp_size is a ceiling toward the upstream as well as toward the
// client: it is the largest datagram this server is willing to have to handle, so an
// EDNS client advertising more than it does not raise it.
func (s *Server) udpPayloadCeiling(r *mdns.Msg) int {
	size := mdns.MinMsgSize
	if opt := r.IsEdns0(); opt != nil {
		if advertised := int(opt.UDPSize()); advertised > size {
			size = advertised
		}
	}
	if limit := int(s.opts.UDPSize); limit > 0 && limit < size {
		size = limit
	}
	return size
}

// truncateForClient returns the message to put on the wire for one UDP exchange: a
// response that does not fit ceiling is cut to it with TC set, its sections dropped
// to what fits, the question echoed, the OPT re-appended and the rcode untouched
// (RFC 1035 §4.2.1 — an oversized datagram is discarded by the stub, so the client
// never learns to retry over TCP).
//
// The cut is made on a copy. The response the cache holds must stay complete, or
// truncation leaks out of UDP: a later TCP query, or a client with a larger buffer,
// would receive the partial record set as if it were the whole answer.
func truncateForClient(resp *mdns.Msg, ceiling int) *mdns.Msg {
	out := resp.Copy()
	out.Truncate(ceiling)
	return out
}
