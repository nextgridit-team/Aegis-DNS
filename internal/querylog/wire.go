package querylog

// The wire form of one QueryEvent: what the resolver writes into a datagram and what the
// management plane reads back.
//
// It exists because dns.QueryEvent is deliberately not a wire type (it carries no json tags and
// no parsing rules). The mapping lives here, in one place, so a field added to QueryEvent has
// exactly one place to be carried across — and so a receiver cannot invent a value the sender
// did not send: every derived field is parsed with the same rule the data plane documents, and
// an unknown token is an error rather than a silent allow.

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// MaxRecord is the largest record the transport carries, newline included. A datagram above it
// is refused by the sender (it would be refused by the receiver anyway) and counted as dropped:
// the bound is stated once on both ends so neither has to guess what the other will accept.
const MaxRecord = 4096

// Record is one query-log record on the wire.
type Record struct {
	At        time.Time `json:"at"`
	ClientTag string    `json:"client_tag,omitempty"`
	// ClientID is the binding id the source address resolved to, empty when no binding
	// matched. It rides beside the tag so the recorded row can be filtered and
	// aggregated by client; it never replaces the tag, and the address itself is not
	// recorded.
	ClientID   string `json:"client_id,omitempty"`
	ClientIP   string `json:"client_ip,omitempty"`
	Name       string `json:"name"`
	QType      uint16 `json:"qtype"`
	QClass     uint16 `json:"qclass"`
	Protocol   string `json:"protocol"`
	Rcode      int    `json:"rcode"`
	Action     string `json:"action"`
	RuleID     string `json:"rule_id,omitempty"`
	Generation uint64 `json:"generation"`
	FromCache  bool   `json:"from_cache,omitempty"`
	Upstream   string `json:"upstream,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	ElapsedUS  int64  `json:"elapsed_us"`
	Detail     string `json:"detail,omitempty"`

	// Dropped is the sender's cumulative drop count at the moment this record was sent. It
	// rides on every record because the sender's drops happen when its sends fail, and a
	// record that was not sent cannot report its own absence. The next record that does get
	// through carries the count, so the management plane's Dropped converges on what the
	// resolver knew it could not hand over.
	Dropped uint64 `json:"dropped,omitempty"`
}

// RecordOf is the data-plane side of the mapping. Fields are copied, never reinterpreted.
func RecordOf(ev dns.QueryEvent, dropped uint64) Record {
	ip := ""
	if ev.ClientIP.IsValid() {
		ip = ev.ClientIP.String()
	}
	return Record{
		At:         ev.At,
		ClientTag:  ev.ClientTag,
		ClientID:   ev.ClientID,
		ClientIP:   ip,
		Name:       ev.Name,
		QType:      ev.QType,
		QClass:     ev.QClass,
		Protocol:   ev.Protocol.String(),
		Rcode:      ev.Rcode,
		Action:     ev.Action.String(),
		RuleID:     ev.RuleID,
		Generation: ev.Generation,
		FromCache:  ev.FromCache,
		Upstream:   ev.Upstream,
		Truncated:  ev.Truncated,
		ElapsedUS:  ev.Elapsed.Microseconds(),
		Detail:     ev.Detail,
		Dropped:    dropped,
	}
}

// Event is the management-plane side: the reverse mapping, refusing anything it cannot read.
// A record whose action or protocol it does not recognise is an error, so a malformed peer
// cannot make the log claim a query was allowed when it was not.
func (r Record) Event() (dns.QueryEvent, error) {
	ev := dns.QueryEvent{
		At:         r.At,
		ClientTag:  r.ClientTag,
		ClientID:   r.ClientID,
		Name:       r.Name,
		QType:      r.QType,
		QClass:     r.QClass,
		Rcode:      r.Rcode,
		RuleID:     r.RuleID,
		Generation: r.Generation,
		FromCache:  r.FromCache,
		Upstream:   r.Upstream,
		Truncated:  r.Truncated,
		Elapsed:    time.Duration(r.ElapsedUS) * time.Microsecond,
		Detail:     r.Detail,
	}
	if r.ClientIP != "" {
		addr, err := netip.ParseAddr(r.ClientIP)
		if err != nil {
			return dns.QueryEvent{}, fmt.Errorf("querylog: client_ip %q: %w", r.ClientIP, err)
		}
		ev.ClientIP = addr
	}
	switch r.Protocol {
	case "udp":
		ev.Protocol = dns.ProtoUDP
	case "tcp":
		ev.Protocol = dns.ProtoTCP
	case "":
		// A record with no protocol is written by a peer that recorded one fact less, not by
		// a peer claiming a transport. It is carried as "unknown" rather than guessed.
		ev.Protocol = 0
	default:
		return dns.QueryEvent{}, fmt.Errorf("querylog: protocol %q is not one the data plane emits", r.Protocol)
	}
	action, err := actionFromString(r.Action)
	if err != nil {
		return dns.QueryEvent{}, err
	}
	ev.Action = action
	return ev, nil
}

// actionFromString reads the three documented action tokens. policy.Action has a MarshalText
// and no UnmarshalText: the data plane only ever writes these values, so the reader is the end
// that has to be strict, and it is kept here rather than widening policy's encoding surface.
func actionFromString(s string) (policy.Action, error) {
	switch s {
	case "allow":
		return policy.ActionAllow, nil
	case "nxdomain":
		return policy.ActionNXDomain, nil
	case "nodata":
		return policy.ActionNoData, nil
	default:
		return 0, fmt.Errorf("querylog: action %q is not one the data plane emits", s)
	}
}
