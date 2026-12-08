package querylog

// The data plane's end of the transport: one newline-terminated JSON record per datagram over an
// AF_UNIX SOCK_DGRAM socket.
//
// Datagram semantics are the point. There is no backpressure to inherit and no partial write to
// interpret, so the only failure modes are "the datagram was not delivered" — which is counted —
// and "the socket buffer is full" — which is also a drop, never a wait. The resolver answers
// regardless; a missing listener is a normal state (the management plane restarting), not an
// error the answer path may react to.

import (
	"encoding/json"
	"errors"
	"fmt"
	"syscall"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
)

// ErrRecordTooLarge is returned for a record the transport will not carry. It is a drop, not a
// failure of the query: the caller counts it and moves on.
var ErrRecordTooLarge = errors.New("querylog: record is larger than the transport carries")

// Sender writes records to the socket path. It holds an open descriptor and re-resolves nothing:
// the path is bound at startup, and whether a listener is currently bound is the kernel's answer
// on each send.
type Sender struct {
	path string
	fd   int
	addr *syscall.SockaddrUnix
}

// NewSender opens a non-blocking datagram socket. It does not connect and does not require the
// listener to exist: both would turn "the management plane is not up yet" into a startup failure
// in the data plane, which is the coupling the two-process split exists to avoid.
func NewSender(path string) (*Sender, error) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("querylog: open datagram socket: %w", err)
	}
	return &Sender{path: path, fd: fd, addr: &syscall.SockaddrUnix{Name: path}}, nil
}

// Send marshals one record and hands it to the kernel without waiting. Every failure — no
// listener (ENOENT), a listener that is not reading (ECONNREFUSED), a full socket buffer
// (EAGAIN), an oversized record — is returned for the caller to count. Nothing here retries and
// nothing blocks.
func (s *Sender) Send(ev dns.QueryEvent, dropped uint64) error {
	buf, err := json.Marshal(RecordOf(ev, dropped))
	if err != nil {
		// Unreachable for this struct, and still a drop rather than a panic on the answer path.
		return fmt.Errorf("querylog: marshal record: %w", err)
	}
	buf = append(buf, '\n')
	if len(buf) > MaxRecord {
		return fmt.Errorf("%w: %d bytes", ErrRecordTooLarge, len(buf))
	}
	if err := syscall.Sendto(s.fd, buf, syscall.MSG_DONTWAIT, s.addr); err != nil {
		return fmt.Errorf("querylog: send to %s: %w", s.path, err)
	}
	return nil
}

// Close releases the descriptor. The socket path belongs to the listener and is not removed here.
func (s *Sender) Close() error {
	return syscall.Close(s.fd)
}
