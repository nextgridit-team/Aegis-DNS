package querylog

// The management plane's end of the transport: bind the socket, receive records into the bounded
// buffer, and let the drainer write them. Nothing here touches storage — the receiver's only job
// is to turn datagrams back into the facts the answer path recorded and to count what it cannot
// take.
//
// Receiving is not writing. A record that cannot be accepted is counted and discarded, so a
// sender that bursts faster than the drainer can write loses records visibly instead of growing
// this process without bound.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

// ReadGrace is how often the receive loop looks at its context. A datagram socket has no
// "closed by peer" event, so the loop polls rather than blocking forever on a read.
const ReadGrace = 250 * time.Millisecond

// Receiver owns the socket and the buffer behind it.
type Receiver struct {
	conn *net.UnixConn
	path string
	sink *Sink
	log  *slog.Logger

	oversized atomic.Uint64
	malformed atomic.Uint64
	// reported is the highest sender drop count seen on the wire. Drops happen when the sender
	// cannot send, so they are carried by the next record that does get through; the count is
	// taken as a maximum, never a sum, because it is cumulative at the sender.
	reported atomic.Uint64
}

// Listen binds path and returns the receiver. A stale socket file left by a previous process is
// removed and rebound; a path that exists and is not a socket is refused rather than deleted,
// because an operator's misconfiguration is not this process's file to remove. A bind failure is
// returned to the caller, which treats it as fatal: a management plane that cannot receive the
// query log has no query log, and saying so at startup beats discovering it in Stats a day later.
//
// The bind itself is the shared one (internal/unixgram): the verification channel binds a socket in
// the same directory for the same reasons, and one implementation of the stale-socket and
// permission-remedy rules cannot drift from the other.
func Listen(path string, buffer int, log *slog.Logger) (*Receiver, error) {
	conn, err := unixgram.Listen(path)
	if err != nil {
		return nil, fmt.Errorf("querylog: %w", err)
	}
	return &Receiver{conn: conn, path: path, sink: New(buffer), log: log}, nil
}

// Sink is the bounded buffer the drainer reads. It is the same Sink the data plane's in-process
// handoff uses, so the two deployments of the same rule cannot drift.
func (r *Receiver) Sink() *Sink { return r.sink }

// Oversized is how many datagrams were refused for exceeding MaxRecord. It is kept separate from
// Malformed because they are different peer faults: one peer is too verbose, the other is broken.
func (r *Receiver) Oversized() uint64 { return r.oversized.Load() }

// Malformed is how many datagrams were not a record this build can read.
func (r *Receiver) Malformed() uint64 { return r.malformed.Load() }

// Run receives until ctx is cancelled. Read errors that are not a shutdown are counted and the
// loop continues: one bad datagram is not a reason to stop receiving the rest.
func (r *Receiver) Run(ctx context.Context) {
	buf := make([]byte, MaxRecord+1) // one byte over, so an oversized datagram is visible as n > MaxRecord
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if err := r.conn.SetReadDeadline(time.Now().Add(ReadGrace)); err != nil {
			return
		}
		n, err := r.conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			r.sink.AddDropped(1)
			if r.log != nil {
				r.log.Warn("query log receive failed", "path", r.path, "err", err)
			}
			continue
		}
		if n > MaxRecord {
			r.oversized.Add(1)
			r.sink.AddDropped(1)
			continue
		}
		var rec Record
		if err := json.Unmarshal(bytes.TrimSpace(buf[:n]), &rec); err != nil {
			r.malformed.Add(1)
			r.sink.AddDropped(1)
			continue
		}
		r.absorb(rec.Dropped)
		ev, err := rec.Event()
		if err != nil {
			r.malformed.Add(1)
			r.sink.AddDropped(1)
			continue
		}
		// Full buffer means drop and count, exactly as on the data plane: the drainer reading
		// slow must not make the receiver block, because then the kernel's buffer is the only
		// thing absorbing the burst and the drop would happen invisibly.
		r.sink.Emit(ev)
	}
}

// absorb folds the sender's cumulative drop count into the one number Stats reports. It only ever
// moves forward: a datagram reordered by the kernel carries an older count, and subtracting would
// report a drop the sender does not have.
func (r *Receiver) absorb(reported uint64) {
	for {
		cur := r.reported.Load()
		if reported <= cur {
			return
		}
		if r.reported.CompareAndSwap(cur, reported) {
			r.sink.AddDropped(reported - cur)
			return
		}
	}
}

// Close stops receiving and removes the socket file this process created. The removal is what
// makes the next start's stale-socket path a recovery rather than a routine step.
func (r *Receiver) Close() error {
	err := r.conn.Close()
	if rmErr := os.Remove(r.path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		if err == nil {
			err = rmErr
		}
	}
	return err
}
