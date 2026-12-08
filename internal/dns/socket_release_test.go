package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// rebindPort proves whether the socket that was listening on addr is free again, on the
// same transport it was listening on. It returns the failure so the caller can quote it.
func rebindPort(proto Protocol, addr string) error {
	switch proto {
	case ProtoUDP:
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return err
		}
		return pc.Close()
	case ProtoTCP:
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		return ln.Close()
	}
	return nil
}

// TestShutdownReleasesListeningSockets is the evidence REVIEW-142 said a drain overrun
// did not have: that the path which reports failure does not leave the listening socket
// bound. The binary turns an overrun into exit 1, and the operator's next act is a restart
// on the same port; a shutdown that reports failure while still holding the port turns a
// reported failure into an unbindable restart.
//
// Assertions, in the order they discriminate:
//
//   - the query was actually in flight when Shutdown returned, so the overrun subtest
//     exercised the override path and not the clean one;
//   - Shutdown still reports the deadline — a "fix" that returned nil in order to close
//     sockets fails here, because this return value is the reported outcome. It is not
//     what sets the binary's exit status: that comes from counting what is still in flight
//     after Shutdown returns, so a swallowed overrun would still exit 1 while losing the
//     reason;
//   - the same port rebinds on the same transport.
//
// TCP is driven as well as UDP because the two are independently wired (a PacketConn and
// a Listener): a UDP-only rebind passes while TCP leaks. The clean subtests pin the nil
// return and the TCP clean release. They do not prove coverage of the explicit close: with
// every other release removed, udp-clean still passes, because UDP has a deferred close
// that runs after the handler returns. A passing clean case is therefore not evidence that
// the shared guard was exercised — the overrun cases are.
func TestShutdownReleasesListeningSockets(t *testing.T) {
	const drainTimeout = time.Second // smallest value limits.drain_timeout accepts (config/load.go:176)

	for _, tc := range []struct {
		name    string
		proto   Protocol
		overrun bool
	}{
		{"udp-clean", ProtoUDP, false},
		{"tcp-clean", ProtoTCP, false},
		{"udp-overrun", ProtoUDP, true},
		{"tcp-overrun", ProtoTCP, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held := &blockingExchanger{entered: make(chan struct{}, 1), release: make(chan struct{})}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(held.release) }) }
			defer release() // a Fatal below must not leave the handler blocked

			srv, err := NewServer(
				ServerOptions{Addr: "127.0.0.1:0", Protocol: tc.proto, UDPSize: 512, MaxInflight: 8},
				func() *policy.CompiledSet { return compileSet(t) }, held, nil)
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			addrs, err := srv.Start(context.Background())
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			addr := addrs[0].String()

			// One query, held by the exchanger, so the server is serving and Shutdown has
			// a query to drain.
			go func() {
				c := &mdns.Client{Net: tc.proto.String(), Timeout: 5 * time.Second}
				m := new(mdns.Msg)
				m.SetQuestion("held.test.", mdns.TypeA)
				_, _, _ = c.Exchange(m, addr)
			}()
			waitInflight(t, srv, 1)

			if tc.overrun {
				ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
				defer cancel()
				start := time.Now()
				err = srv.Shutdown(ctx)
				if waited := time.Since(start); waited > drainTimeout+time.Second {
					t.Fatalf("Shutdown waited %v, past its own %v deadline", waited, drainTimeout)
				}
				// It was an overrun, not a clean drain.
				if got := srv.Inflight(); got < 1 {
					t.Fatalf("inflight after shutdown = %d, want >= 1: the overrun path was not exercised", got)
				}
				// The overrun is still reported: swallowing it to close sockets would
				// remove the binary's exit 1.
				if err == nil {
					t.Fatal("Shutdown reported a clean stop while an exchange was still running")
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("Shutdown error %q does not name the drain deadline; the overrun must survive the socket release", err)
				}
			} else {
				// The clean half: Shutdown is already waiting when the query completes, so
				// it drains and must report nil.
				errCh := make(chan error, 1)
				go func() { errCh <- srv.Shutdown(context.Background()) }()
				time.Sleep(50 * time.Millisecond)
				release()
				select {
				case err := <-errCh:
					if err != nil {
						t.Fatalf("clean Shutdown: %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("clean Shutdown did not return after the in-flight query completed")
				}
			}

			if err := rebindPort(tc.proto, addr); err != nil {
				t.Fatalf("%s %s is still bound after Shutdown (%s): %v\n"+
					"an operator restart on the same port would fail to bind",
					tc.proto, addr, tc.name, err)
			}
		})
	}
}
