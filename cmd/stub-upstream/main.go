//go:build proof

package main

// Stub upstream for the criterion-1 proof: answers A 192.0.2.7 on UDP and TCP,
// truncates nothing. Not part of the shipped binary.

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	mdns "github.com/miekg/dns"
)

// bindPair binds one number on both transports the stub answers on, and reports what it
// actually got.
//
// A -addr with port 0 asks the kernel for a port, so the number is only known after the first
// bind and the second transport has to reuse it — the same pairing internal/dns does for its own
// :0 listeners. The two binds are not atomic, so the TCP half can lose the number to another
// process in the gap; that is retried rather than waited out, and every retry prints its attempt
// so a caller reading the log can see it happened. A -addr the caller fixed is not retried: there
// the port is a decision, and a conflict is reported.
//
// The errors are returned unwrapped on purpose: net's *net.OpError already reads
// "listen udp 127.0.0.1:5399: bind: address already in use", so prefixing it with our own
// "listen udp <addr>:" printed the operation and the address twice. The one
// prefix left is the caller's "stub upstream:", and the cause appears once behind it.
func bindPair(addr string) (net.PacketConn, net.Listener, error) {
	attempts := 1
	if _, port, err := net.SplitHostPort(addr); err == nil && port == "0" {
		attempts = 5
	}
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, err
		}
		bound := pc.LocalAddr().String()
		ln, err := net.Listen("tcp", bound)
		if err == nil {
			if attempt > 1 {
				fmt.Fprintf(os.Stderr, "stub upstream: attempt %d bound %s on both transports\n", attempt, bound)
			}
			return pc, ln, nil
		}
		lastErr = err
		_ = pc.Close()
		if attempt < attempts {
			fmt.Fprintf(os.Stderr, "stub upstream: attempt %d could not take %s for TCP (%v); taking a fresh pair\n", attempt, bound, err)
		}
	}
	return nil, nil, lastErr
}

func main() {
	addr := "127.0.0.1:5399"
	answer := "192.0.2.7"
	rcode := 0
	delay := time.Duration(0)
	truncate := ""
	for i, a := range os.Args {
		// -addr lets a second lane run its own stub: the default port is the one the
		// acceptance records use, and two probes sharing an upstream prove nothing
		// about which of them answered.
		if a == "-addr" && i+1 < len(os.Args) {
			addr = os.Args[i+1]
		}
		// -a makes two stubs distinguishable on the wire, which is what a per-tag routing
		// proof needs: two upstreams that answer the same name with different addresses.
		if a == "-a" && i+1 < len(os.Args) {
			answer = os.Args[i+1]
		}
		// -rcode makes the stub ANSWER with a failure code instead of an address, which is
		// the difference between "no upstream answered" and "an upstream answered SERVFAIL":
		// the second sets ev.Upstream and must not be counted as a routing miss (D50).
		if a == "-rcode" && i+1 < len(os.Args) {
			n, err := strconv.Atoi(os.Args[i+1])
			if err != nil {
				fmt.Fprintln(os.Stderr, "bad -rcode:", err)
				os.Exit(2)
			}
			rcode = n
		}
		if a == "-tc" && i+1 < len(os.Args) {
			truncate = os.Args[i+1]
		}
		if a == "-delay" && i+1 < len(os.Args) {
			d, err := time.ParseDuration(os.Args[i+1])
			if err != nil {
				fmt.Fprintln(os.Stderr, "bad -delay:", err)
				os.Exit(2)
			}
			delay = d
		}
	}
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		// -delay keeps an exchange open, which is what the drain proof needs: a query
		// genuinely in flight at the moment of the signal.
		if delay > 0 {
			time.Sleep(delay)
		}
		m := new(mdns.Msg)
		m.SetReply(r)
		// -rcode and -tc are orthogonal and compose: the rcode is an answer property and
		// truncation is a transport property, so a UDP query can be told to fall back over
		// TCP to an answer that fails — the setup for proving fallback over a dying upstream
		// without touching the default stub. Setting one must not discard the other.
		if rcode != 0 {
			m.Rcode = rcode
		}
		_, isUDP := w.RemoteAddr().(*net.UDPAddr)
		if truncate == "all" || (truncate == "udp" && isUDP) {
			m.Truncated = true
			_ = w.WriteMsg(m)
			return
		}
		if rcode != 0 {
			// A real upstream failure: an answer, with a failure code and no records.
			_ = w.WriteMsg(m)
			return
		}
		rr, err := mdns.NewRR(r.Question[0].Name + " 60 IN A " + answer)
		if err == nil {
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})

	pc, ln, err := bindPair(addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stub upstream:", err)
		os.Exit(1)
	}
	udp := &mdns.Server{PacketConn: pc, Handler: handler}
	tcp := &mdns.Server{Listener: ln, Handler: handler}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	// The address that was BOUND, not the one that was asked for: a caller that passed :0 has no
	// other way to learn the number, and printing the request back would tell it nothing.
	fmt.Println("stub upstream on", pc.LocalAddr().String())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	_ = udp.Shutdown()
	_ = tcp.Shutdown()
}
