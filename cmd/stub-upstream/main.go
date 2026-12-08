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

	udp := &mdns.Server{Addr: addr, Net: "udp", Handler: handler}
	tcp := &mdns.Server{Addr: addr, Net: "tcp", Handler: handler}
	go func() { _ = udp.ListenAndServe() }()
	go func() { _ = tcp.ListenAndServe() }()
	fmt.Println("stub upstream on", addr)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	_ = udp.Shutdown()
	_ = tcp.Shutdown()
}
