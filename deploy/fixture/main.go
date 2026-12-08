//go:build smoke

// Command aegis-fixture is the smoke transcript's hermetic stand-in for the two things a
// deployment would otherwise have to reach over the network: an HTTP origin to sync a feed
// from, and an upstream resolver to forward an unblocked name to.
//
// It is built with the `smoke` tag, so `go build ./...` and the gate never link it, and it
// is not part of either shipped image. Its purpose is to let the smoke stack prove the
// deployment with NO external service and NO network: the only answers it gives are the
// ones the transcript asserts.
//
//	GET /hosts.txt   a two-entry hosts blocklist
//	DNS :5399        A 192.0.2.7 (TEST-NET-1) for every name, over UDP and TCP
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	mdns "github.com/miekg/dns"
)

// hostsBody is the feed the transcript registers. It is a hosts file with the two
// conventional sink addresses, which the hosts adapter maps to a block action.
const hostsBody = `# aegis-dns smoke fixture
0.0.0.0 feed-blocked.example
0.0.0.0 ads.feed-blocked.example
`

func main() {
	httpAddr := flag.String("http-addr", ":8080", "HTTP listen address for the feed origin")
	dnsAddr := flag.String("dns-addr", ":5399", "DNS listen address (UDP and TCP)")
	answer := flag.String("a", "192.0.2.7", "address every name resolves to")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/hosts.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(hostsBody))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 {
			if rr, err := mdns.NewRR(r.Question[0].Name + " 60 IN A " + *answer); err == nil {
				m.Answer = append(m.Answer, rr)
			}
		}
		_ = w.WriteMsg(m)
	})

	udp := &mdns.Server{Addr: *dnsAddr, Net: "udp", Handler: handler, ReadTimeout: 2 * time.Second}
	tcp := &mdns.Server{Addr: *dnsAddr, Net: "tcp", Handler: handler, ReadTimeout: 2 * time.Second}

	// Bind before announcing, so "fixture ready" printed on stdout is a fact rather than an
	// intention: the transcript waits for that line before it starts the stack.
	upc, err := net.ListenPacket("udp", *dnsAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "aegis-fixture: udp:", err)
		os.Exit(1)
	}
	udp.PacketConn = upc
	l, err := net.Listen("tcp", *dnsAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "aegis-fixture: tcp:", err)
		os.Exit(1)
	}
	tcp.Listener = l

	go func() {
		if err := udp.ActivateAndServe(); err != nil {
			log.Fatalf("aegis-fixture: udp serve: %v", err)
		}
	}()
	go func() {
		if err := tcp.ActivateAndServe(); err != nil {
			log.Fatalf("aegis-fixture: tcp serve: %v", err)
		}
	}()
	go func() {
		if err := http.ListenAndServe(*httpAddr, mux); err != nil {
			log.Fatalf("aegis-fixture: http serve: %v", err)
		}
	}()

	fmt.Printf("aegis-fixture ready: feed http://%s/hosts.txt dns %s -> %s\n",
		hostPort(*httpAddr), *dnsAddr, *answer)
	select {}
}

// hostPort renders a non-empty host for the announcement line, so the transcript can print
// a URL that is true inside the compose network.
func hostPort(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return host + ":" + port
}
