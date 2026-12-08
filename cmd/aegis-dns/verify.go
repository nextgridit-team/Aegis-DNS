package main

// The data plane's verifier: the resolver answers "what does your live rule table observe for
// this pattern" over its own AF_UNIX datagram socket, from the loader that already answers the
// packet path.
//
// This is the same seam the query log crosses, in the other direction. The query log is bound by
// aegisd, which receives; this socket is bound here, because the live rule table is here and a
// management plane can only ask for an observation, never make one. The two share a directory, a
// bind path and a 4 KiB record bound. They do not share a direction, and they must not share an
// availability rule: a query must never wait on the management plane, while a probe is a caller
// that has already agreed to wait, so this end answers synchronously with a deadline on the
// request and never lets a caller's silence reach the answer path.
//
// Serving starts even when no generation has published yet. A probe asked before the cold-start
// compile finishes is answered with the loader's own refusal, which is a truthful "nothing is
// loaded" — the alternative, binding late, would look to the management plane exactly like a
// resolver that does not exist.

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/verify"
)

// startVerification binds the probe channel when dns.verify_socket names a path, and returns nil
// when it does not, or when the socket cannot be bound.
//
// A bind failure is a warning, not a fatal error, and the asymmetry with the query log is the whole
// point: the query log's socket lives on the management plane's side, so its absence costs records;
// this socket is a management-plane feature living inside the resolver, and refusing to start
// because it could not open would make DNS availability depend on the management plane. The
// resolver resolves, the channel is named in the log with the remedy, and every probe reports the
// engine unreachable — which is true.
func startVerification(ctx context.Context, cfg config.Config, engine *dns.Engine, logger *slog.Logger) *verify.Server {
	if cfg.DNS.VerifySocket == "" {
		logger.Info("verification channel off: dns.verify_socket is empty, so a policy probe has " +
			"no live rule table to ask and will report enforcement_failed")
		return nil
	}
	// The engine's Verify is the loader's: the object the listeners answer from. Handing over the
	// engine rather than a copy is the point of the channel — a probe must observe the same rules
	// a query does, in the same generation, at the same moment.
	server, err := verify.Listen(cfg.DNS.VerifySocket, engine, logger)
	if err != nil {
		logger.Warn("verification channel unavailable: policy probes will report the resolver as "+
			"unreachable until it can be bound", "socket", cfg.DNS.VerifySocket, "err",
			fmt.Errorf("%w (the directory must exist and this process must be able to write it, or "+
				"set dns.verify_socket to a path it can)", err))
		return nil
	}
	go server.Run(ctx)
	logger.Info("verification channel", "socket", cfg.DNS.VerifySocket)
	return server
}

// logVerification states what the channel did, on every stop. An operator reading a shutdown line
// has to be able to tell "no probe was ever asked" from "probes were asked and dropped", because
// the visible symptom of both is a policy that stays unverified; a counter that only exists in a
// metrics endpoint nobody scraped answers neither question.
func logVerification(logger *slog.Logger, server *verify.Server, socket string) {
	if server == nil {
		return
	}
	c := server.Counters()
	logger.Info("verification channel stopped",
		"socket", socket,
		"answered", c.Answered,
		"failed", c.Failed,
		"dropped", c.Dropped,
		"oversized", c.Oversized,
		"malformed", c.Malformed,
		"unbound", c.Unbound)
}
