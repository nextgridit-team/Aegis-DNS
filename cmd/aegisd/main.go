// Command aegisd is the management plane: it serves the REST API over one app.Services and
// owns the credential, policy, feed and audit stores. It is deliberately a separate process
// from aegis-dns, so stopping it cannot stop resolution (M1 criterion 7, D53).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nextgridit-team/aegis-dns/internal/api"
	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/events/feedbridge"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/mcp"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// compilerVersion is provenance stamped into generations this build publishes. It is not a
// gate on what the data plane loads (D11).
const compilerVersion = "0.1.0"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "aegisd: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		addr        = flag.String("addr", "127.0.0.1:8080", "listen address")
		dbPath      = flag.String("db", "aegis.db", "SQLite database path")
		snapDir     = flag.String("snapshot-dir", "", "directory holding published generations (required)")
		localBoot   = flag.Bool("bootstrap-local", true, "allow the one-time bootstrap token from loopback only")
		pepper      = flag.String("token-pepper", os.Getenv("AEGIS_TOKEN_PEPPER"), "pepper mixed into token digests (env AEGIS_TOKEN_PEPPER)")
		compiler    = flag.String("compiler-version", compilerVersion, "compiler version stamped into published generations")
		readHeader  = flag.Duration("read-header-timeout", 5*time.Second, "HTTP read header timeout")
		shutdownTTL = flag.Duration("shutdown-timeout", 10*time.Second, "graceful shutdown timeout")
		maxPage     = flag.Int("max-page-size", 100, "largest page any listing will return")
		maxTemp     = flag.Duration("max-temp-ttl", 24*time.Hour, "largest TTL a temporary policy may have")
		approvalTTL = flag.Duration("approval-ttl", 24*time.Hour, "how long a pending approval waits for a decision")
		logLevel    = flag.String("log-level", "info", "debug | info | warn | error")

		// M4: the agent faces and the event bus.
		mcpAddr    = flag.String("mcp-addr", "", "serve MCP over Streamable HTTP on this address (empty = off)")
		mcpStdio   = flag.Bool("mcp-stdio", false, "also serve MCP over stdin/stdout; logs go to stderr so stdout stays protocol")
		mcpToken   = flag.String("mcp-token", os.Getenv("AEGIS_MCP_TOKEN"), "credential a stdio MCP session acts as (env AEGIS_MCP_TOKEN)")
		eventCap   = flag.Int("event-capacity", events.DefaultCapacity, "event retrieval window, in events")
		staleEvery = flag.Duration("stale-interval", feedbridge.DefaultInterval,
			"how often the stale emitter is evaluated and its verdicts published")
	)
	flag.Parse()
	if *snapDir == "" {
		return fmt.Errorf("-snapshot-dir is required")
	}

	logger := newLogger(*logLevel)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := storage.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	if err := store.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}

	now := func() time.Time { return time.Now().UTC() }
	comp := ingest.NewCompiler(store, *snapDir, *compiler, nil, now)
	fetcher := ingest.NewFetcher(*compiler)
	syncer := ingest.NewSyncer(store, fetcher, adapterFor, now)
	manager := auth.NewManager(store, *pepper, now)

	// The event bus is the process's own: the stale emitter publishes into it, the REST
	// stream and the MCP subscription read from it, and it is bounded so a subscriber that
	// stops reading loses events instead of growing the process (M4 criterion 6).
	bus := events.NewBus(*eventCap)
	defer bus.Close()

	services, err := app.New(app.Deps{
		Feeds:              store,
		Policies:           store,
		Audit:              store,
		Queries:            store,
		Tokens:             store,
		System:             store,
		Publisher:          comp,
		Syncer:             syncer,
		Auth:               manager,
		Bus:                bus,
		Idempotency:        store,
		Approvals:          store,
		MaxPageSize:        *maxPage,
		MaxTempTTL:         *maxTemp,
		ApprovalTTL:        *approvalTTL,
		Now:                now,
		CompilerVersion:    *compiler,
		BootstrapLocalOnly: *localBoot,
	})
	if err != nil {
		return err
	}

	// The stale emitter decides; the bridge only publishes what it says is due. Running it
	// here is what turns criterion 9's events into delivery rather than an internal verdict
	// nobody can see (D70).
	bridge := &feedbridge.Bridge{
		Bus:      bus,
		Emitter:  ingest.NewStaleEmitter(store, now),
		Interval: *staleEvery,
		Log:      logger,
	}
	go bridge.Run(ctx)

	handler := api.New(services, logger)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: *readHeader,
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", *addr, err)
	}
	logger.Info("aegisd serving", "addr", ln.Addr().String(), "db", *dbPath, "snapshot_dir", *snapDir)

	errCh := make(chan error, 4)
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	// M4's two agent faces over the same services. They are optional so a deployment that
	// wants only REST is exactly what it was before, and a failing listener is reported
	// rather than logged and forgotten: an agent that cannot reach its interface must see
	// the daemon fail, not discover an empty socket.
	var mcpSrv *mcp.Server
	var mcpHTTP *http.Server
	if *mcpAddr != "" || *mcpStdio {
		mcpSrv = mcp.New(services, mcp.Options{Log: logger, StdioToken: *mcpToken})
		defer mcpSrv.Close()
	}
	if *mcpAddr != "" {
		mln, err := net.Listen("tcp", *mcpAddr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", *mcpAddr, err)
		}
		mcpHTTP = &http.Server{Handler: mcpSrv.HTTPHandler(), ReadHeaderTimeout: *readHeader}
		go func() {
			if err := mcpHTTP.Serve(mln); err != nil && err != http.ErrServerClosed {
				errCh <- fmt.Errorf("mcp listen: %w", err)
				return
			}
			errCh <- nil
		}()
		logger.Info("aegisd MCP over streamable HTTP", "addr", mln.Addr().String(), "tools", len(mcpSrv.Tools()))
	}
	if *mcpStdio {
		// Stdout belongs to the protocol from here: the logger already writes to stderr, and
		// nothing else in this process prints to stdout.
		go func() {
			if err := mcpSrv.Run(ctx, &sdk.StdioTransport{}); err != nil && ctx.Err() == nil {
				errCh <- fmt.Errorf("mcp stdio: %w", err)
			}
		}()
		logger.Info("aegisd MCP over stdio", "tools", len(mcpSrv.Tools()))
	}

	select {
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), *shutdownTTL)
	defer cancel()
	if mcpHTTP != nil {
		if err := mcpHTTP.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown mcp: %w", err)
		}
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	switch level {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}
