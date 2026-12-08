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

	"github.com/nextgridit-team/aegis-dns/internal/api"
	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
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
		logLevel    = flag.String("log-level", "info", "debug | info | warn | error")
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
		Idempotency:        store,
		MaxPageSize:        *maxPage,
		MaxTempTTL:         *maxTemp,
		Now:                now,
		CompilerVersion:    *compiler,
		BootstrapLocalOnly: *localBoot,
	})
	if err != nil {
		return err
	}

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

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
			return
		}
		errCh <- nil
	}()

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
