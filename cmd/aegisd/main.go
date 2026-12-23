// Command aegisd is the management plane: it serves the REST API over one app.Services and
// owns the credential, policy, feed and audit stores. It is deliberately a separate process
// from aegis-dns, so stopping it cannot stop resolution (M1 criterion 7, D53).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nextgridit-team/aegis-dns/internal/api"
	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/detection"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/events/feedbridge"
	"github.com/nextgridit-team/aegis-dns/internal/expirysweep"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/mcp"
	"github.com/nextgridit-team/aegis-dns/internal/querylog"
	"github.com/nextgridit-team/aegis-dns/internal/querylog/drain"
	"github.com/nextgridit-team/aegis-dns/internal/retention"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
	"github.com/nextgridit-team/aegis-dns/internal/verify"
	"github.com/nextgridit-team/aegis-dns/internal/web"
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
	env := &envReader{}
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
		webAddr    = flag.String("web-addr", "", "serve the read-only dashboard on this address (empty = off; loopback by default when set)")
		mcpStdio   = flag.Bool("mcp-stdio", false, "also serve MCP over stdin/stdout; logs go to stderr so stdout stays protocol")
		mcpToken   = flag.String("mcp-token", os.Getenv("AEGIS_MCP_TOKEN"), "credential a stdio MCP session acts as (env AEGIS_MCP_TOKEN)")
		eventCap   = flag.Int("event-capacity", events.DefaultCapacity, "event retrieval window, in events")
		staleEvery = flag.Duration("stale-interval", feedbridge.DefaultInterval,
			"how often the stale emitter is evaluated and its verdicts published")
		expiryEvery = flag.Duration("expiry-interval", config.Default().Limits.ExpirySweepInterval,
			"how often expired temporary policies are announced as policy.expired")

		// The management plane's end of the query-log handoff. The resolver sends; this binds,
		// so an empty path here means no query log is being received at all.
		queryLogSocket = flag.String("query-log-socket", config.Default().DNS.QueryLogSocket,
			"AF_UNIX datagram socket to receive query-log records on (empty = off)")
		queryLogBuffer = flag.Int("query-log-buffer", querylog.DefaultBuffer,
			"records buffered between the receiver and the query-log writer")

		// The management plane's end of the verification channel: the resolver binds, this asks.
		// An empty path means no probe can be made at all, which the API reports per probe rather
		// than at start-up — aegisd must serve reads and writes even while the resolver restarts.
		verifySocket = flag.String("verify-socket", config.Default().DNS.VerifySocket,
			"AF_UNIX datagram socket the resolver answers policy probes on (empty = no verification)")
		verifyTTL = flag.Duration("verify-timeout", verify.DefaultTimeout,
			"how long one policy probe may wait for the resolver's answer")

		// Retention. The windows are how long recorded queries, audit entries and closed
		// findings are kept; an audit window of zero keeps audit entries for ever, which is
		// the default because pruning the record of who changed what is an operator's
		// decision. The finding window has no zero: a finding names a client, and a store
		// that names clients does not keep them for ever by default. Each flag has an
		// environment form because the shipped deployment configures the process through
		// the compose environment, and a flag spelled out in a compose file is a setting an
		// operator cannot change without editing the file.
		retentionQueries = flag.Duration("retention-query-window",
			env.duration("AEGIS_RETENTION_QUERY_WINDOW", retention.DefaultPolicy().QueryWindow),
			"how long a recorded query is kept (env AEGIS_RETENTION_QUERY_WINDOW)")
		retentionAudit = flag.Duration("retention-audit-window",
			env.duration("AEGIS_RETENTION_AUDIT_WINDOW", retention.DefaultPolicy().AuditWindow),
			"how long an audit entry is kept; 0 never prunes (env AEGIS_RETENTION_AUDIT_WINDOW)")
		retentionFindings = flag.Duration("detection-finding-window",
			env.duration("AEGIS_DETECTION_FINDING_WINDOW", retention.DefaultPolicy().FindingWindow),
			"how long a closed finding is kept, counted from when it closed (env AEGIS_DETECTION_FINDING_WINDOW)")
		retentionEvery = flag.Duration("retention-interval",
			env.duration("AEGIS_RETENTION_INTERVAL", retention.DefaultPolicy().SweepInterval),
			"how often a retention pass runs (env AEGIS_RETENTION_INTERVAL)")
		retentionBatch = flag.Int("retention-batch",
			env.integer("AEGIS_RETENTION_BATCH", retention.DefaultPolicy().BatchSize),
			"most rows one retention pass removes from one table (env AEGIS_RETENTION_BATCH)")

		// External evidence intake. Every knob is a bound on what another system may
		// push into this one, and every bound has an environment form because the
		// shipped deployment configures the process through the compose environment.
		// The rate is per credential, so one noisy submitter is one counter in the
		// status read, not a fleet-wide slowdown; the window is counted from stored_at,
		// this product's clock, so a source with a broken clock cannot extend how long
		// its records are kept.
		evidenceBatch = flag.Int("evidence-max-batch",
			env.integer("AEGIS_EVIDENCE_MAX_BATCH", app.DefaultEvidencePolicy().MaxBatch),
			"most records one evidence request may carry (env AEGIS_EVIDENCE_MAX_BATCH)")
		evidenceEntities = flag.Int("evidence-max-entities",
			env.integer("AEGIS_EVIDENCE_MAX_ENTITIES", app.DefaultEvidencePolicy().MaxEntities),
			"most typed values one evidence record may name (env AEGIS_EVIDENCE_MAX_ENTITIES)")
		evidenceRate = flag.Int("evidence-rate-per-minute",
			env.integer("AEGIS_EVIDENCE_RATE_PER_MINUTE", app.DefaultEvidencePolicy().RatePerMinute),
			"sustained evidence records per credential per minute (env AEGIS_EVIDENCE_RATE_PER_MINUTE)")
		evidenceSkew = flag.Duration("evidence-clock-skew",
			env.duration("AEGIS_EVIDENCE_CLOCK_SKEW", app.DefaultEvidencePolicy().ClockSkew),
			"how far ahead of the receiving clock an evidence timestamp may run (env AEGIS_EVIDENCE_CLOCK_SKEW)")
		evidenceTolerance = flag.Duration("evidence-correlation-tolerance",
			env.duration("AEGIS_EVIDENCE_CORRELATION_TOLERANCE", app.DefaultEvidencePolicy().CorrelationTolerance),
			"how far an evidence record may sit from a finding and still count as context (env AEGIS_EVIDENCE_CORRELATION_TOLERANCE)")
		evidenceRetention = flag.Duration("evidence-retention-window",
			env.duration("AEGIS_EVIDENCE_RETENTION_WINDOW", retention.DefaultPolicy().EvidenceWindow),
			"how long an evidence record is kept, counted from when it was stored (env AEGIS_EVIDENCE_RETENTION_WINDOW)")

		// Detection. The pass reads the query log the drain already committed, so every
		// knob here is a bound on the pass's own work, and none of them can delay the
		// drain or the resolver: how often a pass starts, how many rows one reads, how
		// many rows a restart's replay reads, and how much per-client and per-domain
		// state the detectors keep. Off stops the pass; the status read still reports
		// the configuration.
		detectionEnabled = flag.Bool("detection-enabled",
			env.bool("AEGIS_DETECTION_ENABLED", detection.DefaultConfig().Enabled),
			"run the behavioural detector pass (env AEGIS_DETECTION_ENABLED)")
		detectionEvery = flag.Duration("detection-interval",
			env.duration("AEGIS_DETECTION_INTERVAL", detection.DefaultConfig().Interval),
			"how often a detector pass starts (env AEGIS_DETECTION_INTERVAL)")
		detectionBatch = flag.Int("detection-batch",
			env.integer("AEGIS_DETECTION_BATCH", detection.DefaultConfig().Batch),
			"most recorded queries one detector pass reads (env AEGIS_DETECTION_BATCH)")
		detectionWarmup = flag.Int("detection-warmup-rows",
			env.integer("AEGIS_DETECTION_WARMUP_ROWS", detection.DefaultConfig().WarmupRows),
			"most rows a restart's state replay reads (env AEGIS_DETECTION_WARMUP_ROWS)")
		detectionMaxClients = flag.Int("detection-max-clients",
			env.integer("AEGIS_DETECTION_MAX_CLIENTS", detection.DefaultConfig().MaxClients),
			"per-client state entries the detectors keep (env AEGIS_DETECTION_MAX_CLIENTS)")
		detectionMaxDomains = flag.Int("detection-max-domains",
			env.integer("AEGIS_DETECTION_MAX_DOMAINS", detection.DefaultConfig().MaxDomains),
			"per-domain state entries the detectors keep (env AEGIS_DETECTION_MAX_DOMAINS)")
		detectionQuiet = flag.Duration("detection-quiet-close",
			env.duration("AEGIS_DETECTION_QUIET_CLOSE", detection.DefaultConfig().QuietClose),
			"how long a finding's behaviour must stay away before the finding closes itself (env AEGIS_DETECTION_QUIET_CLOSE)")
		detectionUpdateWindow = flag.Duration("detection-update-event-window",
			env.duration("AEGIS_DETECTION_UPDATE_EVENT_WINDOW", detection.DefaultConfig().UpdateEventWindow),
			"how often one finding may announce finding.updated, however often its behaviour repeats (env AEGIS_DETECTION_UPDATE_EVENT_WINDOW)")
		detectorSettings = registerDetectorFlags(env)

		// The resolver's own configuration file, read here for one reason: its clients[]
		// bindings are the only description of which client tags exist and which binding id
		// produces each. Publishing a scoped rule needs that universe, and a second copy of
		// it in this process's flags would drift from the file the resolver actually binds.
		// Empty means this deployment describes no client identity, and a scoped request is
		// then refused with this flag's name rather than accepted and dropped.
		resolverConfig = flag.String("resolver-config", "",
			"path to the resolver's configuration file; its clients[] bindings define the client tags a policy may be scoped to (empty = no client scope)")
	)
	// A malformed environment value is refused here, before anything is opened or pruned.
	if err := env.err(); err != nil {
		return err
	}
	flag.Parse()
	if *snapDir == "" {
		return fmt.Errorf("-snapshot-dir is required")
	}
	// sockaddr_un carries 108 bytes including the NUL; a longer path fails at bind with EINVAL,
	// which reads like a kernel bug rather than a typo. Say which it is — and ask the same
	// function the config loader asks, because aegisd takes these paths from flags as well as
	// from a config file, and the verification channel's bound is not the path alone: it is the
	// path and the address its asker derives beside it. A raw length check here used to admit a
	// 103-byte path whose requester address is 126 bytes, which the loader refuses and the kernel
	// then refuses at bind in this process.
	if err := unixgram.PathFits(*queryLogSocket); err != nil {
		return fmt.Errorf("-query-log-socket %q: %w", *queryLogSocket, err)
	}
	if err := unixgram.VerificationPathFits(*verifySocket); err != nil {
		return fmt.Errorf("-verify-socket %q: %w", *verifySocket, err)
	}
	if *verifyTTL <= 0 {
		return fmt.Errorf("-verify-timeout must be positive, got %s", *verifyTTL)
	}

	// The retention policy, validated once at start-up. It is refused here rather than on the
	// first tick: a window that does not apply leaves a table growing, and one applied by
	// mistake deletes rows nobody agreed to lose.
	policy := retention.Policy{
		QueryWindow:    *retentionQueries,
		AuditWindow:    *retentionAudit,
		FindingWindow:  *retentionFindings,
		EvidenceWindow: *evidenceRetention,
		SweepInterval:  *retentionEvery,
		BatchSize:      *retentionBatch,
	}
	if err := policy.Validate(); err != nil {
		return err
	}

	// The detector runtime's configuration, validated once at start-up for the same
	// reason as the retention policy: a bound that does not apply is a pass that runs
	// unbounded, and that failure belongs at start-up, not on the first tick.
	detectionCfg := detection.Config{
		Enabled:           *detectionEnabled,
		Interval:          *detectionEvery,
		Batch:             *detectionBatch,
		WarmupRows:        *detectionWarmup,
		MaxClients:        *detectionMaxClients,
		MaxDomains:        *detectionMaxDomains,
		QuietClose:        *detectionQuiet,
		UpdateEventWindow: *detectionUpdateWindow,
	}
	if err := detectionCfg.Validate(); err != nil {
		return err
	}
	if policy.FindingWindow < detectionCfg.QuietClose {
		return fmt.Errorf("-detection-finding-window %s must be at least -detection-quiet-close %s: "+
			"a finding that needs that long to close cannot be kept for less", policy.FindingWindow, detectionCfg.QuietClose)
	}
	registeredDetectors, err := detectorSettings.build(detectionCfg)
	if err != nil {
		return err
	}

	logger := newLogger(*logLevel)
	slog.SetDefault(logger)

	// The client vocabulary, read before anything is served and before the store is opened:
	// a named file that cannot be read, does not parse, or declares no binding is a start-up
	// failure naming the file, not a refusal an operator meets on every publish.
	clients := config.ClientIdentity{}
	// evidenceClients is the same file's bindings as the index the resolver applies, so a
	// submitted client entity stamps the same client the answer path would stamp for the
	// same address. No file means no bindings, and no address resolves.
	var evidenceClients []config.ClientBinding
	if *resolverConfig != "" {
		loaded, bindings, err := config.LoadClients(*resolverConfig)
		if err != nil {
			return fmt.Errorf("-resolver-config: %w", err)
		}
		clients = loaded
		evidenceClients = bindings
		logger.Info("client scope", "resolver_config", *resolverConfig,
			"tags", fmt.Sprint(clients.Tags()), "bindings", len(clients.IDs()))
	} else {
		logger.Info("client scope: none declared (-resolver-config is empty); a policy scoped to a client tag " +
			"or naming client_ids will be refused")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := storage.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	if err := store.Migrate(ctx); err != nil {
		return err
	}

	now := func() time.Time { return time.Now().UTC() }
	comp := ingest.NewCompiler(store, *snapDir, *compiler, clients, now)
	fetcher := ingest.NewFetcher(*compiler)
	syncer := ingest.NewSyncer(store, fetcher, adapterFor, now)
	manager := auth.NewManager(store, *pepper, now)

	// The event bus is the process's own: the stale emitter publishes into it, the REST
	// stream and the MCP subscription read from it, and it is bounded so a subscriber that
	// stops reading loses events instead of growing the process (M4 criterion 6).
	bus := events.NewBus(*eventCap)
	defer bus.Close()

	// The query-log handoff, management side: bind, receive into a bounded buffer, and let the
	// drainer write query_log a batch per transaction. A bind failure is fatal — a management
	// plane that cannot receive the log has no query log, and a silent one would show up a day
	// later as Stats answering zeros.
	var queryLogDropped func() int64
	if *queryLogSocket != "" {
		rcvr, err := querylog.Listen(*queryLogSocket, *queryLogBuffer, logger)
		if err != nil {
			// Fatal, not silent: no bind means no query log at all, and an operator who asked
			// for one must hear about it at startup rather than find an empty table later.
			return fmt.Errorf("%w (check that the directory exists and this process may write it, or pass -query-log-socket)", err)
		}
		defer func() { _ = rcvr.Close() }()
		go rcvr.Run(ctx)
		go drain.Run(ctx, drain.Options{
			Sink:     rcvr.Sink(),
			Recorder: store,
			Batch:    drain.DefaultBatch,
			Flush:    drain.DefaultFlush,
			Deadline: drain.DefaultDeadline,
			Log:      logger,
		})
		queryLogDropped = func() int64 { return int64(rcvr.Sink().Dropped()) }
		logger.Info("query log ingest", "socket", *queryLogSocket, "buffer", *queryLogBuffer)
	}

	// The verification channel, management side. A bind failure of this process's own address is
	// fatal (it is this process's own volume), but a resolver that is not there is not: an absent
	// engine has to be a per-probe failure with a counter, because aegisd must keep serving while
	// aegis-dns restarts, and a start-up check here would only prove the two started in some order.
	var prober *verify.Client
	var verifyCounters func() (answered, failed, dropped int64)
	if *verifySocket != "" {
		prober, err = verify.NewClient(*verifySocket, *verifyTTL, logger)
		if err != nil {
			return err
		}
		defer func() { _ = prober.Close() }()
		verifyCounters = func() (int64, int64, int64) {
			return int64(prober.Answered()), int64(prober.Failed()), int64(prober.Dropped())
		}
		logger.Info("verification channel", "socket", *verifySocket, "timeout", verifyTTL.String())
	}

	// The detector runtime. It reads rows the drain already committed, through the
	// storage seam only, in its own goroutine; nothing in the answer or ingest path waits
	// on it. What a pass finds is stored for an operator to read, and announced on the bus
	// at the pace the update gate allows; nothing here acts on it.
	detectors := &detection.Runtime{
		Rows:      store,
		Cursor:    store,
		Findings:  store,
		Events:    bus,
		Memory:    store,
		Dropped:   queryLogDropped,
		Detectors: registeredDetectors,
		Config:    detectionCfg,
		Now:       now,
		Log:       logger,
	}

	deps := app.Deps{
		Feeds:           store,
		Policies:        store,
		Audit:           store,
		Queries:         store,
		Tokens:          store,
		System:          store,
		Publisher:       comp,
		Syncer:          syncer,
		Auth:            manager,
		Bus:             bus,
		Idempotency:     store,
		Approvals:       store,
		Findings:        store,
		Webhooks:        store,
		Evidence:        store,
		EvidenceClients: dns.NewClientIndex(evidenceClients),
		EvidencePolicy: app.EvidencePolicy{
			MaxBatch:             *evidenceBatch,
			MaxEntities:          *evidenceEntities,
			RatePerMinute:        *evidenceRate,
			ClockSkew:            *evidenceSkew,
			CorrelationTolerance: *evidenceTolerance,
		},
		Retention: store,
		RetentionPolicy: app.RetentionPolicy{
			QueryWindow:   policy.QueryWindow,
			AuditWindow:   policy.AuditWindow,
			FindingWindow: policy.FindingWindow,
			SweepInterval: policy.SweepInterval,
			BatchSize:     policy.BatchSize,
		},
		MaxPageSize:        *maxPage,
		MaxTempTTL:         *maxTemp,
		ApprovalTTL:        *approvalTTL,
		Now:                now,
		CompilerVersion:    *compiler,
		Clients:            clients,
		BootstrapLocalOnly: *localBoot,
		QueryLogDropped:    queryLogDropped,
		VerifyCounters:     verifyCounters,
		Detection:          detectors,
	}
	if prober != nil {
		deps.Prober = prober
	}
	services, err := app.New(deps)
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

	// Expiry is announced, never enacted in the lifecycle columns: the sweep publishes
	// policy.expired once per expired temporary row and records the marker, and the row still
	// reads active because `state` has exactly one writer and this is not it.
	//
	// The enforcement half: once the marker is about to be written, the data plane has
	// to stop serving the policy, so the sweep asks the service layer for one new generation
	// per tick. Without that request an expired row would be announced forever and enforced
	// forever, which is the finding this wiring closes.
	sweeper := &expirysweep.Sweeper{
		Store:       store,
		Bus:         bus,
		Republisher: app.NewRepublisher(deps),
		Interval:    *expiryEvery,
		Now:         now,
		Log:         logger,
	}
	go sweeper.Run(ctx)
	go app.NewMarkExpirer(deps, logger).Run(ctx, *expiryEvery)

	// Retention. The policy is validated before the first pass, not on it: a window that would
	// prune the audit log before the queries it records, or a window of zero on the query log,
	// is a start-up error naming the setting rather than a prune nobody agreed to.
	pruner := &retention.Sweeper{Store: store, Bus: bus, Policy: policy, Now: now, Log: logger}
	if err := pruner.Policy.Validate(); err != nil {
		return err
	}
	go pruner.Run(ctx)

	// Detection runs beside the sweeps, on its own cursor through the same query log.
	// Its start-up reads the durable position and replays state behind it; if the
	// position cannot be read the runtime refuses to run rather than reprocess
	// everything, and the refusal is visible in the status read.
	go detectors.Run(ctx)

	// Webhook delivery: a subscription surface over the same bus. The engine consumes
	// events into the delivery table and delivers from it, so an endpoint that is slow or
	// dead spends its own retry budget and never blocks the bus, the REST stream or the MCP
	// subscription. There is no flag to disable it: with no subscriptions registered the
	// engine costs one subscription on the bus and a poll every few seconds, and a
	// "webhooks disabled" mode is a silent no-delivery an operator discovers weeks later.
	startWebhookEngine(ctx, store, bus, logger)
	handler := api.New(services, logger, mcp.ToolInfos)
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

	// The dashboard is a management face like MCP: off unless an operator names an address, and
	// a listener that cannot bind is a start-up failure rather than a page nobody can reach. It
	// is read-only and carries no credential of its own, which is why it is never on by default.
	var webHTTP *http.Server
	var dash *web.Server
	if *webAddr != "" {
		dashAddr, err := web.ListenAddress(*webAddr)
		if err != nil {
			return err
		}
		dash, err = web.New(services.Queries, services.Policies, services.Findings, services.Events, logger)
		if err != nil {
			return err
		}
		wln, err := net.Listen("tcp", dashAddr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", dashAddr, err)
		}
		webHTTP = &http.Server{Handler: dash.Handler(), ReadHeaderTimeout: *readHeader}
		go func() {
			if err := webHTTP.Serve(wln); err != nil && err != http.ErrServerClosed {
				errCh <- fmt.Errorf("dashboard listen: %w", err)
				return
			}
			errCh <- nil
		}()
		if web.Exposed(dashAddr) {
			// The page carries no credential: whoever can reach the listener reads blocked names
			// and policy text. Saying so once at start-up is the difference between a deliberate
			// choice and a flag whose meaning the operator misread.
			logger.Warn("dashboard reachable beyond this host and carries no credential of its own",
				"addr", dashAddr,
				"advice", "put it behind an authenticating proxy, or bind loopback instead")
		}
		logger.Info("aegisd dashboard", "addr", wln.Addr().String())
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
	// The dashboard's streams outlive a request until something tells them to stop, so Close
	// comes before every server shutdown rather than between them: a failure shutting down one
	// face must not leave the next one waiting out the deadline on an idle tab.
	if dash != nil {
		dash.Close()
	}
	if mcpHTTP != nil {
		if err := mcpHTTP.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown mcp: %w", err)
		}
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if webHTTP != nil {
		if err := webHTTP.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown dashboard: %w", err)
		}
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

// envReader reads settings out of the environment for flag defaults. Flag defaults are
// evaluated before the arguments are parsed, so a malformed value cannot be returned from where
// it is read; the reader collects them and run refuses the first one before the store is opened,
// naming the variable. That ordering matters: a deployment whose audit window failed to parse
// must not start on the default and prune what the operator meant to keep.
type envReader struct{ errs []error }

func (e *envReader) duration(name string, def time.Duration) time.Duration {
	raw := os.Getenv(name)
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		e.errs = append(e.errs, fmt.Errorf("%s %q: %w", name, raw, err))
		return def
	}
	return d
}

func (e *envReader) integer(name string, def int) int {
	raw := os.Getenv(name)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		e.errs = append(e.errs, fmt.Errorf("%s %q: %w", name, raw, err))
		return def
	}
	return n
}

func (e *envReader) bool(name string, def bool) bool {
	raw := os.Getenv(name)
	if raw == "" {
		return def
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		e.errs = append(e.errs, fmt.Errorf("%s %q: %w", name, raw, err))
		return def
	}
	return b
}

func (e *envReader) err() error { return errors.Join(e.errs...) }
