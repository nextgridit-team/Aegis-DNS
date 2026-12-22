// Command aegis-dns is the data-plane binary: it loads one validated config, starts
// the snapshot loader, the answer cache and the UDP/TCP listeners, and serves until a
// signal tells it to stop.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/querylog"
)

// errDrainOverrun makes the process exit non-zero when exchanges were still running at
// drain_timeout (D28(a)). Clients holding those exchanges get no answer.
var errDrainOverrun = fmt.Errorf("drain overrun: in-flight exchanges did not finish within drain_timeout")

// compilerVersion is stamped into the cold-start empty set as provenance; it is not a
// gate on which snapshots are accepted.
const compilerVersion = "0.1.0"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "aegis-dns: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "", "path to the config file")
	flag.Parse()
	if *configPath == "" {
		return fmt.Errorf("-config is required")
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	// Filesystem questions are answered once, here. A SIGHUP reload deliberately does
	// not repeat this: a reload must not fail because a mount blinked (D17(a)).
	if err := cfg.CheckEnvironment(); err != nil {
		return err
	}

	logger, levelVar := newLogger(cfg)
	slog.SetDefault(logger)

	// The query-log handoff is optional: dns.query_log_socket empty means this resolver keeps
	// only its DEBUG lines. A socket the process cannot even open is a startup failure, because
	// an operator who asked for the handoff must not silently get none.
	var sender *querylog.Sender
	if cfg.DNS.QueryLogSocket != "" {
		sender, err = querylog.NewSender(cfg.DNS.QueryLogSocket)
		if err != nil {
			return err
		}
		defer func() { _ = sender.Close() }()
		logger.Info("query log handoff", "socket", cfg.DNS.QueryLogSocket)
	}

	sink := newQueryLog(logger, cfg.Limits.EventSinkSize, sender)
	engine, rt, servers, err := assemble(cfg, logger, sink)
	rtc := &runtime{path: *configPath, cfg: cfg, level: levelVar}
	if err != nil {
		return err
	}
	defer func() { _ = rt.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The query log writes on its own goroutine; the answer path only ever appends to a
	// bounded channel, so a slow log cannot slow a query.
	go sink.Run(ctx)

	// Publish before serving: the loader's first poll compiles the cold-start empty set,
	// so no query is answered from a nil pointer (M1 3(e)).
	firstErr := error(nil)
	if _, err := engine.Reload(ctx); err != nil {
		firstErr = err
		logger.Warn("initial snapshot load refused", "error", err)
	}

	st, err := engine.Status(ctx)
	if err != nil {
		return err
	}
	if !st.Published {
		// Fail-closed (D24(a)): policy exists and could not be loaded, so the answer path
		// returns SERVFAIL with Detail "load_failed" for every query until a generation
		// publishes. We still bind: a resolver that refuses connections is an outage for
		// everything behind it, while SERVFAIL is an honest "I could not check".
		logger.Error("no snapshot could be published; answering SERVFAIL until one loads",
			"last_error", fmt.Sprint(firstErr), "load_errors", st.LoadErrors)
	}

	// M1 criterion 2: the snapshot directory is polled at snapshot.poll_interval for the
	// life of the process. A refused candidate keeps the previous generation serving and
	// is logged, never fatal.
	box := &tickbox{}
	gate := &reloadGate{}
	go poll(ctx, func() time.Duration { return rtc.current().Snapshot.PollInterval }, box, gate, engine, logger)

	// The probe channel, bound beside the query log on the runtime volume. It is started after the
	// first compile so the common case is a live set, and before the listeners so a management
	// plane that asks during start-up is told "nothing published yet" rather than finding no
	// socket at all.
	verifier := startVerification(ctx, cfg, engine, logger)
	if verifier != nil {
		defer func() { _ = verifier.Close() }()
	}

	var addrs []string
	for _, srv := range servers {
		bound, err := srv.Start(ctx)
		if err != nil {
			return fmt.Errorf("starting listeners: %w", err)
		}
		for _, a := range bound {
			addrs = append(addrs, a.String())
		}
	}
	logger.Info("serving",
		"instance", st.InstanceID, "generation", st.Generation, "ready", st.Ready,
		"published", st.Published, "listeners", fmt.Sprint(addrs),
		"listener_count", len(cfg.Listeners),
		"upstream_count", len(cfg.Upstreams),
		"route_count", len(cfg.Routes),
		"route_misses", st.RouteMisses, // read from the status; zero until queries are answered
		"client_bindings", len(cfg.Clients),
		"client_tags", len(engine.ClientTags()),
		"client_scopes", scopesString(engine.ScopedCoverage(cfg)),
		"route_scopes", routeScopesString(cfg),
		"cache_max_entries", cfg.Cache.MaxEntries,
		"cache_min_ttl", cfg.Cache.MinTTL.String(),
		"cache_max_ttl", cfg.Cache.MaxTTL.String(),
		"cache_negative_ttl", cfg.Cache.NegativeTTL.String(),
		"log_level", cfg.Log.Level,
		"poll_interval", cfg.Snapshot.PollInterval.String(),
		"config", cfg.String())

	logClientIdentity(logger, cfg, engine, st)

	// The heartbeat is the only live report of the data plane's counters: shed and dropped
	// numbers otherwise appear once, on the line written when the process exits.
	go heartbeat(ctx, func() time.Duration { return rtc.current().Limits.HeartbeatInterval },
		func(c context.Context) dataCounters { return collectCounters(c, engine, servers) }, logger)

	runErr := supervise(ctx, rtc, engine, rt, servers, box, gate, logger)
	logVerification(logger, verifier, cfg.DNS.VerifySocket)
	return runErr
}

// logClientIdentity states once, at start-up, what client identity is in force and what
// the coverage guard does and does not cover. It is a statement of behaviour, not a
// warning: a fresh process derives identity from its own file and has no previous index
// to compare, so the widening a SIGHUP refuses can be applied by a restart (D48). The
// counts are the D27(b) shape — how many bindings, how many distinct tags, and how many
// prefixes each scoped tag covers — so a restart that loses a binding is visible even
// though it is not refused.
func logClientIdentity(logger *slog.Logger, cfg config.Config, engine *dns.Engine, st dns.EngineStatus) {
	logger.Info("client identity derived from this config file; the coverage guard applies to reloads only, "+
		"because a fresh start has no previous identity to compare against",
		"generation", st.Generation,
		"published", st.Published,
		"client_bindings", len(cfg.Clients),
		"client_tags", len(engine.ClientTags()),
		"client_scopes", scopesString(engine.ScopedCoverage(cfg)))
}

// scopesString renders the per-tag prefix counts of the client scopes in force, e.g.
// "staff=1,guest=3", or "none" when no live rule is tag-scoped.
func scopesString(scopes []dns.TagCoverage) string {
	if len(scopes) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(scopes))
	for _, s := range scopes {
		parts = append(parts, fmt.Sprintf("%s=%d", s.Tag, len(s.Prefixes)))
	}
	return strings.Join(parts, ",")
}

// routeScopesString names the tag-route coverage in force: which tags are held to a
// scoped route, and which unscoped routes every other tag falls to (D49). It is the
// sentence that turns "this host stopped resolving after I added clients[]" into a log
// line: a tag listed here with unscoped=none has no default to fall back on, so a name
// its scoped routes do not cover is answered SERVFAIL.
func routeScopesString(cfg config.Config) string {
	var order []string
	byTag := make(map[string][]string, len(cfg.Clients))
	var unscoped []string
	for _, route := range cfg.Routes {
		if len(route.Clients) == 0 {
			unscoped = append(unscoped, route.ID)
			continue
		}
		for _, tag := range route.Clients {
			if _, seen := byTag[tag]; !seen {
				order = append(order, tag)
			}
			byTag[tag] = append(byTag[tag], route.ID)
		}
	}
	if len(order) == 0 && len(unscoped) == 0 {
		return "none"
	}
	sort.Strings(order)
	parts := make([]string, 0, len(order)+1)
	for _, tag := range order {
		parts = append(parts, tag+"="+strings.Join(byTag[tag], "+"))
	}
	if len(unscoped) == 0 {
		parts = append(parts, "unscoped=none")
	} else {
		parts = append(parts, "unscoped="+strings.Join(unscoped, "+"))
	}
	return strings.Join(parts, ",")
}

// runtime holds the config currently in force. SIGHUP swaps it; the packet path never
// reads it, so the swap needs no coordination with queries.
type runtime struct {
	mu    sync.RWMutex
	path  string
	cfg   config.Config
	level *slog.LevelVar
}

func (r *runtime) current() config.Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg
}

func (r *runtime) swap(c config.Config) {
	r.mu.Lock()
	r.cfg = c
	r.mu.Unlock()
}

// reloadGate serialises the SIGHUP path against the poll goroutine. D43's check reads
// the live generation and then authorises an identity swap; a publication landing
// between the two would let the pair disagree — the new universe with a generation that
// scopes a tag it no longer produces. Holding one mutex across both makes the check and
// the swap see the same generation.
type reloadGate struct{ mu sync.Mutex }

// dataCounters is what the data plane reports about itself. The heartbeat and the stop
// line carry the same fields, so a reader of either sees one shape.
//
// Every bound in limits maps to one of these numbers, which is the point: a bound whose
// counter appears only on the line written when the process exits cannot be watched while
// the process is still shedding.
type dataCounters struct {
	inflight     int
	shed         uint64
	tcpRetries   uint64
	unbound      uint64
	routeMisses  uint64
	eventDropped uint64
}

// collectCounters reads the live numbers. In-flight comes from the listeners because the
// engine does not own the semaphore; everything else comes from the engine's status, so
// the heartbeat and the management plane cannot disagree about them.
func collectCounters(ctx context.Context, engine *dns.Engine, servers []*dns.Server) dataCounters {
	var c dataCounters
	for _, srv := range servers {
		c.inflight += srv.Inflight()
		c.shed += srv.Shed()
		c.tcpRetries += srv.TCPRetries()
		c.unbound += srv.Unbound()
		c.routeMisses += srv.RouteMisses()
	}
	if st, err := engine.Status(ctx); err == nil {
		c.eventDropped = st.DroppedEvents
	}
	return c
}

// log writes the counters under one message, followed by any extra fields.
func (c dataCounters) log(logger *slog.Logger, msg string, extra ...any) {
	args := []any{"inflight", c.inflight, "inflight_shed", c.shed, "tcp_retries", c.tcpRetries,
		"unbound_queries", c.unbound, "route_misses", c.routeMisses, "event_dropped", c.eventDropped}
	logger.Info(msg, append(args, extra...)...)
}

// heartbeat publishes those counters once per limits.heartbeat_interval. The interval is
// read on every beat, so a SIGHUP that changes it takes effect without a restart.
//
// It is the live half of the answer to "is this host shedding queries?": the stop line
// says the same thing once, at the only moment an operator is no longer watching.
func heartbeat(ctx context.Context, interval func() time.Duration, sample func(context.Context) dataCounters, logger *slog.Logger) {
	for {
		d := interval()
		if d <= 0 {
			d = time.Second
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			sample(ctx).log(logger, "heartbeat")
		}
	}
}

// supervise owns the signal loop: SIGTERM/SIGINT drain within limits.drain_timeout and
// return cleanly; SIGHUP re-reads the config file.
func supervise(ctx context.Context, rt *runtime, engine *dns.Engine, r *router, servers []*dns.Server, box *tickbox, gate *reloadGate, logger *slog.Logger) error {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	for {
		select {
		case <-ctx.Done():
			cfg := rt.current()
			logger.Info("draining", "timeout", cfg.Limits.DrainTimeout)
			shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Limits.DrainTimeout)
			var overrun int
			for _, srv := range servers {
				if err := srv.Shutdown(shutdownCtx); err != nil {
					logger.Warn("drain did not finish cleanly", "error", err)
				}
				overrun += srv.Inflight()
			}
			cancel()

			// D28(a): the status reports what actually happened. Exchanges still running
			// at the deadline mean their clients get no answer and will time out, so the
			// process does not claim a clean stop.
			if overrun > 0 {
				logger.Error("drain_overrun", "inflight_at_deadline", overrun,
					"drain_timeout", cfg.Limits.DrainTimeout.String())
				return errDrainOverrun
			}
			// event_dropped is reported on every stop (D51): a sink that drops is allowed,
			// a sink that drops silently is not. The heartbeat carries the same numbers
			// while the process is still running.
			collectCounters(context.Background(), engine, servers).log(logger, "stopped")
			return nil

		case <-hup:
			reloadConfig(rt, engine, r, servers, box, gate, logger)
		}
	}
}

// reloadConfig re-reads the config file and applies what this process can apply without
// rebinding sockets. What it cannot apply is named in the log, never silently skipped.
//
// It applies the config in one step or not at all: every refusal below returns before
// the first field is swapped, so a refused reload leaves the previous config, the
// previous identity and the previous generation live together.
func reloadConfig(rt *runtime, engine *dns.Engine, r *router, servers []*dns.Server, box *tickbox, gate *reloadGate, logger *slog.Logger) {
	next, err := config.Load(rt.path)
	if err != nil {
		logger.Warn("SIGHUP: config reload refused; previous config still in force", "error", err)
		return
	}

	// D46: a reload may narrow enforcement, never widen it. For every tag the live
	// generation scopes, the addresses that resolve to that tag now must still resolve
	// to it after the edit; any loss refuses the whole reload, because those hosts would
	// quietly lose the rules that apply to them. The gate keeps a publication from
	// interleaving with the check-and-swap below.
	prev := rt.current()
	gate.mu.Lock()
	defer gate.mu.Unlock()

	if losses := engine.CoverageLoss(prev, next); len(losses) > 0 {
		logger.Warn("SIGHUP: config reload refused; previous config, identity and generation still in force",
			"error", coverageError(losses))
		return
	}

	// CheckEnvironment is deliberately not called on reload (D17(a)).
	restart := restartPaths(prev, next)
	rt.swap(next)
	engine.SetRestartRequired(restart)

	// Apply the reloadable subset to the components that consume it (D25(a)).
	box.reset(next.Snapshot.PollInterval)
	if rt.level != nil {
		rt.level.Set(levelFor(next.Log.Level))
	}
	if err := r.Rebuild(next); err != nil {
		logger.Warn("SIGHUP: upstreams not applied; previous routing still in force", "error", err)
	}

	// Client identity before the snapshot reload: the new index must be in force
	// when a generation is compiled, or the compile runs against the previous tag
	// universe and refuses (or accepts) the wrong scoped rules.
	idx := dns.NewClientIndex(next.Clients)
	applyClientIdentity(idx, engine, servers)
	logger.Info("SIGHUP: client identity applied", "tags", fmt.Sprint(idx.Tags()))

	if len(restart) > 0 {
		logger.Info("SIGHUP: config reloaded; these sections need a restart to take effect",
			"requires_restart", fmt.Sprint(restart))
	} else {
		logger.Info("SIGHUP: config reloaded")
	}

	// Rule generations are reloaded independently of the config.
	if gen, err := engine.Reload(context.Background()); err != nil {
		logger.Warn("snapshot reload refused; previous generation still serving", "generation", gen, "error", err)
	} else {
		logger.Info("snapshot reloaded", "generation", gen)
	}
}

// coverageError is D46's refusal message: which tag lost which addresses, and the ways
// out. Both remedies are named because neither is discoverable from the symptom — blocked
// questions simply starting to resolve, or reaching the wrong upstream. Routes may be
// what a tag is scoped by, so the message names them alongside rules.
func coverageError(losses []dns.TagCoverage) error {
	parts := make([]string, 0, len(losses))
	for _, l := range losses {
		prefixes := make([]string, 0, len(l.Prefixes))
		for _, p := range l.Prefixes {
			prefixes = append(prefixes, p.String())
		}
		parts = append(parts, fmt.Sprintf("%s from client tag %q", strings.Join(prefixes, ", "), l.Tag))
	}
	return fmt.Errorf("clients[] would stop resolving %s, so the rules and routes scoped to those tags would "+
		"no longer apply to those addresses; restore the binding, or publish a generation that no longer "+
		"scopes the tag to those addresses and remove the tag from the routes that name it",
		strings.Join(parts, "; "))
}

// restartPaths names the config paths a reload cannot apply, as dotted paths (D24(b)).
// It is derived field by field so a test can assert the exact string.
func restartPaths(prev, next config.Config) []string {
	var out []string

	if len(prev.Listeners) != len(next.Listeners) {
		out = append(out, "listeners")
	} else {
		for i := range prev.Listeners {
			a, b := prev.Listeners[i], next.Listeners[i]
			if a.Address != b.Address {
				out = append(out, fmt.Sprintf("listeners[%d].address", i))
			}
			if a.Protocol != b.Protocol {
				out = append(out, fmt.Sprintf("listeners[%d].protocol", i))
			}
			if a.UDPSize != b.UDPSize {
				out = append(out, fmt.Sprintf("listeners[%d].udp_size", i))
			}
		}
	}
	// D26(b): cache bounds are restart-required. Rebuilding a live cache would turn a
	// settings change into an availability event for every warm name while buying no
	// security — the entries were validated against policy when inserted.
	if prev.Cache.MaxEntries != next.Cache.MaxEntries {
		out = append(out, "cache.max_entries")
	}
	if prev.Cache.MinTTL != next.Cache.MinTTL {
		out = append(out, "cache.min_ttl")
	}
	if prev.Cache.MaxTTL != next.Cache.MaxTTL {
		out = append(out, "cache.max_ttl")
	}
	if prev.Cache.NegativeTTL != next.Cache.NegativeTTL {
		out = append(out, "cache.negative_ttl")
	}
	if prev.Limits.MaxInflight != next.Limits.MaxInflight {
		out = append(out, "limits.max_inflight")
	}
	// Both handoff sockets are bound once, at start-up: rebinding a live one would drop the
	// records or the probes in flight between the two processes for the length of the swap,
	// which is an availability event bought for no safety. Named here so the operator learns it
	// from the reload line rather than from a socket that never moved.
	if prev.DNS.VerifySocket != next.DNS.VerifySocket {
		out = append(out, "dns.verify_socket")
	}
	return out
}

// tickbox owns the poll ticker so a SIGHUP can re-arm it immediately (D25(a)).
// Re-arming inside the tick handler would wait for the OLD period to elapse — up to a
// minute when an operator shortens poll_interval to pick up a generation sooner.
type tickbox struct {
	mu sync.Mutex
	t  *time.Ticker
}

func (b *tickbox) reset(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.t == nil {
		// A SIGHUP can arrive before the poller's first tick; there is nothing to
		// re-arm yet, and the poller will start on the interval it is given.
		return
	}
	b.t.Reset(d)
}

// poll drives the loader's ticker. It is the only periodic reader of the snapshot
// directory, so its interval comes from the config rather than a constant. Each tick
// takes the reload gate: a publication must not land between D43's check and the
// identity swap that check authorises.
func poll(ctx context.Context, every func() time.Duration, box *tickbox, gate *reloadGate, engine *dns.Engine, logger *slog.Logger) {
	ticker := time.NewTicker(every())
	box.mu.Lock()
	box.t = ticker
	box.mu.Unlock()
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			gate.mu.Lock()
			gen, err := engine.Reload(ctx)
			gate.mu.Unlock()
			if err != nil {
				logger.Warn("snapshot reload refused; previous generation still serving",
					"generation", gen, "error", err)
			}
		}
	}
}

// assemble builds the runtime from the validated config. Every bound comes from the
// file: no literals for cache sizes or pool sizes.
func assemble(cfg config.Config, logger *slog.Logger, sink dns.EventSink) (*dns.Engine, *router, []*dns.Server, error) {
	// The config must not assert a capability this build lacks (the D14
	// class). Routing, client identity and the management surfaces are not wired, so a
	// file that depends on them is refused rather than quietly served without them.
	if err := checkWired(cfg); err != nil {
		return nil, nil, nil, err
	}
	rt, err := newRouter(cfg)
	if err != nil {
		return nil, nil, nil, err
	}

	loader, err := dns.NewLoader(cfg.Snapshot.Dir, cfg.Snapshot.MaxCandidates, cfg.Snapshot.MaxBytes, compilerVersion)
	if err != nil {
		return nil, nil, nil, err
	}
	engine, err := dns.NewEngine(hostname(), loader)
	if err != nil {
		return nil, nil, nil, err
	}

	// Cache bounds come from the file, never from literals.
	cache := dns.NewCache(cfg.Cache.MaxEntries, cfg.Cache.MinTTL, cfg.Cache.MaxTTL, cfg.Cache.NegativeTTL)

	var servers []*dns.Server
	for _, listener := range cfg.Listeners {
		opts := dns.ServerOptions{
			LoadState:     engine.LoadState,
			Addr:          listener.Address,
			UDPSize:       listener.UDPSize,
			ReadTimeout:   listener.ReadTimeout,
			WriteTimeout:  listener.WriteTimeout,
			MaxInflight:   cfg.Limits.MaxInflight,
			MaxTCPQueries: listener.MaxTCPQueries,
			Cache:         cache,
		}
		switch listener.Protocol {
		case "udp":
			opts.Protocol = dns.ProtoUDP
		case "tcp":
			opts.Protocol = dns.ProtoTCP
		default:
			return nil, nil, nil, fmt.Errorf("listener %q: unsupported protocol %q", listener.Name, listener.Protocol)
		}
		srv, err := dns.NewServer(opts, engine.SetSource(), rt, sink)
		if err != nil {
			return nil, nil, nil, err
		}
		servers = append(servers, srv)
	}
	if len(servers) == 0 {
		return nil, nil, nil, fmt.Errorf("config: no listeners")
	}
	// One index for the listener, the management path and the compiler's tag universe,
	// so a source is resolved once and a scope can only name a tag that exists.
	applyClientIdentity(dns.NewClientIndex(cfg.Clients), engine, servers)
	if sink != nil {
		engine.SetEventDropped(sink.Dropped)
	}
	// EngineStatus renders the listener's own counters (criterion 6 evidence).
	engine.SetPacketCounters(func() dns.PacketCounters {
		var c dns.PacketCounters
		for _, srv := range servers {
			c.Shed += srv.Shed()
			c.TCPRetries += srv.TCPRetries()
			c.Unbound += srv.Unbound()
			c.RouteMisses += srv.RouteMisses()
		}
		return c
	})
	logger.Debug("assembled", "listeners", len(servers), "cache_entries", cfg.Cache.MaxEntries)
	return engine, rt, servers, nil
}

// applyClientIdentity installs one client index everywhere a tag is produced or
// validated: the listener resolves with it, the management path resolves with it, and
// the loader compiles scoped rules against its tag list. One object, so a rule can
// only be scoped to a tag some source can actually carry; a reload calls this with a
// freshly built index, and nothing is edited in place (D38(b), D41).
func applyClientIdentity(idx *dns.ClientIndex, engine *dns.Engine, servers []*dns.Server) {
	engine.SetClientTags(idx.Tags())
	engine.SetClientTagSource(idx.TagFor)
	for _, srv := range servers {
		srv.SetClientResolve(idx.Resolve)
	}
}

// checkWired refuses a config whose declared capabilities this build does not perform.
func checkWired(cfg config.Config) error {
	def := config.Default()
	if cfg.Policy != def.Policy {
		return fmt.Errorf("config: policy differs from the default, but approval and verification are not implemented in this build")
	}
	if cfg.Auth != def.Auth {
		return fmt.Errorf("config: auth differs from the default, but authentication is not implemented in this build")
	}
	if cfg.API != def.API {
		return fmt.Errorf("config: api differs from the default, but the REST/MCP surface is not implemented in this build")
	}
	return nil
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "aegis-dns"
	}
	return h
}

func newLogger(cfg config.Config) (*slog.Logger, *slog.LevelVar) {
	lv := &slog.LevelVar{}
	lv.Set(levelFor(cfg.Log.Level))
	opts := &slog.HandlerOptions{Level: lv}
	if cfg.Log.Format == "text" {
		return slog.New(slog.NewTextHandler(os.Stdout, opts)), lv
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts)), lv
}

func levelFor(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}
