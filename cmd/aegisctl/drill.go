package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The drill is the M5 acceptance proof and the reference responder workflow in one
// program. It brings up its own scratch instance — a stub upstream, aegisd and
// aegis-dns on loopback ports under a run directory — drives the incident through the
// shipped surfaces, prints one report line per asserted fact, and tears the instance
// down on success, on failure and on interrupt.
//
// It lives under cmd/ rather than scripts/ because the workflow is a sequence of typed
// REST and MCP calls whose answers decide the next step; a shell harness would spend
// more lines parsing JSON than asserting, and could not reuse the client's error
// vocabulary. `aegisctl drill` is also the same binary an operator already has.
//
// Nothing here runs in `go test ./...`: the drill starts processes, so it is behind
// `make drill` and its own target, never the default suite.

// Drill defaults. The TTL is the one substitution the drill makes against the product
// default: the criterion names a thirty-minute block, and a thirty-minute wait is not a
// test. The shipped default is asserted from the prompt instead (see promptDefaultTTL).
const (
	drillTTLDefault   = 2 * time.Second
	drillTTLMin       = 1 * time.Second
	drillJoinDeadline = 20 * time.Second
	drillSpikeQueries = 40
	drillSpikeMinimum = 25
	drillTargetName   = "flare.drill.test"
	// drillLoopbackAny is the only address the drill hands a child it did not pin. The
	// port is 0: the child's own bind chooses the number, and the drill dials the address
	// the child reports. Choosing a number first — bind a :0 socket, close it, hand the
	// number over — is a race between the probe's close and the child's bind, and it has
	// two ways to lose: a TCP probe says nothing about the UDP port of the same number, and
	// any number can be taken in the gap. Neither is fixable by probing harder, so nothing
	// here probes.
	drillLoopbackAny   = "127.0.0.1:0"
	drillAnswerAddress = "192.0.2.7"
	drillIncidentID    = "inc-drill"
)

// drillOptions is the command line, resolved against defaults that make `make drill`
// work with no arguments.
type drillOptions struct {
	binDir   string
	stateDir string
	report   string
	ttl      time.Duration
	keep     bool

	apiAddr  string
	mcpAddr  string
	dnsAddr  string
	stubAddr string
}

// defaultDrillOptions leaves every address empty: the drill hands each child
// 127.0.0.1:0 and reads back the address the child bound. A fixed port number would
// collide with whatever else a developer host or a CI box happens to run, and the failure
// would read as a broken drill rather than as a busy port — but reserving a "free" number
// is worse still, because the reservation is over before the child binds. An operator who
// needs a fixed address passes --api-addr and friends; a pinned address is used verbatim,
// and a child that cannot bind it fails with its own log.
func defaultDrillOptions() drillOptions {
	return drillOptions{ttl: drillTTLDefault}
}

// The three report lines the drill's children write. They are the binaries' own lines, not
// a drill invention, and they are the same three formats the acceptance harness pins
// (test/acceptance/listener_address_test.go): the resolver lists the listeners it bound,
// aegisd names the address it listens on, and the stub upstream prints the address it
// BOUND rather than the one it was asked for. Both slog formats are accepted because the
// resolver is configured with the JSON handler and aegisd writes the text one.
var (
	// aegis-dns: msg=serving ... listeners=[127.0.0.1:41234 127.0.0.1:41235]
	reportServingListeners = regexp.MustCompile(`msg"?[=:]"?serving"?.*?listeners"?[=:]"?\[([^\]]*)\]`)
	// aegisd: msg="aegisd serving" ... addr=127.0.0.1:41236
	reportMgmtServing = regexp.MustCompile(`msg"?[=:]"?aegisd serving"?.*?\baddr"?[=:]"?([0-9.]+:[0-9]+)`)
	// stub-upstream: stub upstream on 127.0.0.1:41237
	reportStubServing = regexp.MustCompile(`stub upstream on ([0-9.]+:[0-9]+)`)
)

// listenArg is the address handed to one child: the pinned address verbatim, else
// drillLoopbackAny. It never returns a number: a child told ":0" chooses the port at bind
// time and the drill learns it from the child's report (waitReportedAddrs).
func listenArg(pinned string) string {
	if pinned != "" {
		return pinned
	}
	return drillLoopbackAny
}

// learnAddr sets *dst to the address a child is serving on. A pinned address is used
// verbatim — the child was told to bind it, so a failure to do so is the child's failure
// and surfaces with the child's log. Otherwise *dst comes from the child's own report,
// which is the only thing that knows which port the kernel chose.
func (d *drill) learnAddr(ctx context.Context, child string, re *regexp.Regexp, want int, dst *string, pinned string) error {
	if pinned != "" {
		*dst = pinned
		return nil
	}
	addrs, err := d.waitReportedAddrs(ctx, child, re, want)
	if err != nil {
		return err
	}
	*dst = addrs[0]
	return nil
}

// addrSource names where an address came from, for the report line that prints it.
func addrSource(pinned string) string {
	if pinned != "" {
		return "pinned"
	}
	return "read from its own report"
}

// waitReportedAddrs waits for a child to report the addresses it bound, reading the log
// file the drill already redirects the child's stdout and stderr into. It fails at
// drillJoinDeadline naming the child and the line it was waiting for: a child that never
// says where it bound must not be dialled at a guessed number, so the drill stops rather
// than sending a query into whatever else owns that port.
func (d *drill) waitReportedAddrs(ctx context.Context, child string, re *regexp.Regexp, want int) ([]string, error) {
	deadline := time.Now().Add(drillJoinDeadline)
	logPath := filepath.Join(d.runDir, child+".log")
	var last error
	for {
		raw, err := os.ReadFile(logPath)
		if err != nil {
			last = err
		} else if addrs, rerr := reportedAddrs(string(raw), re, want); rerr == nil {
			return addrs, nil
		} else {
			last = rerr
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("drill: %s did not report the %d address(es) it bound within %s: %v "+
				"(the drill dials only an address a child reported; see %s)",
				child, want, drillJoinDeadline, last, logPath)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// reportedAddrs reads one child's report out of its log: exactly want host:port fields on
// 127.0.0.1 with a non-zero port. An address with port 0 is refused — a child that echoed
// its configuration has told the drill nothing — and so is a second report that disagrees
// with the first, because the first may already be stale and choosing either silently is
// the pick-a-number habit this file removes. Two lines naming the same addresses are one
// report written twice and are accepted.
func reportedAddrs(output string, re *regexp.Regexp, want int) ([]string, error) {
	matches := re.FindAllStringSubmatch(output, -1)
	if len(matches) == 0 {
		return nil, fmt.Errorf("no line matching %s yet", re)
	}
	var first []string
	for _, m := range matches {
		fields := strings.Fields(m[1])
		if len(fields) != want {
			return nil, fmt.Errorf("the report lists %d address(es) %v, want the %d this drill started",
				len(fields), fields, want)
		}
		for _, f := range fields {
			host, port, err := net.SplitHostPort(f)
			if err != nil {
				return nil, fmt.Errorf("the reported address is not host:port: %q: %w", f, err)
			}
			if n, err := strconv.Atoi(port); err != nil || n == 0 {
				return nil, fmt.Errorf("the reported address %q carries no bound port: the child echoed its configuration", f)
			}
			if host != "127.0.0.1" {
				return nil, fmt.Errorf("the reported address %q is not on 127.0.0.1", f)
			}
		}
		if first == nil {
			first = fields
			continue
		}
		if strings.Join(fields, " ") != strings.Join(first, " ") {
			return nil, fmt.Errorf("the log carries two different reports — %v and %v — so the first may be stale", first, fields)
		}
	}
	return first, nil
}

// proc is one child of the drill. Its stdout and stderr go to a log file in the run
// directory unless the process speaks the MCP protocol on stdout.
type proc struct {
	name string
	cmd  *exec.Cmd
	log  *os.File
	done chan error
}

// drill is one run: the options, the run directory, the children, and the report sink.
type drill struct {
	opts   drillOptions
	runDir string
	// stateDir is the directory this run actually used. ownStateDir records that the drill
	// created it because the operator named none, and only a directory the drill created is
	// removed on teardown: --state-dir names the operator's own scratch directory, which may
	// hold an instance they are inspecting, and it is theirs to delete.
	stateDir    string
	ownStateDir bool
	out         io.Writer
	rep         *reporter

	mu    sync.Mutex
	procs []*proc

	// Transport faces.
	api     *client // the bootstrap credential, over REST
	respond actor
	adminA  actor
	adminB  actor
	reader  actor
	// apiAddr, mcpAddr, dnsAddr and stubAddr are the addresses the children actually
	// bound — the pinned address when the operator named one, else the address read out of
	// the child's own report. Every dial in this package uses these, never d.opts.* and
	// never a :0.
	apiAddr    string
	mcpAddr    string
	dnsAddr    string
	dnsTCPAddr string // the resolver's TCP listener: bound, not dialled by the drill
	stubAddr   string

	// apiClient is the credential-less client used for the loopback bootstrap.
	apiClient *client

	// windowStart is the newest audit sequence before the drill acted: the provenance
	// window is (windowStart, now], and every entry after it is the drill's own.
	windowStart int64
	// block is the temporary policy the drill created, kept for the expiry leg.
	block policyView
	// entries is the size of the audit window, reported in the summary.
	entries int
	// restore is the first client-visible answer after the temporary block expired.
	restore chan restoreObs
}

// runDrill is the whole drill. The deferred teardown is the only place children are
// stopped, so every exit path — including a panic in an assertion — leaves no process
// behind.
func runDrill(ctx context.Context, opts drillOptions, out io.Writer) (err error) {
	if err := opts.validate(); err != nil {
		return err
	}
	d, err := newDrill(opts, out)
	if err != nil {
		return err
	}
	defer d.teardown(&err)

	// An interrupt is a teardown, not an abort: the signal cancels the context the
	// phases watch, and the deferred teardown below runs on the way out.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// stdio's pipe is a report sink like any other: when the reader goes away (a pager
	// that quits, a CI step that stops reading) Go's default SIGPIPE handling would kill
	// the drill before its deferred teardown ran, and the scratch instance would outlive
	// the run that started it. Ignoring the signal turns that into a write error the
	// report ignores, and the teardown still runs.
	signal.Ignore(syscall.SIGPIPE)

	d.rep.header()
	// A pinned address is checked before a child exists: "address already in use" from a
	// half-started stack is a worse message than this. An unpinned child binds :0, where
	// there is nothing to check and nothing to reserve.
	if err := d.preflight(); err != nil {
		return err
	}
	if err := d.startInstance(ctx); err != nil {
		return fmt.Errorf("scratch instance: %w", err)
	}
	if err := d.bootstrap(ctx); err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}
	// Every step runs even when an earlier one failed, and each guards its own
	// preconditions: a drill that stopped at the first failure would report one finding and
	// hide the others, and the whole reason to run this against a live instance is to learn
	// which legs the shipped stack actually satisfies.
	steps := []struct {
		label string
		fn    func(context.Context) error
	}{
		{"c1", d.phaseDetectAndBlock}, // criterion 1: detect, preview, block
		{"c1", d.phaseVerify},         // criterion 1: verified_blocking
		{"c3", d.phaseExpiry},         // criterion 3: the TTL leg, measured right after the block
		{"c2", d.phaseEscalation},     // criteria 2 and 5
		{"c6", d.phaseHostileOutput},  // criterion 6
		{"c7", d.phaseAudit},          // criterion 7 and criterion 1's record leg
	}
	var failed []string
	for _, step := range steps {
		if err := step.fn(ctx); err != nil {
			d.rep.fail(step.label, err)
			failed = append(failed, step.label)
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
	}
	d.rep.failed = failed
	if len(failed) > 0 {
		d.rep.summary()
		return fmt.Errorf("%d criteria did not pass: %s", len(failed), strings.Join(failed, ", "))
	}
	d.rep.summary()
	return nil
}

func (o *drillOptions) validate() error {
	switch {
	case o.binDir == "":
		return errors.New("drill: --bin-dir is required (aegisd, aegis-dns and stub-upstream live there)")
	case o.ttl < drillTTLMin:
		return fmt.Errorf("drill: --ttl must be at least %s", drillTTLMin)
	}
	for _, b := range []string{"aegisd", "aegis-dns", "stub-upstream"} {
		if _, err := os.Stat(filepath.Join(o.binDir, b)); err != nil {
			return fmt.Errorf("drill: %s is not in --bin-dir %s: %w", b, o.binDir, err)
		}
	}
	return nil
}

func newDrill(opts drillOptions, out io.Writer) (*drill, error) {
	stateDir := opts.stateDir
	ownStateDir := false
	if stateDir == "" {
		// No --state-dir: the drill makes its own directory under TMPDIR. It is the drill's
		// litter, not the operator's, so teardown removes it — a failed run used to leave an
		// `aegis-drill-*` tree behind on every invocation, which is host disk nobody asked
		// for. Pass --state-dir (or --keep) when the artefacts are wanted.
		var err error
		if stateDir, err = os.MkdirTemp("", "aegis-drill-"); err != nil {
			return nil, err
		}
		ownStateDir = true
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return nil, err
	}
	// Leftover run directories belong to runs that were killed hard enough to skip
	// teardown. They are inside the drill's own state directory, so removing them is
	// removing the drill's own litter — and it is what makes the second run start from
	// the same state as the first.
	pruneRunDirs(stateDir)
	runDir, err := os.MkdirTemp(stateDir, "run-")
	if err != nil {
		return nil, err
	}
	report := out
	if opts.report != "" {
		f, err := reportFile(opts.report)
		if err != nil {
			return nil, err
		}
		report = io.MultiWriter(out, f)
	}
	d := &drill{
		opts:        opts,
		runDir:      runDir,
		stateDir:    stateDir,
		ownStateDir: ownStateDir,
		out:         report,
		rep:         &reporter{w: report, started: time.Now()},
	}
	d.rep.d = d
	return d, nil
}

// pruneRunDirs removes run directories this drill created on a previous invocation.
func pruneRunDirs(stateDir string) {
	matches, err := filepath.Glob(filepath.Join(stateDir, "run-*"))
	if err != nil {
		return
	}
	sort.Strings(matches)
	for _, m := range matches {
		_ = os.RemoveAll(m)
	}
}

// header prints what this run is, so a report can be read without its terminal. It prints
// the addresses the drill ASKED the children for; the addresses they bound are not known
// until they report, and are printed as setup lines instead.
func (r *reporter) header() {
	d := r.d
	// The report sink is best-effort: a closed pager or a reader that stopped is not a
	// failed drill, so the write error is discarded the same way every other report line
	// in this package discards it.
	_, _ = fmt.Fprintf(r.w, "drill: agent incident response\n")
	_, _ = fmt.Fprintf(r.w, "drill: state=%s run=%s ttl=%s\n", d.stateDir, d.runDir, d.opts.ttl)
	_, _ = fmt.Fprintf(r.w, "drill: bind requests api=%s mcp=%s dns=%s upstream=%s "+
		"(127.0.0.1:0 = the child chooses the port and the drill reads it back from the child's report)\n",
		listenArg(d.opts.apiAddr), listenArg(d.opts.mcpAddr), listenArg(d.opts.dnsAddr), listenArg(d.opts.stubAddr))
}

// startInstance brings up the three processes and waits until each answers. Readiness is
// observed on the surface the drill will use: the API's own /readyz, the resolver, and a
// probe of the stub. Each child is handed 127.0.0.1:0 unless the operator pinned an
// address, and the address the drill dials is the one the child reported binding.
func (d *drill) startInstance(ctx context.Context) error {
	// 1. The stub upstream, so the resolver has somewhere to forward. It prints the
	//    address it bound (not the one it was asked for), so a :0 request is dialable as
	//    soon as that line is in stub-upstream.log.
	if err := d.spawn("stub-upstream", filepath.Join(d.opts.binDir, "stub-upstream"),
		"-addr", listenArg(d.opts.stubAddr), "-a", drillAnswerAddress); err != nil {
		return err
	}
	if err := d.learnAddr(ctx, "stub-upstream", reportStubServing, 1, &d.stubAddr, d.opts.stubAddr); err != nil {
		return err
	}
	d.rep.line("setup", "stub upstream bound %s (%s)", d.stubAddr, addrSource(d.opts.stubAddr))
	if err := d.waitFor(ctx, "stub-upstream", func() error {
		rcode, answers, err := d.exchange(ctx, d.stubAddr, drillTargetName)
		if err != nil {
			return err
		}
		if rcode != 0 || len(answers) == 0 || answers[0] != drillAnswerAddress {
			return fmt.Errorf("stub answered rcode=%d answers=%v", rcode, answers)
		}
		return nil
	}); err != nil {
		return err
	}

	// 2. The management plane. The expiry sweep is ticked fast because the drill's TTL
	//    is seconds: the sweep interval is a deployment choice, and a drill that waited a
	//    minute for the default tick would be measuring the tick, not the expiry.
	cfgPath := filepath.Join(d.runDir, "resolver.json")
	if err := writeResolverConfig(cfgPath, d.runDir, listenArg(d.opts.dnsAddr), d.stubAddr); err != nil {
		return err
	}
	// The snapshot directory is a mount point in a deployment; here it is a directory the
	// drill creates, because the publisher locks it rather than creating it.
	if err := os.MkdirAll(filepath.Join(d.runDir, "snapshots"), 0o755); err != nil {
		return err
	}
	apiArgs := []string{
		"-addr", listenArg(d.opts.apiAddr),
		"-db", filepath.Join(d.runDir, "aegis.db"),
		"-snapshot-dir", filepath.Join(d.runDir, "snapshots"),
		"-query-log-socket", filepath.Join(d.runDir, "querylog.sock"),
		"-expiry-interval", "250ms",
		"-stale-interval", "1h",
		"-log-level", "info",
	}
	if err := d.spawn("aegisd", filepath.Join(d.opts.binDir, "aegisd"), apiArgs...); err != nil {
		return err
	}
	// The address comes from aegisd's own "aegisd serving ... addr=" line, which is the
	// address the HTTP server is on. The credential-less client is built after that line
	// is read, because it has nothing to point at until the port is known.
	if err := d.learnAddr(ctx, "aegisd", reportMgmtServing, 1, &d.apiAddr, d.opts.apiAddr); err != nil {
		return err
	}
	d.rep.line("setup", "aegisd bound %s (%s)", d.apiAddr, addrSource(d.opts.apiAddr))
	d.apiClient = newClient("http://"+d.apiAddr, "", io.Discard, io.Discard)
	// Readiness is waited on after the first generation exists (see publishEmpty): a
	// management plane with nothing published is correctly not ready, and waiting for
	// /readyz here would wait for work this function has not done yet.
	return d.waitFor(ctx, "aegisd", func() error {
		status, raw, err := d.apiClient.do(ctx, "GET", "/healthz", nil)
		if err != nil {
			return err
		}
		if status != 200 {
			return fmt.Errorf("/healthz %d: %s", status, strings.TrimSpace(string(raw)))
		}
		return nil
	})
}

// publishEmpty compiles and publishes the first generation. Readiness requires a loadable
// generation, so an instance with no feeds still publishes an empty set before anything
// else asks it to do work: the drill's first policy then becomes generation two.
func (d *drill) publishEmpty(ctx context.Context) error {
	status, raw, err := d.adminA.c.do(ctx, "POST", "/api/v1/publish", map[string]any{
		"reason": "drill: publish the empty first generation so the instance is ready",
	})
	if err != nil || (status != 200 && status != 202 && status != 201) {
		return fmt.Errorf("publish empty generation: status %d err %v body %s", status, err, raw)
	}
	var pub struct {
		Generation uint64 `json:"generation"`
	}
	_ = json.Unmarshal(raw, &pub)
	d.rep.line("setup", "published empty generation=%d (readiness needs one loadable generation)", pub.Generation)

	status, raw, err = d.apiClient.do(ctx, "GET", "/readyz", nil)
	if err != nil || status != 200 {
		return fmt.Errorf("/readyz after publish: status %d err %v body %s", status, err, raw)
	}
	d.rep.line("setup", "aegisd ready: %s", strings.TrimSpace(string(raw)))
	return nil
}

// startResolver starts the data plane against the management plane's snapshot directory
// and query-log socket, and waits until a name resolves through it. The config asks for
// 127.0.0.1:0 on both listeners unless the operator pinned an address; the resolver's own
// "serving ... listeners=[…]" line is where the drill learns the ports. The report lists
// its listeners in config order, and the drill's config declares UDP first, so the first
// reported address is the UDP listener the drill queries. The TCP listener gets its own
// kernel-chosen port and is kept only as the teardown's evidence.
func (d *drill) startResolver(ctx context.Context) error {
	cfgPath := filepath.Join(d.runDir, "resolver.json")
	if err := d.spawn("aegis-dns", filepath.Join(d.opts.binDir, "aegis-dns"), "-config", cfgPath); err != nil {
		return err
	}
	if d.opts.dnsAddr != "" {
		d.dnsAddr, d.dnsTCPAddr = d.opts.dnsAddr, d.opts.dnsAddr
	} else {
		addrs, err := d.waitReportedAddrs(ctx, "aegis-dns", reportServingListeners, 2)
		if err != nil {
			return err
		}
		d.dnsAddr, d.dnsTCPAddr = addrs[0], addrs[1]
	}
	if err := d.waitFor(ctx, "aegis-dns", func() error {
		rcode, answers, err := d.resolve(ctx, "cold-start.drill.test")
		if err != nil {
			return err
		}
		if rcode != 0 || len(answers) == 0 {
			return fmt.Errorf("rcode=%d answers=%v", rcode, answers)
		}
		return nil
	}); err != nil {
		return err
	}
	d.rep.line("setup", "resolver answering on %s via upstream %s (%s)",
		d.dnsAddr, d.stubAddr, addrSource(d.opts.dnsAddr))
	return nil
}

// writeResolverConfig renders the resolver's config for this run. Every path is inside
// the run directory and every port is loopback, so two drills can differ only by their
// flags.
func writeResolverConfig(path, runDir, dnsAddr, stubAddr string) error {
	cfg := map[string]any{
		"snapshot":  map[string]any{"dir": filepath.Join(runDir, "snapshots"), "poll_interval": "100ms"},
		"listeners": []map[string]any{listener("drill-udp", dnsAddr, "udp"), listener("drill-tcp", dnsAddr, "tcp")},
		"upstreams": []map[string]any{{
			"name": "stub", "address": stubAddr, "transport": "udp", "pool_size": 2,
			"timeout": "1s", "weight": 1, "enabled": true,
		}},
		"routes": []map[string]any{{"id": "default", "upstreams": []string{"stub"}}},
		// The cache is short on purpose: the drill asserts a client-visible change from
		// blocked to resolved within seconds, and a cache tuned for production would
		// serve the pre-block answer and hide the transition.
		"cache": map[string]any{
			"max_entries": 1000, "min_ttl": "0s", "max_ttl": "1s", "negative_ttl": "1s",
		},
		"dns": map[string]any{"query_log_socket": filepath.Join(runDir, "querylog.sock")},
		"log": map[string]any{"level": "info", "format": "json"},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

func listener(name, addr, proto string) map[string]any {
	return map[string]any{
		"name": name, "address": addr, "protocol": proto, "udp_size": 4096,
		"read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 64,
	}
}

// spawn starts a child, logging to the run directory.
func (d *drill) spawn(name, bin string, args ...string) error {
	logf, err := os.Create(filepath.Join(d.runDir, name+".log"))
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout = logf
	cmd.Stderr = logf
	// Own process group, so teardown reaches anything the child forked.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = logf.Close()
		return fmt.Errorf("start %s: %w", name, err)
	}
	p := &proc{name: name, cmd: cmd, log: logf, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	d.mu.Lock()
	d.procs = append(d.procs, p)
	d.mu.Unlock()
	return nil
}

// spawnStdio starts a child whose stdin and stdout are the MCP protocol, and returns the
// pipe the SDK client speaks on.
func (d *drill) spawnStdio(name, bin string, args ...string) (*stdioPipe, error) {
	inR, inW, err := os.Pipe() // drill writes, child reads
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe() // child writes, drill reads
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, err
	}
	logf, err := os.OpenFile(filepath.Join(d.runDir, name+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdin = inR
	cmd.Stdout = outW
	cmd.Stderr = logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = logf.Close()
		return nil, fmt.Errorf("start %s: %w", name, err)
	}
	// The parent's copies of the child's ends must go, or the child never sees EOF.
	_ = inR.Close()
	_ = outW.Close()
	p := &proc{name: name, cmd: cmd, log: logf, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	d.mu.Lock()
	d.procs = append(d.procs, p)
	d.mu.Unlock()
	return &stdioPipe{r: outR, w: inW}, nil
}

// stdioPipe is the drill's end of a child's stdio: reads come from the child's stdout,
// writes go to its stdin.
type stdioPipe struct {
	r *os.File // the child's stdout
	w *os.File // the child's stdin
}

func (p *stdioPipe) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *stdioPipe) Write(b []byte) (int, error) { return p.w.Write(b) }

func (p *stdioPipe) Close() error {
	err := p.w.Close()
	if cerr := p.r.Close(); err == nil {
		err = cerr
	}
	return err
}

// waitFor polls until probe succeeds, fails fast when the context does, and names the
// child's log when the deadline passes: a scratch instance that will not start is a
// diagnosis problem, and the answer is always in that log.
func (d *drill) waitFor(ctx context.Context, what string, probe func() error) error {
	deadline := time.Now().Add(drillJoinDeadline)
	var last error
	for {
		if err := probe(); err == nil {
			return nil
		} else {
			last = err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not answer within %s: %v (see %s)",
				what, drillJoinDeadline, last, filepath.Join(d.runDir, what+".log"))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// teardown stops every child and then decides what survives. A run directory is kept on
// failure (and with --keep) when it lives in a state directory the operator named: the logs
// are the only evidence of what the scratch instance thought, and deleting them on failure
// would delete the diagnosis. A state directory the drill created itself is always removed,
// because there is nobody to read it and it would otherwise outlive the run as host disk
// under TMPDIR — the only way it survives is an explicit --keep, and then it is named.
func (d *drill) teardown(errp *error) {
	d.mu.Lock()
	procs := append([]*proc(nil), d.procs...)
	d.procs = nil
	d.mu.Unlock()

	for _, p := range procs {
		p.stop()
	}
	free := d.portsFree()
	if free == nil {
		_, _ = fmt.Fprintf(d.out, "drill: teardown: every port a child bound is free again (%s)\n", d.boundSummary())
	} else {
		_, _ = fmt.Fprintf(d.out, "drill: teardown: WARNING a port is still held: %v\n", free)
	}

	if d.ownStateDir {
		if d.opts.keep {
			_, _ = fmt.Fprintf(d.out,
				"drill: teardown: kept %s (--keep; state directory created by this run)\n", d.stateDir)
			return
		}
		if rmErr := os.RemoveAll(d.stateDir); rmErr != nil {
			_, _ = fmt.Fprintf(d.out, "drill: teardown: could not remove %s: %v\n", d.stateDir, rmErr)
			return
		}
		_, _ = fmt.Fprintf(d.out,
			"drill: teardown: removed %s (state directory created by this run)\n", d.stateDir)
		return
	}

	if *errp != nil || d.opts.keep {
		_, _ = fmt.Fprintf(d.out, "drill: teardown: kept %s (logs, config and database)\n", d.runDir)
		return
	}
	if rmErr := os.RemoveAll(d.runDir); rmErr != nil {
		_, _ = fmt.Fprintf(d.out, "drill: teardown: could not remove %s: %v\n", d.runDir, rmErr)
		return
	}
	_, _ = fmt.Fprintf(d.out, "drill: teardown: removed %s\n", d.runDir)
}

// stop terminates one child: SIGTERM to its process group, a grace period, then SIGKILL.
func (p *proc) stop() {
	if p.cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	// The wait result is deliberately discarded: this child was just signalled, so "exited
	// because of the signal" is the expected outcome and there is nothing to report.
	select {
	case waitErr := <-p.done:
		_ = waitErr
	case <-time.After(5 * time.Second):
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		select {
		case waitErr := <-p.done:
			_ = waitErr
		case <-time.After(2 * time.Second):
		}
	}
	if p.log != nil {
		_ = p.log.Close()
	}
}

// boundAddr is one address a child bound, with the label the teardown report uses.
type boundAddr struct {
	name    string
	network string
	addr    string
}

// boundAddrs lists the addresses the children actually bound, in report order. An address
// the drill never learned (a run that failed before a child reported) is absent rather than
// guessed: there is nothing to check and nothing to dial.
func (d *drill) boundAddrs() []boundAddr {
	return []boundAddr{
		{"api", "tcp", d.apiAddr},
		{"mcp", "tcp", d.mcpAddr},
		{"dns", "udp", d.dnsAddr},
		{"dns", "tcp", d.dnsTCPAddr},
		{"upstream", "udp", d.stubAddr},
	}
}

// boundSummary names what the teardown checked, so "every port is free" is a claim with a
// list behind it rather than a sentence.
func (d *drill) boundSummary() string {
	var parts []string
	seen := map[string]bool{}
	for _, b := range d.boundAddrs() {
		key := b.name + "/" + b.network
		if b.addr == "" || seen[key] {
			continue
		}
		seen[key] = true
		parts = append(parts, fmt.Sprintf("%s/%s=%s", b.name, b.network, b.addr))
	}
	if len(parts) == 0 {
		return "nothing was learned: no child reported an address"
	}
	return strings.Join(parts, " ")
}

// portsFree proves the teardown on the addresses the children reported: every one of them
// can be bound again once the children are stopped. It checks nothing for a child that
// never reported, and it never checks a ":0" request — binding an ephemeral port says
// nothing about the port a child held.
func (d *drill) portsFree() error {
	for _, b := range d.boundAddrs() {
		if b.addr == "" {
			continue
		}
		if err := checkFree(b.network, b.addr); err != nil {
			return fmt.Errorf("%s %s: %w", b.name, b.addr, err)
		}
	}
	return nil
}

// checkFree binds addr once and closes it: success means nothing else holds it.
func checkFree(network, addr string) error {
	if network == "tcp" {
		l, err := net.Listen(network, addr)
		if err != nil {
			return err
		}
		return l.Close()
	}
	pc, err := net.ListenPacket(network, addr)
	if err != nil {
		return err
	}
	return pc.Close()
}

// preflight refuses to start on a port the operator pinned and somebody else holds, before
// any child exists: "address already in use" from a half-started instance is a worse
// message than this. It checks only pinned addresses — an unpinned child binds :0, where
// there is nothing to hold and nothing to reserve, so probing would only add a race.
func (d *drill) preflight() error {
	checks := []boundAddr{
		{"api", "tcp", d.opts.apiAddr},
		{"mcp", "tcp", d.opts.mcpAddr},
		{"dns", "udp", d.opts.dnsAddr},
		{"dns", "tcp", d.opts.dnsAddr},
		{"upstream", "udp", d.opts.stubAddr},
	}
	for _, b := range checks {
		if b.addr == "" {
			continue
		}
		if err := checkFree(b.network, b.addr); err != nil {
			return fmt.Errorf("drill: pinned %s address %s is already in use: %w", b.name, b.addr, err)
		}
	}
	return nil
}
