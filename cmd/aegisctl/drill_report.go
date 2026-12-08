package main

import (
	"context"
	"fmt"
	"io"
	"time"
)

// cmdDrill is `aegisctl drill`: the M5 acceptance proof as one unattended command.
//
// It takes no server and no token. A drill that pointed at a live instance would be
// testing whatever that operator had left running, and the criterion is that the workflow
// works against a fresh one. Everything it needs it starts, and everything it starts it
// stops.
func cmdDrill(ctx context.Context, c *client, args []string, _ *globals) int {
	opts := defaultDrillOptions()
	fs := newFS("drill", c.errOut)
	fs.StringVar(&opts.binDir, "bin-dir", "", "directory holding aegisd, aegis-dns and stub-upstream (required)")
	fs.StringVar(&opts.stateDir, "state-dir", "", "state directory for the scratch instance (default: a temp dir)")
	fs.StringVar(&opts.report, "report", "", "also write the report to this file")
	fs.DurationVar(&opts.ttl, "ttl", drillTTLDefault, "lifetime of the temporary block created by the drill")
	fs.StringVar(&opts.apiAddr, "api-addr", opts.apiAddr, "loopback address for aegisd; default 127.0.0.1:0 (the child chooses the port and the drill reads it back)")
	fs.StringVar(&opts.mcpAddr, "mcp-addr", opts.mcpAddr, "loopback address for the MCP sidecar's HTTP listener; default 127.0.0.1:0")
	fs.StringVar(&opts.dnsAddr, "dns-addr", opts.dnsAddr, "loopback address for the aegis-dns listeners; default 127.0.0.1:0")
	fs.StringVar(&opts.stubAddr, "upstream-addr", opts.stubAddr, "loopback address for the stub upstream; default 127.0.0.1:0")
	fs.BoolVar(&opts.keep, "keep", false, "keep the run directory even on success")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if len(fs.Args()) > 0 {
		_, _ = fmt.Fprintf(c.errOut, "aegisctl: drill takes no positional arguments (got %v)\n", fs.Args())
		return exitUsage
	}
	if opts.binDir == "" {
		_, _ = fmt.Fprintln(c.errOut, "aegisctl: drill requires --bin-dir; `make drill` builds the binaries and passes it")
		return exitUsage
	}
	// The drill's stdout is the report and nothing else, so a caller can keep it.
	if err := runDrill(ctx, opts, c.out); err != nil {
		_, _ = fmt.Fprintf(c.errOut, "aegisctl: drill failed: %v\n", err)
		return exitFailed
	}
	return exitOK
}

// reporter writes the drill's report. Every line is labelled with the criterion it
// evidences, so the runbook can map a criterion to the line that proves it without
// anybody reading prose.
type reporter struct {
	w        io.Writer
	d        *drill
	started  time.Time
	seen     map[string]bool
	failed   []string
	failures int
}

// line prints one report line: the criterion label, then the fact and its values.
func (r *reporter) line(label, format string, args ...any) {
	if r.seen == nil {
		r.seen = map[string]bool{}
	}
	r.seen[label] = true
	_, _ = fmt.Fprintf(r.w, "[%s] %s\n", label, fmt.Sprintf(format, args...))
}

// fail names the criterion whose assertion failed. The error is the assertion's own words:
// a phase returns what it expected and what it saw, so this line is the finding.
func (r *reporter) fail(label string, err error) {
	r.failures++
	r.seen[label] = true
	_, _ = fmt.Fprintf(r.w, "[%s] FAIL %v\n", label, err)
}

// criteria are the acceptance facts this drill evidences, in milestone order. Criterion 4
// is absent on purpose: it is the admin revert, which a responder may not perform, and
// the drill's whole point is to stay inside the responder's authority.
var criteria = []struct {
	label string
	what  string
}{
	{"setup", "scratch instance and credentials"},
	{"c1", "drill, unattended: detect, preview, temporary block, verified_blocking, expiry, report"},
	{"c2", "self-approval is impossible"},
	{"c3", "expiry is real and announced exactly once"},
	{"c5", "escalation needs a second admin"},
	{"c6", "output is data"},
	{"c7", "provenance and chain"},
}

// summary states the verdict and lists what was exercised. It refuses to say PASS when a
// criterion produced no line: a drill that silently skipped a criterion would otherwise
// look exactly like one that proved it.
func (r *reporter) summary() {
	_, _ = fmt.Fprintf(r.w, "drill: window base_seq=%d entries=%d\n", r.d.windowStart, r.d.entries)
	_, _ = fmt.Fprintf(r.w, "== criteria ==\n")
	missing := 0
	bad := map[string]bool{}
	for _, l := range r.failed {
		bad[l] = true
	}
	for _, c := range criteria {
		switch {
		case bad[c.label]:
			_, _ = fmt.Fprintf(r.w, "  %-5s FAIL %s\n", c.label, c.what)
		case r.seen[c.label]:
			_, _ = fmt.Fprintf(r.w, "  %-5s ok   %s\n", c.label, c.what)
		default:
			missing++
			_, _ = fmt.Fprintf(r.w, "  %-5s MISS %s\n", c.label, c.what)
		}
	}
	_, _ = fmt.Fprintf(r.w, "  c4    n/a  revert is admin-only; the drill stays inside the responder's authority\n")
	if missing > 0 || r.failures > 0 {
		_, _ = fmt.Fprintf(r.w, "drill: FAIL (%d criteria with no evidence, %d failed assertions) wall=%s\n",
			missing, r.failures, time.Since(r.started).Round(time.Millisecond))
		return
	}
	_, _ = fmt.Fprintf(r.w, "drill: PASS 6/6 exercised criteria wall=%s\n",
		time.Since(r.started).Round(time.Millisecond))
}
