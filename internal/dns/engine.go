package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// Question is one DNS question, either live or submitted for evaluation.
type Question struct {
	Name     string     `json:"name"`
	QType    uint16     `json:"qtype"`
	QClass   uint16     `json:"qclass"`
	ClientIP netip.Addr `json:"client_ip"`
	Protocol Protocol   `json:"protocol"`
	DO       bool       `json:"do"`
}

// Answer is the transported summary of one resource record. The wire record stays
// inside the engine: no miekg/dns type appears in JSON.
type Answer struct {
	Name  string `json:"name"`
	Type  uint16 `json:"type"`
	Class uint16 `json:"class"`
	TTL   uint32 `json:"ttl"`
	Data  string `json:"data"`
}

// Resolution is what the engine produced (or would produce) for a Question.
type Resolution struct {
	Rcode      int           `json:"rcode"`
	Action     policy.Action `json:"action"`
	Matched    []policy.Rule `json:"matched"`
	RuleID     string        `json:"rule_id,omitempty"`
	Generation uint64        `json:"generation"`
	Answers    []Answer      `json:"answers,omitempty"`
	FromCache  bool          `json:"from_cache"`
	Upstream   string        `json:"upstream,omitempty"`
	Truncated  bool          `json:"truncated"`
	Elapsed    time.Duration `json:"elapsed"`
	// Detail is a one-clause, machine-readable explanation of a resolution that is
	// NOT a verdict on a live set: non-empty only when no generation is published, and
	// then it is DetailNotPublished (D16(b)). A real verdict never sets it, so
	// Action=allow with an empty Detail is an allowed name, and Action=allow with
	// Detail="not_published" is D13's answer-path fallback — consult Status.Published
	// before treating it as a decision.
	Detail string `json:"detail,omitempty"`
}

// DetailNotPublished marks a resolution produced before any generation was published.
// It is set in exactly one place, the nil-set branch of Engine.Evaluate, and nowhere
// else: a verdict from a loaded set (including an allow from an empty one) leaves
// Detail empty, which is what makes the two distinguishable in the payload.
//
// It lives here rather than in policy because policy.Evaluation is fixed at five
// fields by the contract and the packet path never builds a Resolution; moving it
// into Evaluation would add a sixth field to publish one constant.
const DetailNotPublished = "not_published"

// DetailLoadFailed marks a SERVFAIL produced because policy exists but could not be
// loaded — the fail-closed half of D24(a). It is set by the answer path, from the same
// LoadState the status reports, so the payload and the health surface agree.
const DetailLoadFailed = "load_failed"

// Verification is the result of probing the live rule table for one pattern.
type Verification struct {
	Pattern    string        `json:"pattern"`
	Expected   policy.Action `json:"expected"`
	Observed   policy.Action `json:"observed"`
	Generation uint64        `json:"generation"`
	OK         bool          `json:"ok"`
	ProbedAt   time.Time     `json:"probed_at"`
	Detail     string        `json:"detail,omitempty"`
	// Rcode is the response code the probe would answer with (contract 1.0.63):
	// EnforcementStatus.Observed carries it to the client, so a "verified blocking" claim
	// shows its evidence instead of asserting it. There are no Answers: a probe pushes a
	// pattern through the evaluator and never contacts an upstream, so it cannot observe
	// addresses and will not invent them.
	Rcode int `json:"rcode"`
}

// Engine is the management plane's control handle on the data plane. It never runs
// on the packet path: every call takes the loader's current pointer and returns.
type Engine struct {
	mu              sync.RWMutex
	packetCounters  func() PacketCounters
	eventDropped    func() uint64
	restartRequired []string
	instanceID      string
	loader          *Loader
	started         time.Time
	// clientTag resolves a source address for the management path, so TestResolve
	// sees the same tag the listener would (D25(b): one decision path). It is the
	// same function the listener holds; nil means no identity is configured.
	clientTag atomic.Pointer[ClientTagFunc]
}

// NewEngine wraps a loader. The loader must already be constructed; nothing here
// polls or binds.
func NewEngine(instanceID string, loader *Loader) (*Engine, error) {
	if loader == nil {
		return nil, errors.New("dns: engine needs a loader")
	}
	return &Engine{instanceID: instanceID, loader: loader, started: time.Now()}, nil
}

// Status reports the loader's readiness and provenance, with the engine's uptime.
func (e *Engine) Status(ctx context.Context) (EngineStatus, error) {
	if err := ctx.Err(); err != nil {
		return EngineStatus{}, err
	}
	st := e.loader.Status()
	// D16(c): InstanceID is engine-owned. LoaderStatus leaves it empty, so two engines
	// over one loader each report their own identity instead of the last one winning.
	st.InstanceID = e.instanceID
	e.mu.RLock()
	st.RestartRequired = append([]string(nil), e.restartRequired...)
	counters := e.packetCounters
	e.mu.RUnlock()
	if counters != nil {
		c := counters()
		st.InflightShed, st.TCPRetries, st.UnboundQueries = c.Shed, c.TCPRetries, c.Unbound
		st.RouteMisses = c.RouteMisses
	}
	if dropped := e.eventDropped; dropped != nil {
		st.DroppedEvents = dropped()
	}
	st.Uptime = time.Since(e.started)
	return st, nil
}

// SetClientTags installs the tag universe the loader compiles against — the distinct
// tags the config's clients[] bindings produce. It is installed before any load so a
// generation is never compiled against a stale universe. A caller must check
// OrphanedTags first: installing a universe that drops a tag the live generation scopes
// rules to is the widening D43 refuses.
func (e *Engine) SetClientTags(tags []string) { e.loader.SetClientTags(tags) }

// ClientTags reports the tag universe loads are compiled against, as a copy.
func (e *Engine) ClientTags() []string { return e.loader.ClientTags() }

// ScopedTags reports the tags the live generation scopes at least one rule to, sorted.
func (e *Engine) ScopedTags() []string {
	set := e.loader.Current()
	if set == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for i := range set.Rules {
		for _, tag := range set.Rules[i].Clients {
			if tag == "" || seen[tag] {
				continue
			}
			seen[tag] = true
			out = append(out, tag)
		}
	}
	sort.Strings(out)
	return out
}

// CoverageTags is the set the reload guard protects: every tag the live generation scopes
// a rule to, plus every tag a configured route is scoped to. Both are enforcement — a
// route decides which upstream a host's questions reach, exactly as a rule decides
// whether they are answered at all — so losing coverage for either is the same widening
// (D46, extended to routes by M1.5 criterion 3).
func (e *Engine) CoverageTags(cfg config.Config) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(tags []string) {
		for _, tag := range tags {
			if tag == "" || seen[tag] {
				continue
			}
			seen[tag] = true
			out = append(out, tag)
		}
	}
	add(e.ScopedTags())
	for _, route := range cfg.Routes {
		add(route.Clients)
	}
	sort.Strings(out)
	return out
}

// ScopedCoverage reports the coverage of every tag the guard protects under cfg: the tag
// and the disjoint prefixes that resolve to it. The start-up line prints it so an
// operator can see what the guard would protect; the guard itself runs on a reload,
// because a fresh process has no previous identity to compare against (D48).
func (e *Engine) ScopedCoverage(cfg config.Config) []TagCoverage {
	tags := e.CoverageTags(cfg)
	if len(tags) == 0 {
		return nil
	}
	coverage := coverageByTag(cfg.Clients)
	out := make([]TagCoverage, 0, len(tags))
	for _, tag := range tags {
		out = append(out, TagCoverage{Tag: tag, Prefixes: coverage[tag]})
	}
	return out
}

// CoverageLoss reports the addresses that would stop resolving to a tag the guard
// protects if the config changed from prev to next (D46). A non-empty result means the
// edit loosens enforcement for hosts that rules or routes apply to today, so the reload
// must be refused rather than applied.
//
// Coverage is what resolution returns, so it is computed per tag as that tag's own
// prefixes minus the more specific prefixes another tag holds inside them. Deleting a
// binding is the degenerate case — the tag loses everything — and prefix reassignment is
// the same loss seen from the other end. An edit that only adds addresses is not a loss:
// nothing that was covered stops being covered.
//
// It reads the live pointer once, so the answer describes one generation; a caller that
// then installs the new config must not let a publication interleave between the two.
func (e *Engine) CoverageLoss(prev, next config.Config) []TagCoverage {
	scoped := e.CoverageTags(prev)
	if len(scoped) == 0 {
		return nil
	}
	before, after := coverageByTag(prev.Clients), coverageByTag(next.Clients)
	var out []TagCoverage
	for _, tag := range scoped {
		lost := subtractPrefixes(before[tag], after[tag], false)
		if len(lost) > 0 {
			out = append(out, TagCoverage{Tag: tag, Prefixes: lost})
		}
	}
	return out
}

// SetClientTagSource installs the resolver the management path uses for a Question's
// source address. It is the listener's own resolver, so an out-of-band evaluation and
// the wire cannot answer differently about the same client (D25(b), D38(b)).
func (e *Engine) SetClientTagSource(fn func(netip.Addr) string) {
	if fn == nil {
		e.clientTag.Store(nil)
		return
	}
	tagFor := ClientTagFunc(fn)
	e.clientTag.Store(&tagFor)
}

// tagFor resolves an address for the management path, or returns "" when no identity
// is configured.
func (e *Engine) tagFor(addr netip.Addr) string {
	if tagFor := e.clientTag.Load(); tagFor != nil {
		return (*tagFor)(addr)
	}
	return ""
}

// Evaluate runs a Question through the same decision path the listener uses, without
// sending a packet and without contacting an upstream. An allowed question is
// reported as Action=allow with no answers, which is what TestResolve shows an agent.
// Evaluate answers what the engine would do, including the cases where it can do
// nothing. A resolution with Detail "load_failed" is not a verdict.
func (e *Engine) Evaluate(ctx context.Context, q Question) (Resolution, error) {
	if err := ctx.Err(); err != nil {
		return Resolution{}, err
	}
	set := e.loader.Current()
	if set == nil {
		// The management surface must not report a decision it cannot make. Same two
		// states as the packet path (D24(a)): nothing to load is D13's
		// allow-on-nil; a refused candidate is a failure to check, so it is reported as
		// such rather than as "clean".
		rcode, detail := prePublication(e.LoadState())
		return Resolution{Action: policy.ActionAllow, Rcode: rcode, Detail: detail}, nil
	}

	in := policy.MatchInput{
		QName: normaliseName(q.Name),
		QType: q.QType, QClass: q.QClass, DO: q.DO,
		Now: time.Now(),
		// The same source the tag was resolved from, unmapped for the same
		// reason TagFor unmaps (identity.go): Contains is family-strict, and a
		// 4-in-6 spelling of an IPv4 address must not hide a v4 network scope.
		ClientTag:  e.tagFor(q.ClientIP),
		SourceAddr: q.ClientIP.Unmap(),
	}
	dec := policy.Evaluate(set, in)
	return Resolution{
		Rcode:      rcodeFor(dec.Action),
		Action:     dec.Action,
		Matched:    dec.Matched,
		RuleID:     dec.RuleID,
		Generation: dec.Generation,
	}, nil
}

// prePublication is the ONE place the two pre-publication states become a verdict
// (D24(a), D25(b)). Both callers — the packet path and the management surface — read
// this, so an agent and a client can never disagree about the same state.
func prePublication(state LoadState) (rcode int, detail string) {
	switch state {
	case LoadStateRefused:
		return mdns.RcodeServerFailure, DetailLoadFailed
	case LoadStateEmpty:
		return 0, DetailNotPublished
	default:
		return 0, ""
	}
}

// PacketCounters are the packet path's monotone counters, tallied by the listener and
// rendered into EngineStatus. One source for all three: the server increments and the
// engine reports, so there is no second tally that could disagree.
type PacketCounters struct {
	Shed       uint64
	TCPRetries uint64
	// Unbound counts queries whose source matched no binding (D44).
	Unbound uint64
	// RouteMisses counts tagged queries the route table could not answer (D50).
	RouteMisses uint64
}

// SetPacketCounters installs the listener as the source of the packet-path counters.
func (e *Engine) SetPacketCounters(fn func() PacketCounters) {
	e.mu.Lock()
	e.packetCounters = fn
	e.mu.Unlock()
}

// SetEventDropped installs the event sink's drop counter, so EngineStatus renders what
// the sink actually shed rather than a second count that could disagree with it.
func (e *Engine) SetEventDropped(fn func() uint64) {
	e.mu.Lock()
	e.eventDropped = fn
	e.mu.Unlock()
}

// SetRestartRequired records the config paths a reload could not apply.
func (e *Engine) SetRestartRequired(paths []string) {
	e.mu.Lock()
	e.restartRequired = append([]string(nil), paths...)
	e.mu.Unlock()
}

// LoadState reports which pre-publication state the answer path is in (D24(a)). The
// loader already knows, so the fact is read from it rather than inferred at the
// decision site.
func (e *Engine) LoadState() LoadState {
	if e.loader.Current() != nil {
		return LoadStateLive
	}
	st := e.loader.Status()
	if st.Failed != nil || st.LoadErrors > 0 {
		return LoadStateRefused
	}
	return LoadStateEmpty
}

// SetSource is the loader's published-pointer accessor, so the wiring can hand the
// packet path the same pointer the management surface reads.
func (e *Engine) SetSource() SetSource { return e.loader.Current }

// Reload forces an immediate snapshot poll and returns the generation serving
// afterwards. A candidate that fails to load is NOT an error for the data plane —
// last-known-good keeps answering — but it must not look like success to the caller
// either: this is the method the reload/verify loop treats as "publish succeeded", so
// a refused publish returns the previous generation together with the reason
// (the contract document: Reload returns the previous generation and a non-nil error).
func (e *Engine) Reload(ctx context.Context) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	res := e.loader.PollOnce(ctx)
	return res.Generation, res.Err
}

// Verify probes the live rule table for each pattern and reports the observed action.
// This is the mechanism behind EnforcementVerifiedBlocking (ADR-0008): it pushes each
// pattern through the same decision function the listener uses.
//
// It lives on the loader because the loader is the seam the management plane holds
// (app.EngineView): a process that can only poll and read the current set can still probe,
// and a probe that needed the whole engine would be unreachable from aegisd.
// Verify is an exact-name probe with no client scope: it answers for a source that matched no
// clients[] binding. A policy scoped to a tag must be probed through VerifyFor with that tag,
// or the evaluator would answer the unscoped question and report the scoped rule as absent.
func (l *Loader) Verify(ctx context.Context, patterns []string, expected policy.Action) ([]Verification, error) {
	return l.VerifyFor(ctx, patterns, expected, "", netip.Addr{})
}

// VerifyFor is Verify with the client tag the data plane resolves from the source
// address and the source address itself. It is the same evaluator the listener
// calls, with the same MatchInput, so a probe and a query for the same name, tag
// and address cannot disagree. A network-scoped rule probed without an address is
// hidden — the fail-closed reading of an unknown source — so a caller probing one
// must pass an address inside its scope, exactly as a caller probing a client-
// scoped rule must pass its tag.
func (l *Loader) VerifyFor(ctx context.Context, patterns []string, expected policy.Action, clientTag string, source netip.Addr) ([]Verification, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	set := l.Current()
	if set == nil {
		return nil, errors.New("dns: verify called before any compiled set was published")
	}

	now := time.Now()
	out := make([]Verification, 0, len(patterns))
	for _, pattern := range patterns {
		v := Verification{
			Pattern:    pattern,
			Expected:   expected,
			Generation: set.Generation,
			ProbedAt:   now,
		}
		if pattern == "" {
			v.Detail = "empty pattern"
			continue
		}
		// An exact-name probe: the pattern is looked up as the question, so a rule
		// that blocks it is observed through the evaluator, not by scanning rules.
		dec := policy.Evaluate(set, policy.MatchInput{
			QName: normaliseName(pattern), QType: 1, QClass: 1, Now: now,
			ClientTag: clientTag, SourceAddr: source.Unmap(),
		})
		v.Observed = dec.Action
		v.Rcode = rcodeFor(dec.Action)
		v.OK = dec.Action == expected
		if !v.OK {
			v.Detail = fmt.Sprintf("engine returned %s (rule %q)", dec.Action, dec.RuleID)
		}
		out = append(out, v)
	}
	return out, nil
}

// Verify is the engine's face of Loader.Verify, kept so existing callers do not change.
func (e *Engine) Verify(ctx context.Context, patterns []string, expected policy.Action) ([]Verification, error) {
	return e.loader.Verify(ctx, patterns, expected)
}

// VerifyFor is the engine's face of Loader.VerifyFor.
func (e *Engine) VerifyFor(ctx context.Context, patterns []string, expected policy.Action, clientTag string, source netip.Addr) ([]Verification, error) {
	return e.loader.VerifyFor(ctx, patterns, expected, clientTag, source)
}

// normaliseName lowercases a name and drops the trailing dot, which is the form
// policy.MatchInput expects (the caller's contract, not the evaluator's job).
func normaliseName(s string) string {
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

// rcodeFor maps a verdict to the rcode the engine would answer with, without
// contacting an upstream.
func rcodeFor(a policy.Action) int {
	if a == policy.ActionNXDomain {
		return mdns.RcodeNameError
	}
	return mdns.RcodeSuccess
}
