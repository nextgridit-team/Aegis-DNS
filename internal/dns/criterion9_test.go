package dns

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// Criterion 9 (contract v1.0.4, M1 9(i)/(ii)) is a self-derived, two-part gate: the
// repository measures the no-policy forwarding baseline and the with-policy
// overhead on the same host, in the same run, so both numbers have committed
// provenance. Nothing here inherits a figure measured elsewhere; ADR-0001's
// 98,924 qps is explicitly non-normative.

// criterion9Rules builds n valid rules with distinct patterns, in the shape a real
// blocklist has: mostly subdomain entries, some exact, a few wildcards.
func criterion9Rules(n int) []policy.Rule {
	rules := make([]policy.Rule, 0, n)
	for i := 0; i < n; i++ {
		zone := i % 997
		var r policy.Rule
		switch i % 10 {
		case 0:
			r = policy.Rule{ID: fmt.Sprintf("r-%07d", i), Pattern: fmt.Sprintf("exact%d.zone%d.test", i, zone), Match: policy.MatchExact}
		case 1:
			r = policy.Rule{ID: fmt.Sprintf("r-%07d", i), Pattern: fmt.Sprintf("*.wild%d.zone%d.test", i, zone), Match: policy.MatchWildcard}
		default:
			r = policy.Rule{ID: fmt.Sprintf("r-%07d", i), Pattern: fmt.Sprintf("d%d.zone%d.test", i, zone), Match: policy.MatchSubdomains}
		}
		r.Action = policy.ActionNXDomain
		r.Source = policy.SourceFeed
		rules = append(rules, r)
	}
	return rules
}

// loadResult is one measured run: throughput and the tail latency.
type loadResult struct {
	queries  int
	asked    int
	lost     int
	firstErr error
	elapsed  time.Duration
	qps      float64
	p50      time.Duration
	p99      time.Duration
}

// driveQueries sends total queries through addr with the given worker count and
// records every round trip.
func driveQueries(addr string, total, workers int) (loadResult, error) {
	return driveQueriesName(addr, "example.com.", total, workers)
}

// driveQueriesName is driveQueries for a specific question.
//
// A query that errors is NOT dropped. An earlier version returned from the worker mid-loop, which
// discarded that worker's samples and said nothing: "20000 queries per round" became an upper bound,
// and — worse — the discarded samples were the slow ones, because a timeout is a query that would
// have been slow. The p99 was therefore computed from survivors, so the worse the server behaved the
// better the ratio looked. A measurement that fails in the direction of passing is not a measurement.
//
// Now: every worker records what it completed, counts what it lost, and keeps the first error, and a
// loss is returned as an error so the caller can fail rather than report a verdict computed without
// the evidence.
func driveQueriesName(addr, qname string, total, workers int) (loadResult, error) {
	if workers < 1 {
		workers = 1
	}
	per := total / workers
	if per == 0 {
		per = 1
	}

	lat := make([]time.Duration, 0, per*workers)
	var mu sync.Mutex
	var lost int
	var firstErr error
	var wg sync.WaitGroup
	start := time.Now()

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &mdns.Client{Net: "udp", Timeout: 5 * time.Second}
			m := new(mdns.Msg)
			m.SetQuestion(qname, mdns.TypeA)
			m.SetEdns0(1232, false)
			// ONE connected socket per worker, reused for every query. Exchanging on a fresh socket
			// each time means 20000 dials per round per server, and on this host that exhausts
			// ephemeral ports under -race: "write udp ...: write: operation not permitted". That is
			// the CLIENT failing, and D73 rightly fails the run on a loss, so the harness would go
			// red for its own socket churn and be read as the server regressing.
			co, derr := c.Dial(addr)
			if derr != nil {
				mu.Lock()
				lost += per
				if firstErr == nil {
					firstErr = derr
				}
				mu.Unlock()
				return
			}
			defer func() { _ = co.Close() }()
			local := make([]time.Duration, 0, per)
			failed := 0
			var first error
			for i := 0; i < per; i++ {
				begin := time.Now()
				_ = co.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if err := co.WriteMsg(m); err != nil {
					failed++
					// Captured AT THE FAILURE, not from a variable the next iteration overwrites:
					// an earlier version kept `err` across the loop, so a worker whose last query
					// succeeded reported "<nil>" as the cause of the losses above it.
					if first == nil {
						first = err
					}
					continue
				}
				_ = co.SetReadDeadline(time.Now().Add(5 * time.Second))
				if _, err := co.ReadMsg(); err != nil {
					failed++
					if first == nil {
						first = err
					}
					continue
				}
				local = append(local, time.Since(begin))
			}
			mu.Lock()
			// Samples first, then the loss, so a worker that errored every time still reports what
			// it lost instead of vanishing into a smaller denominator.
			lat = append(lat, local...)
			lost += failed
			if first != nil && firstErr == nil {
				firstErr = first
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	if lost > 0 {
		return loadResult{queries: len(lat), lost: lost, asked: per * workers, firstErr: firstErr},
			fmt.Errorf("%d of %d queries errored (first: %v)", lost, per*workers, firstErr)
	}
	if len(lat) == 0 {
		return loadResult{}, fmt.Errorf("no query completed")
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	return loadResult{
		queries: len(lat),
		asked:   per * workers,
		elapsed: elapsed,
		qps:     float64(len(lat)) / elapsed.Seconds(),
		p50:     lat[len(lat)*50/100],
		// Nearest rank: the ceil(0.99n)-th smallest sample, so the index is a property of the
		// sample count rather than of the rounding of a percentage.
		p99: lat[int(math.Ceil(0.99*float64(len(lat))))-1],
	}, nil
}

// measureWarm warms the path (first packets pay socket, ARP and resolver-table costs) and then
// measures once. It does not decide what a loss means: it returns the result with its loss count, so
// the caller can apply D73's single confirmatory round rather than failing on the first bad sample.
func measureWarm(tb testing.TB, addr, label string, total, workers int) loadResult {
	return measureWarmName(tb, addr, label, "example.com.", total, workers)
}

// measureWarmName is measureWarm for a specific question.
func measureWarmName(tb testing.TB, addr, label, qname string, total, workers int) loadResult {
	tb.Helper()
	warm, err := driveQueriesName(addr, qname, 2000, workers)
	if warm.lost > 0 {
		// A warmup that loses queries is retried ONCE under the same rule as a measured round
		// (D73(b), (c)) — and a tolerated warmup loss is WRITTEN, because the one case where the
		// gate silently absorbed a loss would otherwise be the case nobody can see (D73(e)).
		warm2, _ := driveQueriesName(addr, qname, 2000, workers)
		measured := roundOutcome{lost: warm.lost, total: warm.asked, firstErr: warm.firstErr,
			detail: lossText(label+" warmup", warm)}
		confirmatory := roundOutcome{lost: warm2.lost, total: warm2.asked, firstErr: warm2.firstErr,
			detail: lossText(label+" warmup", warm2)}
		tolerate, msg := decideLoss(measured, confirmatory)
		if !tolerate {
			tb.Fatalf("measurement failed: %s", msg)
		}
		recordTolerated(tb.(*testing.T), msg)
	} else if err != nil {
		tb.Fatalf("measurement failed: %s warmup: %v", label, err)
	}
	res, err := driveQueriesName(addr, qname, total, workers)
	if err != nil && res.lost == 0 {
		tb.Fatalf("measurement failed: %s: %v", label, err)
	}
	return res
}

// roundOutcome is one measurement's accounting: what it lost, out of what, why the first loss
// happened, and a rendered detail for the log line. The decision below reads only these, which is
// what makes the tolerated path a property of a function rather than an event a busy host has to
// happen to produce.
type roundOutcome struct {
	lost, total int
	firstErr    error
	detail      string
}

// decideLoss applies D73(a): a loss buys exactly one confirmatory round, and only a clean repeat is
// tolerated. The four cases are all reachable in a table, which is the point — the tolerated one
// could not be forced from outside with 16 spinners, and a path that only exists when a host
// misbehaves is a path nobody has tested.
//
// "Clean then loss" cannot happen by construction (the confirmatory round only runs after a loss),
// so it is treated as a FAILURE rather than ignored: if it ever occurs, the caller's sequencing is
// broken and passing would hide that.
func decideLoss(measured, confirmatory roundOutcome) (tolerate bool, msg string) {
	switch {
	case measured.lost == 0 && confirmatory.lost == 0:
		return true, ""
	case measured.lost > 0 && confirmatory.lost == 0:
		return true, fmt.Sprintf("query loss tolerated once: %s; confirmatory round clean", measured.detail)
	case measured.lost == 0 && confirmatory.lost > 0:
		// UNREACHABLE BY CONSTRUCTION, and kept on purpose: a confirmatory round only runs after a
		// loss, so "clean then loss" cannot happen. Do not delete it as dead code — it is the
		// assertion that the shape cannot occur, and the day it does is the day the sequencing broke.
		return false, fmt.Sprintf("query loss appeared only on the confirmatory round (%s): the measured round was clean, so the sequencing that runs a confirmatory round at all is wrong; failing rather than ignoring it",
			confirmatory.detail)
	default:
		return false, fmt.Sprintf("query loss repeated on the confirmatory round — %s; confirmatory: %s",
			measured.detail, confirmatory.detail)
	}
}

// decideBreach applies D72(a) to the per-round p99 ceiling: one breach buys one confirmatory
// measurement, and only a second breach fails. Same shape as decideLoss, for the same reason.
func decideBreach(breached bool, worst, confirm float64, ceiling float64) (fail bool, tolerated, msg string) {
	switch {
	case !breached:
		return false, "", ""
	case confirm > ceiling:
		return true, "", fmt.Sprintf("p99 budget: breached twice, %.2f then %.2f in the confirmatory round (per-round ceiling %.2f): a tail that moves twice is a regression, not load",
			worst, confirm, ceiling)
	default:
		return false, fmt.Sprintf("p99 ratio: single breach at %.2f, confirmed clean at %.2f (tolerated once; a second breach fails)",
			worst, confirm), ""
	}
}

// lossText renders one server's loss for a log line: the label, the count as lost/asked, and the
// first error — or a plain "clean" for the server that lost nothing. A count without its error is a
// diagnosis the reader cannot act on, and "<nil>" beside a zero reads like a bug in the harness.
//
// The verb inside "(first: ...)" can read "read" where an older gate log said "write": with a
// per-read deadline a dropped reply surfaces as a read timeout rather than as the write that started
// it. That is the harness naming the same loss after the change, not a change of behaviour, so do
// not read the difference between two gate logs as a finding.
func lossText(label string, r loadResult) string {
	if r.lost == 0 {
		return label + " clean"
	}
	return fmt.Sprintf("%s %d/%d (first: %v)", label, r.lost, r.asked, r.firstErr)
}

// measurePair measures the baseline and the loaded server once, and applies D73 to a loss: one
// confirmatory round of BOTH servers, failing only if that round also loses a query.
//
// A loss is not a slow sample to be tolerated, and it is not a verdict either: the first version
// failed the run on a single loss, which is red for load — one timeout in 20000 at load 52 — and the
// next reader to meet that red would have "fixed" it by tolerating a percentage, which is the defect
// D73 exists to prevent. So the repeat is bounded at one (D73(b), (c)), the failure reports BOTH
// rounds with each round's own first error (never a count without its error, never one round's
// number presented as the pair's), and a tolerated loss is written to the gate's sink so a passing
// run says it happened rather than leaving it to be inferred from absence (D73(e)).
func measurePair(t *testing.T, round int, baseAddr, polAddr string, total int) (base, pol loadResult) {
	t.Helper()
	base = measureWarm(t, baseAddr, "baseline (no policy)", total, 8)
	pol = measureWarm(t, polAddr, "250k rules", total, 8)
	if base.lost == 0 && pol.lost == 0 {
		return base, pol
	}

	base2 := measureWarm(t, baseAddr, "baseline (no policy)", total, 8)
	pol2 := measureWarm(t, polAddr, "250k rules", total, 8)

	measured := roundOutcome{
		lost:     base.lost + pol.lost,
		total:    base.asked + pol.asked,
		firstErr: firstError(base.firstErr, pol.firstErr),
		detail:   fmt.Sprintf("round %d — %s, %s", round, lossText("baseline", base), lossText("250k", pol)),
	}
	confirmatory := roundOutcome{
		lost:     base2.lost + pol2.lost,
		total:    base2.asked + pol2.asked,
		firstErr: firstError(base2.firstErr, pol2.firstErr),
		detail:   lossText("baseline", base2) + ", " + lossText("250k", pol2),
	}
	tolerate, msg := decideLoss(measured, confirmatory)
	if !tolerate {
		t.Fatalf("measurement failed: %s", msg)
	}
	if msg != "" {
		recordTolerated(t, msg)
	}
	return base2, pol2
}

// firstError returns the first non-nil error, which is the one a reader wants: the second is a
// consequence of whatever happened first.
func firstError(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// recordTolerated writes a tolerated-event line to the three sinks that can actually carry it. It is
// one function so the two tolerated events — a p99 ceiling breach and a query loss — cannot drift
// into different formats or different failure behaviour.
func recordTolerated(t *testing.T, line string) {
	t.Helper()
	// stderr, not t.Logf: -v prints the captured stream anyway, so logging as well shows every
	// tolerated event twice, and on a failing run the duplicate reads like two events.
	fmt.Fprintln(os.Stderr, line)
	path := os.Getenv("DNS_TEST_TAIL_LOG")
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("measurement recording failed: cannot record the tolerated event in %q (DNS_TEST_TAIL_LOG): %v — an absent record must never be the pass case",
			path, err)
	}
	// The file's line order is NOT the run's order: this append and the gate's `tee -a` write to the
	// same file, and O_APPEND guarantees that no line is lost or interleaved mid-line, not that lines
	// arrive in sequence. Do not diff two gate logs line by line.
	if _, err := fmt.Fprintln(f, line); err != nil {
		t.Fatalf("measurement recording failed: cannot write the tolerated event to %q: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("measurement recording failed: cannot close the tolerated-event record %q: %v", path, err)
	}
}

// startMeasuredServer starts a server over loopback and returns its address.
func startMeasuredServer(tb testing.TB, set *policy.CompiledSet, bypass bool, upstream string) string {
	tb.Helper()
	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 4096, ReadTimeout: 5 * time.Second},
		func() *policy.CompiledSet { return set },
		&ClientExchanger{Address: upstream, Timeout: 5 * time.Second},
		nil,
	)
	if err != nil {
		tb.Fatalf("NewServer: %v", err)
	}
	srv.bypassPolicy = bypass
	addrs, err := srv.Start(context.Background())
	if err != nil {
		tb.Fatalf("Start: %v", err)
	}
	tb.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return addrs[0].String()
}

// TestCriterion9Budget is the assertion half of the gate: with 250,000 rules loaded,
// throughput must stay at or above 70 % of the no-policy baseline and Evaluate's p99
// within 2x the baseline p99 (both PROPOSED in the criterion). The numbers are
// logged so a failing run reports what it measured rather than only that it failed.
//
// THE BUDGET IS A RATIO, MEASURED ON A SHARED MACHINE. Both legs are relative to a
// baseline taken in the same run on the same host, which cancels a slow machine but not a
// loaded one: a build from another lane landing mid-round moves p99 far more than it moves
// the baseline, and a single-round verdict then fails for a reason that has nothing to do
// with this code. Observed once at 6.07 s under five concurrent builds — p99 ratio 2.49
// against a 2.0 budget, throughput 0.81 and passing — while four copies of the test running
// against itself were all green.
//
// What protects the verdict: three rounds, each measuring baseline and loaded server back
// to back, and TWO verdicts of deliberately different shape.
//
//	throughput: median(ratios) >= 0.70. A rate is smooth, so one spiky round is load and
//	            the median is the right arbiter.
//	p99:        median(p99Ratios) <= 2.0 AND max(p99Ratios) <= 3.0. p99 is defined by its
//	            TAIL, so a median alone would pass 1.12 / 1.27 / 3.65 — a ladder where one
//	            round's loaded p99 was 4x its own round's baseline while the baseline moved
//	            1.2x, which is a tail regression's shape, not load's. The median hides the
//	            outlier that p99 exists to expose, so the per-round ceiling is the guard and
//	            the max is printed next to the median on every run.
//
// THE TWO NUMBERS HAVE DIFFERENT JOBS, and 3.0 is not a widened budget. Criterion 9 says p99 within
// 2x, and that is the contract: the median is what must satisfy it, on every run. The 3.0 per-round
// ceiling is this TEST'S tolerance for one noisy round on a shared machine, so a scheduling hiccup
// in a single round cannot fail the gate by itself. Read as a budget it would look like a quiet
// widening to 50 % over; read correctly it is a guard against exactly one outlier while the
// criterion's own 2x, carried by the median, still has to hold.
//
// Sample size matters as much as the statistic: at 8000 queries a round, p99 is the 80th worst
// sample and a scheduling hiccup of a few milliseconds moves it several-fold. Each round now asks
// for 20000, and the round line prints the count ACTUALLY measured as measured/asked, so the tail
// size is a printed fact rather than an assumption — 99 % of 20000 is the sample the p99 names, and
// a round that lost queries says so instead of shrinking quietly. Cost 0.8 s of gate time (test
// 1.6 s -> 2.4 s, still far from the 20 s a bounded gate check may spend). Measured on a host that
// was NOT quiet — load average 14.2, 15.1, 15.4 across three consecutive runs, which is the point:
//
//	run 1: throughput median 1.02, p99 median 1.06, p99 max 1.43
//	run 2: throughput median 1.04, p99 median 0.93, p99 max 0.95
//	run 3: throughput median 0.99, p99 median 0.96, p99 max 1.02
//
// No round came near the 3.0 per-round ceiling, where the 8000-sample form produced 2.49 and
// 3.65 under comparable contention. The test never stops measuring, so a budget regression is
// still caught here rather than in a benchmark nobody runs. -short skips it, as before.
func TestCriterion9Budget(t *testing.T) {
	if testing.Short() {
		t.Skip("performance gate skipped in -short")
	}
	up := startStubUpstream(t, answeringStub(t))

	baseAddr := startMeasuredServer(t, nil, true, up)
	loaded := compileSet(t, criterion9Rules(250_000)...)
	polAddr := startMeasuredServer(t, loaded, false, up)

	const (
		rounds = 3
		// roundTotal is what each measurement ASKS for; the round log prints measured/asked, so a
		// lost query cannot hide behind a smaller denominator.
		roundTotal = 20000
	)
	var ratios, p99Ratios [3]float64
	for i := 0; i < rounds; i++ {
		// Interleaved on purpose: a load spike that lands during this round hits the baseline
		// and the loaded server alike, so it moves both sides of the ratio.
		base, pol := measurePair(t, i+1, baseAddr, polAddr, roundTotal)
		ratios[i] = pol.qps / base.qps
		p99Ratios[i] = float64(pol.p99) / float64(base.p99)
		t.Logf("round %d: baseline %d/%d samples in %s = %.0f qps, p99 %s | 250k %d/%d samples in %s = %.0f qps, p99 %s | ratios %.2f / %.2f",
			i+1, base.queries, roundTotal, base.elapsed, base.qps, base.p99,
			pol.queries, roundTotal, pol.elapsed, pol.qps, pol.p99, ratios[i], p99Ratios[i])
	}

	ratio := medianOf(ratios[:])
	p99Median := medianOf(p99Ratios[:])
	p99Max := maxOf(p99Ratios[:])
	t.Logf("verdict: throughput median %.2f (budget >= 0.70); p99 median %.2f (budget <= 2.0), p99 max %.2f (per-round ceiling 3.0)",
		ratio, p99Median, p99Max)
	t.Logf("throughput ratios %v, p99 ratios %v", ratios, p99Ratios)

	// Two verdicts, deliberately of different shape. Throughput is a RATE: smooth, and one
	// spiky round is load rather than a property of the code, so the median arbitrates it.
	// p99 is defined by its TAIL: a median would let 1.12 / 1.27 / 3.65 pass, and that ladder
	// is a tail regression — one round's loaded p99 four times its own round's baseline while
	// the baseline moved 1.2x — wearing load's clothes. So the median must be inside 2.0, and no
	// single round may exceed 3.0 UNCHECKED: a breach is not a failure by itself, it buys one
	// confirmatory round, and only a second breach fails. Read as a bare ceiling this line sends a
	// reader hunting a bug the next time one round breaches and the gate passes (D72(a), (e)).
	if ratio < 0.70 {
		t.Fatalf("throughput budget: median ratio %.2f over %d rounds is below the 0.70 budget (rounds: %v)",
			ratio, rounds, ratios)
	}
	if p99Median > 2.0 {
		t.Fatalf("p99 budget: median ratio %.2f over %d rounds is above the 2.0 budget (rounds: %v, max %.2f)",
			p99Median, rounds, p99Ratios, p99Max)
	}
	if p99Max > 3.0 {
		// A breach buys one confirmatory round of the same measurement. A genuine tail regression
		// breaches twice; a scheduling spike on a loaded host breaches once, and failing the gate on
		// it would be the "someone else was building" red that this test exists to avoid. Both
		// numbers are printed, so a confirmed breach reports the pair rather than the second alone.
		base, pol := measurePair(t, 0, baseAddr, polAddr, roundTotal)
		confirm := float64(pol.p99) / float64(base.p99)
		fail, tolerated, msg := decideBreach(true, p99Max, confirm, 3.0)
		if fail {
			t.Fatalf("%s", msg)
		}
		recordTolerated(t, tolerated)
	}
}

// TestDecideLoss pins D73's four cases as a property of the decision rather than an event a host has
// to produce. The tolerated case is the one that matters: it could not be forced with 16 spinners
// (they always produced a repeat), and a rule that only runs when a machine misbehaves in a
// particular way is a rule nobody has tested.
func TestDecideLoss(t *testing.T) {
	clean := roundOutcome{lost: 0, total: 20000, detail: "baseline clean, 250k clean"}
	oneLost := roundOutcome{lost: 1, total: 20000, firstErr: errors.New("i/o timeout"), detail: "round 1 — baseline 1/20000 (first: i/o timeout), 250k clean"}
	twoLost := roundOutcome{lost: 7, total: 20000, firstErr: errors.New("connection refused"), detail: "round 1 — baseline 7/20000 (first: connection refused), 250k clean"}

	t.Run("no loss", func(t *testing.T) {
		tolerate, msg := decideLoss(clean, clean)
		if !tolerate || msg != "" {
			t.Fatalf("clean/clean = (%v, %q), want (true, \"\")", tolerate, msg)
		}
	})
	t.Run("loss then clean is tolerated and names both rounds", func(t *testing.T) {
		tolerate, msg := decideLoss(oneLost, clean)
		if !tolerate {
			t.Fatalf("loss/clean was not tolerated: %q", msg)
		}
		for _, want := range []string{"tolerated once", "1/20000", "i/o timeout", "confirmatory round clean"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("message %q does not contain %q", msg, want)
			}
		}
	})
	t.Run("clean then loss fails rather than being ignored", func(t *testing.T) {
		// Cannot happen by construction: a confirmatory round only runs after a loss. If it does
		// happen, the sequencing is broken and passing would hide that.
		tolerate, msg := decideLoss(clean, oneLost)
		if tolerate {
			t.Fatalf("clean/loss was tolerated; it must fail, since it can only mean the sequencing is wrong")
		}
		if !strings.Contains(msg, "sequencing") {
			t.Fatalf("message %q does not explain why a clean-then-loss is a failure", msg)
		}
	})
	t.Run("loss then loss reports both rounds and both errors", func(t *testing.T) {
		tolerate, msg := decideLoss(oneLost, twoLost)
		if tolerate {
			t.Fatalf("loss/loss was tolerated")
		}
		for _, want := range []string{"1/20000", "i/o timeout", "7/20000", "connection refused"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("message %q does not contain %q", msg, want)
			}
		}
	})
}

// TestDecideBreach pins D72(a) the same way: one breach is tolerated with a line, two fail.
func TestDecideBreach(t *testing.T) {
	if fail, tolerated, msg := decideBreach(false, 1.0, 1.0, 3.0); fail || tolerated != "" || msg != "" {
		t.Fatalf("no breach = (%v, %q, %q), want (false, \"\", \"\")", fail, tolerated, msg)
	}
	fail, tolerated, msg := decideBreach(true, 3.57, 0.95, 3.0)
	if fail {
		t.Fatalf("one breach then clean failed: %q", msg)
	}
	for _, want := range []string{"single breach at 3.57", "confirmed clean at 0.95", "tolerated once"} {
		if !strings.Contains(tolerated, want) {
			t.Fatalf("tolerated line %q does not contain %q", tolerated, want)
		}
	}
	fail, _, msg = decideBreach(true, 3.57, 3.65, 3.0)
	if !fail {
		t.Fatalf("two breaches were tolerated")
	}
	for _, want := range []string{"3.57", "3.65", "breached twice"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("failure message %q does not contain %q", msg, want)
		}
	}
}

// medianOf returns the middle value, and REFUSES an even or empty count.
//
// A median of an even count is the average of the two middles — a different statistic, and one that
// would quietly turn "the middle round" into "a number no round measured" if the round count were
// raised to four. The parameter is a slice rather than a [3]float64 on purpose: with an array, a
// fourth round fails to compile and the obvious repair is a [:3] that silently ignores the fourth
// measurement, which is the failure mode this signature makes impossible.
func medianOf(v []float64) float64 {
	if len(v) == 0 || len(v)%2 == 0 {
		panic(fmt.Sprintf("medianOf: need an odd, non-empty count, got %d", len(v)))
	}
	sorted := append([]float64(nil), v...)
	sort.Float64s(sorted)
	return sorted[len(sorted)/2]
}

// maxOf is the largest value, which is what a tail budget needs: the median hides the outlier that
// p99 exists to expose.
func maxOf(v []float64) float64 {
	if len(v) == 0 {
		panic("maxOf: empty")
	}
	m := v[0]
	for _, x := range v[1:] {
		if x > m {
			m = x
		}
	}
	return m
}

// mustPanic reports whether f panics. The refusal is the property, not the message, so the text is
// deliberately not asserted: a future reword of the panic string must not fail this test.
func mustPanic(f func()) (panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	f()
	return false
}

// TestMedianOfRefusesAmbiguousCount exercises the refusal the helpers advertise. Without it the
// even-count branch is a comment with a panic attached: medianOf([]float64{1, 2}) would otherwise
// return sorted[len/2] = the upper middle, biasing every verdict upward by half a step, and nothing
// in the suite would say so.
func TestMedianOfRefusesAmbiguousCount(t *testing.T) {
	if !mustPanic(func() { medianOf([]float64{1, 2}) }) {
		t.Fatal("medianOf([]float64{1, 2}) did not panic: an even count has no single middle")
	}
	if !mustPanic(func() { medianOf(nil) }) {
		t.Fatal("medianOf(nil) did not panic")
	}
	if !mustPanic(func() { medianOf([]float64{}) }) {
		t.Fatal("medianOf([]float64{}) did not panic")
	}
	if !mustPanic(func() { maxOf(nil) }) {
		t.Fatal("maxOf(nil) did not panic")
	}
	// And the odd case still works, so the guard is a guard rather than a refusal to compute.
	if got := medianOf([]float64{3, 1, 2}); got != 2 {
		t.Fatalf("medianOf([3 1 2]) = %v, want 2", got)
	}
}

// BenchmarkCriterion9 produces both halves of the gate in one `go test -bench`
// invocation, which is how the criterion is worded.
func BenchmarkCriterion9(b *testing.B) {
	up := startStubUpstream(b, answeringStub(b))

	baseAddr := startMeasuredServer(b, nil, true, up)
	loaded := compileSet(b, criterion9Rules(250_000)...)
	polAddr := startMeasuredServer(b, loaded, false, up)

	b.Run("baseline_no_policy", func(b *testing.B) {
		res := measureWarm(b, baseAddr, "baseline (no policy)", b.N, 8)
		b.ReportMetric(res.qps, "qps")
		b.ReportMetric(float64(res.p99.Nanoseconds()), "p99-ns")
	})
	b.Run("policy_250k_rules", func(b *testing.B) {
		res := measureWarm(b, polAddr, "250k rules", b.N, 8)
		b.ReportMetric(res.qps, "qps")
		b.ReportMetric(float64(res.p99.Nanoseconds()), "p99-ns")
	})
}

// BenchmarkCriterion9HitPath closes the gap the pair above leaves open: it measures
// only the miss path (every query reaches the upstream). Here the 250k-rule server
// is warmed so every query is a cache hit, which isolates what a decision plus a
// cache lookup costs against the same baseline.
func BenchmarkCriterion9HitPath(b *testing.B) {
	up := startStubUpstream(b, answeringStub(b))

	baseAddr := startMeasuredServer(b, nil, true, up)
	loaded := compileSet(b, criterion9Rules(250_000)...)

	cache := NewCache(1000, time.Second, time.Hour, time.Minute)
	cachedSrv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 4096, Cache: cache},
		func() *policy.CompiledSet { return loaded },
		&ClientExchanger{Address: up, Timeout: 5 * time.Second},
		nil,
	)
	if err != nil {
		b.Fatalf("NewServer: %v", err)
	}
	addrs, err := cachedSrv.Start(context.Background())
	if err != nil {
		b.Fatalf("Start: %v", err)
	}
	b.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = cachedSrv.Shutdown(ctx)
	})

	// Warm the entry so every measured query is a hit.
	if _, err := driveQueries(addrs[0].String(), 1, 1); err != nil {
		b.Fatalf("warm: %v", err)
	}

	b.Run("baseline_no_policy", func(b *testing.B) {
		res := measureWarm(b, baseAddr, "baseline (no policy)", b.N, 8)
		b.ReportMetric(res.qps, "qps")
		b.ReportMetric(float64(res.p99.Nanoseconds()), "p99-ns")
	})
	b.Run("policy_250k_cache_hit", func(b *testing.B) {
		res := measureWarm(b, addrs[0].String(), "hit path", b.N, 8)
		b.ReportMetric(res.qps, "qps")
		b.ReportMetric(float64(res.p99.Nanoseconds()), "p99-ns")
		b.ReportMetric(float64(cache.Hits()), "cache-hits")
	})
}

// BenchmarkCriterion9MatcherMerge closes that gap at its source. The pair above
// queries a name that matches no rule, so it never exercises the matcher merge; here
// the query name matches several NESTED rules (exact, subdomain on two suffixes and
// a wildcard), so the candidate collection and ordering run for real. The setup
// asserts the match count, so the benchmark cannot silently become vacuous again.
func BenchmarkCriterion9MatcherMerge(b *testing.B) {
	up := startStubUpstream(b, answeringStub(b))

	rules := append(criterion9Rules(250_000),
		policy.Rule{ID: "nested-exact", Pattern: "api.internal.example.test", Match: policy.MatchExact, Action: policy.ActionNXDomain, Source: policy.SourceManual},
		policy.Rule{ID: "nested-sub-deep", Pattern: "deep.example.test", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual},
		policy.Rule{ID: "nested-sub-internal", Pattern: "internal.example.test", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual},
		policy.Rule{ID: "nested-wild", Pattern: "*.example.test", Match: policy.MatchWildcard, Action: policy.ActionNXDomain, Source: policy.SourceManual},
	)
	loaded := compileSet(b, rules...)

	// Non-vacuity guard: the query must actually match several rules.
	probe := policy.Evaluate(loaded, policy.MatchInput{QName: "api.internal.example.test", Now: time.Now()})
	if len(probe.Matched) < 3 {
		b.Fatalf("probe matched %d rules, need >= 3 for the matcher merge to run", len(probe.Matched))
	}
	b.Logf("probe: %d candidates, winner %s", len(probe.Matched), probe.RuleID)

	// Blocked by the winner, so no upstream traffic is in this measurement: what is
	// being timed is decision cost over real candidates.
	addr := startMeasuredServer(b, loaded, false, up)
	b.Run("policy_250k_nested_match", func(b *testing.B) {
		res := measureWarmName(b, addr, "250k nested match", "api.internal.example.test.", b.N, 8)
		b.ReportMetric(res.qps, "qps")
		b.ReportMetric(float64(res.p99.Nanoseconds()), "p99-ns")
	})
}
