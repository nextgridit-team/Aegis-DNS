// Package dns is the data plane. This file is the snapshot loader: the only path
// by which a compiled rule set reaches the engine.
//
// The load protocol is normative ("Snapshot file envelope and load protocol",
// contract v1.0.3) and this implementation follows its order exactly:
//
//	parse → validate the envelope and the rules → policy.ValidateOrder
//	      → policy.Compile → swap Compile's pointer
//
// Two properties are load-bearing and are enforced by type and by test rather than
// by comment:
//
//   - The atomic pointer holds only a *policy.CompiledSet returned by Compile. A
//     set decoded from a SnapshotFile is an input to Compile and is never stored,
//     swapped, kept as last-known-good, or passed to Evaluate — Evaluate panics on
//     a non-nil set that Compile did not produce (contract D7).
//   - A generation is only ever accepted moving forward. A file that fails never
//     causes an older file to be re-read: last-known-good is the in-memory set that
//     is already serving, so a directory that loses every readable file degrades to
//     staleness rather than to a resolver that answers nothing.
package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// snapshotName matches the only filenames the loader will ever consider: the
// generation is zero-padded to 20 digits so lexical order equals numeric order.
var snapshotName = regexp.MustCompile(`^snapshot-([0-9]{20})\.json$`)

// semverRE is the minimal semver check the envelope requires (major.minor.patch,
// optional pre-release and build metadata).
var semverRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// Loader polls a directory for published snapshot generations and publishes the
// newest valid one into an atomic pointer.
//
// It is safe for concurrent use: Current may be called from any goroutine while a
// poll is running, and each poll result is published with a single atomic store.
type Loader struct {
	dir           string
	maxCandidates int
	maxBytes      int64
	compiler      string

	live       atomic.Pointer[policy.CompiledSet]
	ready      atomic.Bool
	loadErrors atomic.Uint64

	mu             sync.Mutex
	lastErr        string
	writerCompiler string
	loadedAt       time.Time
	failed         *FailedCandidate
	failing        bool
	started        time.Time
	// tags is the client-tag universe each load compiles against: the distinct tags
	// the config's clients[] bindings produce. A load runs with whatever set is
	// installed at that moment, so a config reload that changes the bindings changes
	// which scoped rules can compile — and a rule naming a tag that no longer exists
	// refuses the generation rather than sitting dead (D38(c)).
	tags []string
}

// PollResult is the outcome of one poll. Err is the error that made every new
// candidate unusable; it is reported, not returned, because a failed poll is not a
// fatal condition: last-known-good keeps serving.
type PollResult struct {
	// Generation is the generation serving after the poll.
	Generation uint64
	// Changed reports whether this poll published a new generation.
	Changed bool
	// Candidates is how many generation files were tried.
	Candidates int
	// Err is the first error that rejected a candidate, if any.
	Err error
}

// NewLoader constructs a loader over dir. compiler is the semver stamped into the
// cold-start empty set that this loader compiles before its first publication; it is
// not a gate on which snapshots are accepted (see load).
//
// It deliberately publishes nothing: until
// the first poll the pointer is nil and Ready reports false, which is what lets the
// listener refuse traffic instead of serving allow-on-nil (M1 criterion 3(e)). The
// first poll publishes the cold-start empty *compiled* set, so the nil window is a
// start-up artifact rather than a fail-open path.
func NewLoader(dir string, maxCandidates int, maxBytes int64, compiler string) (*Loader, error) {
	switch {
	case dir == "":
		return nil, errors.New("dns: snapshot directory is required")
	case maxCandidates < 1:
		return nil, fmt.Errorf("dns: maxCandidates must be >= 1, got %d", maxCandidates)
	case maxBytes < 1:
		return nil, fmt.Errorf("dns: maxBytes must be >= 1, got %d", maxBytes)
	case !semverRE.MatchString(compiler):
		return nil, fmt.Errorf("dns: compiler %q is not semver", compiler)
	}

	return &Loader{
		dir:           dir,
		maxCandidates: maxCandidates,
		maxBytes:      maxBytes,
		compiler:      compiler,
		started:       time.Now(),
	}, nil
}

// Current returns the compiled set that is serving, or nil before the first
// publication. A nil result means "nothing published yet": readiness must be false,
// and no query may be accepted (M1 criterion 3(e)).
func (l *Loader) Current() *policy.CompiledSet { return l.live.Load() }

// SetClientTags installs the tag universe subsequent loads compile against. The
// caller installs it before polling, so a generation is never compiled against a
// stale universe; the slice is copied and never shared with the caller.
func (l *Loader) SetClientTags(tags []string) {
	l.mu.Lock()
	l.tags = append([]string(nil), tags...)
	l.mu.Unlock()
}

// ClientTags returns a copy of the installed tag universe.
func (l *Loader) ClientTags() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tags
}

// Ready reports whether the atomic pointer holds a set Compile produced. Until it
// does, the service must not report ready and must not accept queries: Evaluate's
// allow-on-nil branch is legal only in that pre-publication window.
func (l *Loader) Ready() bool { return l.ready.Load() }

// LoadErrors reports how many candidates have been rejected since start. It is the
// source of aegis_snapshot_load_errors_total.
func (l *Loader) LoadErrors() uint64 { return l.loadErrors.Load() }

// LastLoadError is the error text of the most recent rejection, or "" after a
// successful load. It is the source of EngineStatus.LastLoadError.
func (l *Loader) LastLoadError() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastErr
}

// Run polls immediately and then every interval until ctx is cancelled.
func (l *Loader) Run(ctx context.Context, interval time.Duration) {
	l.PollOnce(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.PollOnce(ctx)
		}
	}
}

// candidate is one generation file found in the directory.
type candidate struct {
	generation uint64
	name       string
	path       string
}

// PollOnce performs one load cycle. It never returns an error: failures are
// counted, recorded in LastLoadError and reported in the result, while the live set
// keeps serving.
func (l *Loader) PollOnce(ctx context.Context) PollResult {
	res := PollResult{}
	if live := l.live.Load(); live != nil {
		res.Generation = live.Generation
	}
	if err := ctx.Err(); err != nil {
		return res
	}

	cands, err := l.candidates()
	if err != nil {
		l.recordFailure(candidate{}, fileStamp{}, FailureIO, err, true)
		l.ready.Store(false)
		res.Err = err
		return res
	}

	if len(cands) == 0 {
		// True cold start: no candidate files at all. The empty compiled set is
		// published and that is the one legal "ready with zero rules" state.
		if err := l.ensureColdStart(); err != nil {
			l.recordFailure(candidate{}, fileStamp{}, FailureCompile, err, true)
			l.ready.Store(false)
			res.Err = err
			return res
		}
		l.clearFailure()
		l.ready.Store(true)
		res.Generation = l.live.Load().Generation
		return res
	}

	var live uint64
	if set := l.live.Load(); set != nil {
		live = set.Generation
	}
	tried := 0
	var firstErr error
	for _, c := range cands {
		if c.generation <= live {
			// Never step backwards, and never re-read the generation that is
			// already serving: last-known-good lives in memory.
			break
		}
		if tried >= l.maxCandidates {
			break
		}
		tried++

		stamp := l.stamp(c)
		primary := firstErr == nil // the newest failure is the one worth naming
		set, err := l.load(ctx, c)
		if err != nil {
			if primary {
				firstErr = err
			}
			l.recordFailure(c, stamp, failureClass(err), err, primary)
			continue
		}
		l.publish(set)
		res.Generation = set.Generation
		res.Changed = true
		res.Candidates = tried
		return res
	}

	if tried == 0 {
		// Nothing newer than what is already serving. With a generation published
		// the loader is ready; with nothing published but a candidate present it is
		// not, because "ready and enforcing nothing" is never a valid state.
		l.ready.Store(live > 0)
		res.Generation = live
		return res
	}

	// Candidates exist and every one of them failed. Last-known-good keeps serving if
	// there is one, and Ready stays TRUE in that case: a bad publish is staleness, not
	// an outage, and must not pull a correctly-enforcing resolver out of service.
	// Ready is false only when nothing is enforcing (no live set, or the cold-start
	// empty set, with candidates on disk) (M1 3(f)).
	l.mu.Lock()
	l.failing = true
	l.mu.Unlock()
	if live := l.live.Load(); live != nil && len(live.Rules) > 0 {
		l.ready.Store(true)
	} else {
		l.ready.Store(false)
	}
	res.Candidates = tried
	res.Err = firstErr
	return res
}

// publish is the single place a new generation becomes live.
func (l *Loader) publish(set *policy.CompiledSet) {
	l.live.Store(set)
	l.mu.Lock()
	l.writerCompiler = set.Compiler
	l.loadedAt = time.Now()
	l.lastErr = ""
	l.failed = nil
	l.failing = false
	l.mu.Unlock()
	// Ready means a Compile-produced set is being enforced. A legitimately empty
	// published generation enforces nothing, so it is not ready either (M1 3(f)).
	l.ready.Store(len(set.Rules) > 0)
}

// stamp reads the identity used to decide whether a failing candidate is the same
// one as last poll. A publication is an atomic rename, so size+mtime changes when
// the candidate is replaced.
func (l *Loader) stamp(c candidate) fileStamp {
	info, err := os.Stat(c.path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{size: info.Size(), mod: info.ModTime()}
}

// candidates lists the directory and returns matching generations newest first.
func (l *Loader) candidates() ([]candidate, error) {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return nil, fmt.Errorf("dns: reading snapshot directory: %w", err)
	}
	out := make([]candidate, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := snapshotName.FindStringSubmatch(e.Name())
		if m == nil {
			continue // .tmp and anything else is not a candidate, ever
		}
		gen, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil {
			continue
		}
		out = append(out, candidate{
			generation: gen,
			name:       e.Name(),
			path:       filepath.Join(l.dir, e.Name()),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].generation > out[j].generation })
	return out, nil
}

// load reads one generation and turns it into a live set, or explains why it is
// malformed. The order of the checks is the contract's.
func (l *Loader) load(ctx context.Context, c candidate) (compiled *policy.CompiledSet, outErr error) {
	// class follows the stage we are in, so a refusal carries a typed
	// discriminator instead of only a message (D9).
	class := FailureDecode
	defer func() {
		if outErr != nil {
			outErr = &MalformedError{Class: class, Err: outErr}
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	info, err := os.Stat(c.path)
	if err != nil {
		return nil, fmt.Errorf("dns: stat %s: %w", c.name, err)
	}
	if info.Size() > l.maxBytes {
		return nil, fmt.Errorf("dns: %s is %d bytes, above max_bytes %d", c.name, info.Size(), l.maxBytes)
	}
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return nil, fmt.Errorf("dns: reading %s: %w", c.name, err)
	}

	var file policy.SnapshotFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("dns: %s is not a SnapshotFile: %w", c.name, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("dns: %s has trailing content after the envelope", c.name)
	}

	class = FailureEnvelope
	// FormatVersion is the gate (D38(d), extended by the network scope): a file
	// marked with a version this build cannot fully read hides a scope from the
	// reader rather than from the traffic, so it is refused and last-known-good
	// serves. Version 1 carries no client scope and version 4+ may carry one this
	// build does not know; both are refused. Version 2 (client scope only) is
	// still read: it predates Rule.Networks and a file that carries none decodes
	// with Networks nil everywhere, which is its exact meaning — the reverse
	// direction is the dangerous one, and it is refused by the older build itself,
	// whose gate accepts only 2. This build writes 3.
	switch file.FormatVersion {
	case 2, 3:
	default:
		return nil, fmt.Errorf("dns: %s format_version %d, want 2 or 3", c.name, file.FormatVersion)
	}
	if file.Set.Generation == 0 {
		return nil, fmt.Errorf("dns: %s has generation 0, which is preview-only", c.name)
	}
	if file.Set.Generation != c.generation {
		return nil, fmt.Errorf("dns: %s filename says generation %d, envelope says %d",
			c.name, c.generation, file.Set.Generation)
	}
	if !semverRE.MatchString(file.Compiler) {
		return nil, fmt.Errorf("dns: %s envelope compiler %q is not semver", c.name, file.Compiler)
	}
	if file.Compiler != file.Set.Compiler {
		return nil, fmt.Errorf("dns: %s envelope compiler %q != set compiler %q",
			c.name, file.Compiler, file.Set.Compiler)
	}
	// Deliberately NO comparison against this loader's own compiler version. The
	// contract requires only that the envelope and the set agree; writer/reader
	// disagreement is detected by FormatVersion and by the ContentHash recompute
	// below. Refusing on a version difference would mean that after any routine
	// upgrade a restarted engine rejects every existing snapshot, publishes the
	// empty cold-start set, reports ready and answers allow for every query — a
	// fail-open with green readiness, which is exactly what D7's gate exists to
	// prevent.

	class = FailureOrder
	// Reject disorder — never repair it. ValidateOrder is the ONE order check.
	if err := policy.ValidateOrder(file.Set.Rules); err != nil {
		return nil, fmt.Errorf("dns: %s: %w", c.name, err)
	}

	class = FailureCompile
	// Compile is the only constructor of an evaluable set; the decoded struct stops
	// here. Everything swapped below is Compile's return value.
	set, err := policy.Compile(policy.CompileSpec{
		Generation: file.Set.Generation,
		Compiler:   file.Set.Compiler,
		CompiledAt: file.Set.CompiledAt,
		Rules:      file.Set.Rules,
		// The tag universe is the loader's, not the file's: the file names tags,
		// the config defines which exist. That is what makes a scoped rule naming
		// an unbound tag a refused generation here rather than a dead rule.
		Tags: l.ClientTags(),
	})
	if err != nil {
		return nil, fmt.Errorf("dns: %s: %w", c.name, err)
	}
	class = FailureDigest
	if set.ContentHash != file.Set.ContentHash {
		return nil, fmt.Errorf("dns: %s content_hash %s != recomputed %s (compiler/loader encoding mismatch)",
			c.name, file.Set.ContentHash, set.ContentHash)
	}
	return set, nil
}

// ensureColdStart publishes the empty compiled set once. It is the only place a
// nil pointer becomes a set, and it runs on the poll goroutine, never on a query.
// It deliberately does NOT set ready: publication closes the nil window, and
// readiness is decided by whether a real generation (or a genuinely empty
// directory) was found.
func (l *Loader) ensureColdStart() error {
	if l.live.Load() != nil {
		return nil
	}
	empty, err := policy.Compile(policy.CompileSpec{Generation: 0, Compiler: l.compiler, Tags: l.ClientTags()})
	if err != nil {
		return fmt.Errorf("dns: cold-start compile: %w", err)
	}
	l.live.Store(empty)
	return nil
}

// recordFailure bumps the per-attempt counter and refreshes the single-valued
// failed-candidate stamp. The counter is monotone and never reset by a success
// (D9): three polls against one corrupt file is +3, which is correct, not a leak.
func (l *Loader) recordFailure(c candidate, st fileStamp, class FailureClass, err error, primary bool) {
	l.loadErrors.Add(1)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lastErr = err.Error()
	if !primary {
		// Counted, but the stamp keeps naming the newest failing candidate.
		return
	}
	if l.failed != nil && l.failed.Path == c.path && l.failed.Size == st.size && l.failed.ModTime.Equal(st.mod) {
		l.failed.Attempts++
		l.failed.Class = class
		l.failed.Reason = err.Error()
		return
	}
	l.failed = &FailedCandidate{
		Path:       c.path,
		Generation: c.generation,
		Class:      class,
		Reason:     err.Error(),
		Attempts:   1,
		FirstSeen:  time.Now(),
		Size:       st.size,
		ModTime:    st.mod,
	}
}

// clearFailure drops the stamp after a success. The counter is NOT touched.
func (l *Loader) clearFailure() {
	l.mu.Lock()
	l.lastErr = ""
	l.failed = nil
	l.mu.Unlock()
}
