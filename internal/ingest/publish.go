package ingest

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	// This import is also the structural half of the policy boundary: because publish.go
	// imports internal/dns for the loader, an internal/policy -> internal/ingest link would be
	// an import cycle (policy -> ingest -> dns -> policy) and the compiler refuses it. That
	// guard is stronger than the test, and it holds only while this import is here: if the
	// publisher ever moves to a package that does not import internal/dns, only
	// TestPolicyPackageDoesNotLinkStorage remains (D60).
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// snapshotName is the filename the data plane's loader accepts. It mirrors
// internal/dns's own pattern because that one is unexported; a candidate under any other name
// would be invisible to the engine, which is the failure this constant exists to prevent.
var snapshotName = regexp.MustCompile(`^snapshot-([0-9]{20})\.json$`)

// Compile builds the rule set from stored entries and publishes it, unless a refusal applies.
//
// The order is the point: build, compile with policy.Compile (which owns the total order, the
// per-tag indexes and the content hash), refuse if the result is a no-op or an unstated
// emptiness, and only then write — a candidate, fsynced, validated by the data plane's own
// loader, renamed over live. A candidate the loader would refuse is never renamed, because a
// file the data plane cannot read is a policy outage with a nice name.
func (c *Compiler) Compile(ctx context.Context) (CompileResult, error) {
	// One publisher per directory (D61): the lock covers read-generation -> compile -> write ->
	// rename, so two publishers cannot pick the same number and let the second rename silently
	// win. It is taken with a short bounded wait and never retried: a caller that finds another
	// publication in progress is told so.
	unlock, err := c.lock()
	if err != nil {
		return CompileResult{}, err
	}
	defer unlock()

	rules, sources, err := c.BuildRules(ctx)
	if err != nil {
		return CompileResult{}, err
	}

	live, liveGen, err := c.live(ctx)
	if err != nil {
		return CompileResult{}, err
	}

	// A publication that changes nothing must be invisible: "the generation moved" is how the
	// API proves a change reached the engine, so a no-op must not move it.
	gen := liveGen + 1
	if liveGen == 0 {
		gen = 1
	}
	set, err := policy.Compile(policy.CompileSpec{
		Generation: gen,
		Compiler:   c.compiler,
		CompiledAt: c.now(),
		Rules:      rules,
		// The tag universe is the config's, passed in by the caller — never a set derived from
		// the rules being compiled, and never a feed's vocabulary (D38(c)).
		Tags: c.tags,
	})
	if err != nil {
		return CompileResult{}, fmt.Errorf("ingest: compile: %w", err)
	}
	if live != nil && live.ContentHash == set.ContentHash {
		// The publication is a no-op, but the provenance of the live generation may be missing
		// (a sidecar lost to a crash or a filesystem mishap). Repair it here rather than
		// leaving a permanent gap: this path is the only one that can still reach the live
		// generation, because nothing else will ever re-publish the same content hash.
		repaired, err := c.ensureSources(live.Generation, sources)
		if err != nil {
			return CompileResult{}, err
		}
		return CompileResult{
			Generation:  live.Generation,
			Rules:       len(live.Rules),
			ContentHash: live.ContentHash,
			Unchanged:   true,
			Repaired:    repaired,
			Sources:     sources,
		}, nil
	}

	// Destruction needs a positive statement (D58, applied to generations): a candidate with no
	// rules may only replace a live set that had rules when every feed has published a
	// well-formed empty document. A feed that never synced has said nothing.
	if len(set.Rules) == 0 && live != nil && len(live.Rules) > 0 {
		silent, err := c.silentFeeds(ctx)
		if err != nil {
			return CompileResult{}, err
		}
		if len(silent) > 0 {
			return CompileResult{
				Generation:  live.Generation,
				Rules:       len(live.Rules),
				ContentHash: live.ContentHash,
				Refused: fmt.Sprintf("candidate has no rules and %s (%s) has published no well-formed "+
					"empty document; refusing to empty a live generation of %d rules",
					plural(len(silent), "feed"), strings.Join(silent, ", "), len(live.Rules)),
				Sources: sources,
			}, nil
		}
	}

	written, err := c.write(ctx, set, sources)
	if err != nil {
		return CompileResult{}, err
	}
	return CompileResult{
		Generation:  written,
		Rules:       len(set.Rules),
		ContentHash: set.ContentHash,
		Sources:     sources,
	}, nil
}

// live reads the newest generation in the directory through the data plane's loader, so what
// this compiler compares against is what the engine is actually serving.
func (c *Compiler) live(ctx context.Context) (*policy.CompiledSet, uint64, error) {
	gen, err := nextGeneration(c.dir)
	if err != nil {
		return nil, 0, err
	}
	if gen == 0 {
		return nil, 0, nil
	}
	l, err := dns.NewLoader(c.dir, 8, c.maxBytes, c.compiler)
	if err != nil {
		return nil, 0, fmt.Errorf("ingest: open live loader: %w", err)
	}
	// The live set must be read under the same tag universe the engine uses. Without it the
	// loader refuses any generation carrying a client-scoped rule, Current() falls back to the
	// last unscoped generation, and the next compile compares the candidate against a set the
	// engine is not serving — so an expiry that removes a scoped rule compiles to "unchanged"
	// and the rule is never withdrawn from the data plane.
	l.SetClientTags(c.tags)
	l.PollOnce(ctx)
	set := l.Current()
	if set == nil || set.Generation == 0 {
		// No loadable generation: treat as none so the first publish is generation 1 rather
		// than silently colliding with an unreadable file.
		return nil, gen, nil
	}
	return set, gen, nil
}

// write stages the candidate, validates it with the loader, and renames it into place.
func (c *Compiler) write(ctx context.Context, set *policy.CompiledSet, sources []SourceRef) (uint64, error) {
	file := policy.SnapshotFile{
		// 3 is the format that carries Rule.Networks. An older build refuses it
		// rather than reading the network scope as absent — which is the point:
		// a scope that build cannot apply must not reach its engine at all.
		FormatVersion: 3,
		Compiler:      set.Compiler,
		WrittenAt:     set.CompiledAt,
		Set:           *set,
	}
	name := fmt.Sprintf("snapshot-%020d.json", set.Generation)
	// Stage names carry the pid and a nanosecond stamp: two writers on one directory must not
	// share a staging path even though they would pick the same generation. The generation
	// choice itself is single-writer — max(directory)+1 cannot serialise two compilers, and
	// the lock belongs to whoever schedules compiles, not here.
	unique := fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())
	stage := filepath.Join(c.dir, fmt.Sprintf(".candidate-%s-%s", unique, name))
	// The envelope is STREAMED to the stage file rather than marshalled into a []byte first: at
	// one million rules the encoded snapshot is ~240 MB, and holding it beside the rules that
	// produce it is most of what put the compile over its memory target (criterion 7).
	if err := encodeSnapshotFile(stage, file); err != nil {
		return 0, err
	}
	// The provenance file is staged and renamed BEFORE the snapshot: if it cannot be written,
	// nothing is live and the error is repairable by trying again. Writing it afterwards would
	// report a failure for a generation that is already published and that no later compile
	// can re-publish, because the content hash would make every retry a no-op.
	sourcesStage := filepath.Join(c.dir, fmt.Sprintf(".candidate-%s-sources", unique))
	if err := c.stageSources(sourcesStage, set.Generation, sources); err != nil {
		_ = os.Remove(stage)
		return 0, err
	}
	// Renaming the provenance first makes the snapshot rename the only commit point. An orphan
	// sidecar — one whose snapshot never landed — is harmless and must not be cleaned up by a
	// sweeper: the loader ignores the name, and a concurrent publisher may be about to write the
	// snapshot for it.
	if err := os.Rename(sourcesStage, c.sourcesPath(set.Generation)); err != nil {
		_ = os.Remove(stage)
		return 0, fmt.Errorf("ingest: publish provenance %d: %w", set.Generation, err)
	}

	// Validation loads and re-compiles the candidate, which is the largest allocation phase in a
	// publication. Returning the garbage accumulated so far to the runtime first keeps the peak a
	// function of what is live (the rules and their index) rather than of what has not been
	// collected yet, and it costs one collection on a path that already writes a file.
	runtime.GC()

	// Validate with the data plane's loader, against the same tag universe the binary would
	// pass it: a candidate that only this package can read is not a candidate.
	if err := c.validate(ctx, name, stage); err != nil {
		_ = os.Remove(stage)
		return 0, fmt.Errorf("ingest: refusing to publish %s: %w", name, err)
	}

	final := filepath.Join(c.dir, name)
	if err := os.Rename(stage, final); err != nil {
		return 0, fmt.Errorf("ingest: publish %s: %w", name, err)
	}
	if err := syncDir(c.dir); err != nil {
		return 0, err
	}
	return set.Generation, nil
}

// validate loads the candidate with the loader in a directory of its own. It copies the staged
// FILE rather than accepting the bytes, so the publisher never has to hold the encoded snapshot in
// memory to prove the data plane will accept it.
func (c *Compiler) validate(ctx context.Context, name, staged string) error {
	dir, err := os.MkdirTemp("", "aegis-validate-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := copyFile(staged, filepath.Join(dir, name)); err != nil {
		return err
	}
	l, err := dns.NewLoader(dir, 2, c.maxBytes, c.compiler)
	if err != nil {
		return err
	}
	l.SetClientTags(c.tags)
	l.PollOnce(ctx)
	set := l.Current()
	if set == nil || set.Generation == 0 {
		return fmt.Errorf("the data plane's loader did not accept the candidate")
	}
	return nil
}

// sourcesPath is where a generation's provenance lives. It cannot match the loader's snapshot
// pattern (`^snapshot-([0-9]{20})\.json$`), so the data plane neither reads it nor counts it as
// a generation: the suffix keeps it out of the loader's way by construction.
func (c *Compiler) sourcesPath(gen uint64) string {
	return filepath.Join(c.dir, fmt.Sprintf("snapshot-%020d.sources.json", gen))
}

func (c *Compiler) encodeSources(gen uint64, sources []SourceRef) ([]byte, error) {
	return json.Marshal(struct {
		Generation uint64      `json:"generation"`
		Sources    []SourceRef `json:"sources"`
	}{Generation: gen, Sources: sources})
}

func (c *Compiler) stageSources(path string, gen uint64, sources []SourceRef) error {
	body, err := c.encodeSources(gen, sources)
	if err != nil {
		return fmt.Errorf("ingest: encode provenance: %w", err)
	}
	return writeAndSync(path, body)
}

// ensureSources makes a live generation's provenance correct: it writes the file when it is
// missing, and rewrites it when it names different syncs than the ones that just produced the
// same content. It reports whether it wrote.
func (c *Compiler) ensureSources(gen uint64, sources []SourceRef) (bool, error) {
	want, err := c.encodeSources(gen, sources)
	if err != nil {
		return false, fmt.Errorf("ingest: encode provenance: %w", err)
	}
	if have, err := os.ReadFile(c.sourcesPath(gen)); err == nil && string(have) == string(want) {
		return false, nil
	}
	return true, writeAndSync(c.sourcesPath(gen), want)
}

// ErrPublishBusy reports that another publisher holds the snapshot directory's lock. It is a
// sentinel because a scheduler has to treat it as "retry shortly" rather than as an incident:
// match it with errors.Is, and treat a validation refusal as the different thing it is.
var ErrPublishBusy = errors.New("ingest: another publication is in progress")

// publishBusyError carries which directory and how long the publisher waited, so a caller can
// tell a momentary collision from a lock that has been held for the whole timeout.
type publishBusyError struct {
	dir    string
	waited time.Duration
}

func (e *publishBusyError) Error() string {
	return fmt.Sprintf("ingest: another publication is in progress in %s (waited %s); a held lock "+
		"means a live holder, so retry rather than investigate", e.dir, e.waited.Round(time.Millisecond))
}

func (e *publishBusyError) Unwrap() error { return ErrPublishBusy }

// lockTimeout bounds the wait for another publisher. It is short on purpose: a compile is a
// millisecond-scale operation, so a held lock means someone else is publishing right now, and
// waiting longer only delays the caller's own answer.
const lockTimeout = 2 * time.Second

// lock takes an exclusive advisory lock on the snapshot DIRECTORY'S INODE, or reports who has
// it.
//
// The inode is the identity, not the path string (D62): a symlink or a bind mount is the same
// directory and therefore the same lock, so every alias of the path serialises. A lock file
// inside the directory would be true for one spelling of the path and not for the files, and
// two publishers over one set of generations would never notice each other.
//
// There is deliberately NO stale-lock heuristic. flock is released when its holder dies, so a
// held lock means a live holder; a timeout-based "stale" rule would eventually break a
// legitimate slow publication, which is the one failure mode this lock exists to prevent.
func (c *Compiler) lock() (func(), error) {
	d, err := os.Open(c.dir)
	if err != nil {
		return nil, fmt.Errorf("ingest: open snapshot dir for locking: %w", err)
	}
	// Closing the directory fd releases the flock too; the explicit unlock is there so the
	// intent is readable, and the close is what keeps the descriptor from leaking.
	release := func() {
		_ = syscall.Flock(int(d.Fd()), syscall.LOCK_UN)
		_ = d.Close()
	}
	started := time.Now()
	for {
		err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return release, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			release()
			return nil, fmt.Errorf("ingest: take publish lock on %s: %w", c.dir, err)
		}
		if time.Since(started) >= lockTimeout {
			release()
			return nil, &publishBusyError{dir: c.dir, waited: time.Since(started)}
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// silentFeeds lists the feeds that have not published a well-formed empty document: no
// successful sync at all (never_synced), or a last successful sync that imported entries.
func (c *Compiler) silentFeeds(ctx context.Context) ([]string, error) {
	feeds, err := c.store.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	var silent []string
	for _, f := range feeds {
		sync, err := c.store.LastSuccessfulSync(ctx, f.ID)
		if err != nil {
			silent = append(silent, f.Name)
			continue
		}
		if sync.EntryCount > 0 {
			silent = append(silent, f.Name)
		}
	}
	sort.Strings(silent)
	return silent, nil
}

// nextGeneration reads the highest generation present in the directory, so it stays monotonic
// across restarts: memory is not consulted.
func nextGeneration(dir string) (uint64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("ingest: read snapshot dir: %w", err)
	}
	var max uint64
	for _, e := range entries {
		m := snapshotName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil {
			continue
		}
		if n > max {
			max = n
		}
	}
	return max, nil
}

// encodeSnapshotFile writes the envelope as compact JSON with the same escaping json.Marshal
// would produce, minus the trailing newline the stream encoder adds, so the bytes on disk are
// identical to the ones the marshalling version wrote.
func encodeSnapshotFile(path string, file policy.SnapshotFile) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("ingest: create %s: %w", path, err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	if err := json.NewEncoder(w).Encode(file); err != nil {
		_ = f.Close()
		return fmt.Errorf("ingest: encode %s: %w", path, err)
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return fmt.Errorf("ingest: flush %s: %w", path, err)
	}
	// Drop the encoder's trailing newline so the file matches the marshalled form byte for byte.
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("ingest: stat %s: %w", path, err)
	}
	if info.Size() > 0 {
		if err := f.Truncate(info.Size() - 1); err != nil {
			_ = f.Close()
			return fmt.Errorf("ingest: trim %s: %w", path, err)
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("ingest: sync %s: %w", path, err)
	}
	return f.Close()
}

// copyFile copies src to dst without holding either in memory.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func writeAndSync(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("ingest: create %s: %w", path, err)
	}
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		return fmt.Errorf("ingest: write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("ingest: sync %s: %w", path, err)
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("ingest: open dir %s: %w", dir, err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("ingest: sync dir %s: %w", dir, err)
	}
	return nil
}

func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + one + "s"
}

var _ = storage.FormatHosts
