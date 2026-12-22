package dns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

const testCompiler = "0.1.0"

const testHash = "0723260c16cf9c31b65f877151a6cb9a892a4376756ed9ee37339ed167122806"

var testNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func blockedRule(id, pattern string) policy.Rule {
	return policy.Rule{
		ID:      id,
		Pattern: pattern,
		Match:   policy.MatchSubdomains,
		Action:  policy.ActionNXDomain,
		Source:  policy.SourceManual,
	}
}

// compileFile builds a valid envelope for gen over rules, the way the management
// plane would: Compile, then wrap.
func compileFile(t *testing.T, gen uint64, rules []policy.Rule, compiler string) policy.SnapshotFile {
	t.Helper()
	set, err := policy.Compile(policy.CompileSpec{Generation: gen, Compiler: compiler, CompiledAt: testNow, Rules: rules})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return policy.SnapshotFile{
		// 3 is what the management plane's publisher writes now that rules can
		// carry a network scope; the loader accepts it and every older format it
		// can read without losing a scope (see TestLoaderReadsFormatVersion2).
		FormatVersion: 3,
		Compiler:      compiler,
		WrittenAt:     testNow,
		Set:           *set,
	}
}

// writeFile marshals file under the canonical generation filename.
func writeFile(t *testing.T, dir string, gen uint64, file policy.SnapshotFile) string {
	t.Helper()
	b, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	path := filepath.Join(dir, fmt.Sprintf("snapshot-%020d.json", gen))
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func writeSnapshot(t *testing.T, dir string, gen uint64, rules []policy.Rule) string {
	t.Helper()
	return writeFile(t, dir, gen, compileFile(t, gen, rules, testCompiler))
}

func newTestLoader(t *testing.T, dir string) *Loader {
	t.Helper()
	l, err := NewLoader(dir, 8, 1<<20, testCompiler)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	return l
}

// TestLoaderReadinessGateIsClosedBeforePublication is M1 criterion 3(e): a loader
// over an empty directory is NOT ready and publishes nothing until the cold-start
// empty compiled set exists. Without this gate, allow-on-nil would be a fail-open
// path: a wiring bug that left the pointer nil would serve everything as allow
// while health looked fine.
func TestLoaderReadinessGateIsClosedBeforePublication(t *testing.T) {
	dir := t.TempDir()
	l := newTestLoader(t, dir)

	if l.Ready() {
		t.Fatal("loader reported ready before publishing anything")
	}
	if l.Current() != nil {
		t.Fatal("Current() is non-nil before the first publication")
	}

	res := l.PollOnce(context.Background())
	if !l.Ready() {
		t.Fatal("loader still not ready after its first poll")
	}
	if res.Changed {
		t.Fatal("the cold-start empty set was reported as a changed generation")
	}
	got := l.Current()
	if got == nil || got.Generation != 0 {
		t.Fatalf("cold-start set = %+v, want a compiled empty set at generation 0", got)
	}
	// Cold start is a *compiled* empty set: evaluating it must not panic and must
	// allow everything.
	if dec := policy.Evaluate(got, policy.MatchInput{QName: "anything.test", Now: testNow}); dec.Action != policy.ActionAllow || dec.Reason != "no_match" {
		t.Fatalf("cold start decision = %+v, want allow/no_match", dec)
	}
}

func TestLoaderPublishesNewestValidGeneration(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 5, []policy.Rule{blockedRule("r-1", "blocked.test")})
	l := newTestLoader(t, dir)

	res := l.PollOnce(context.Background())
	if res.Err != nil {
		t.Fatalf("poll: %v", res.Err)
	}
	if !res.Changed || res.Generation != 5 {
		t.Fatalf("poll = %+v, want changed generation 5", res)
	}
	if l.LoadErrors() != 0 || l.LastLoadError() != "" {
		t.Fatalf("errors=%d last=%q, want 0 and empty", l.LoadErrors(), l.LastLoadError())
	}

	dec := policy.Evaluate(l.Current(), policy.MatchInput{QName: "a.blocked.test", Now: testNow})
	if dec.Action != policy.ActionNXDomain {
		t.Fatalf("decision = %s, want nxdomain", dec.Action)
	}

	// A second poll with nothing new must not reload or re-count.
	res = l.PollOnce(context.Background())
	if res.Changed || res.Generation != 5 || res.Err != nil {
		t.Fatalf("second poll = %+v, want unchanged generation 5", res)
	}
}

// TestLoaderRejectsMalformed is M1 criterion 3: a corrupt generation N+1 leaves the
// engine on N, counts exactly one load error and records the reason.
func TestLoaderRejectsMalformed(t *testing.T) {
	good := []policy.Rule{blockedRule("r-1", "blocked.test")}

	cases := []struct {
		name   string
		tamper func(t *testing.T, dir string, file policy.SnapshotFile)
	}{
		{
			name: "not JSON",
			tamper: func(t *testing.T, dir string, _ policy.SnapshotFile) {
				writeRaw(t, dir, 2, []byte("{not json"))
			},
		},
		{
			// D38(d): version 1 carries no client scope, so it is refused rather than
			// read as "no scope".
			name: "format_version 1",
			tamper: func(t *testing.T, dir string, file policy.SnapshotFile) {
				file.FormatVersion = 1
				writeFile(t, dir, 2, file)
			},
		},
		{
			// The forward gate: a version this build does not know may carry a
			// scope it cannot apply, so it is refused rather than read as
			// "no scope". (Version 3 — the one that adds Rule.Networks — is
			// accepted; see the acceptance tests.)
			name: "format_version 4",
			tamper: func(t *testing.T, dir string, file policy.SnapshotFile) {
				file.FormatVersion = 4
				writeFile(t, dir, 2, file)
			},
		},
		{
			name: "filename/envelope generation mismatch",
			tamper: func(t *testing.T, dir string, file policy.SnapshotFile) {
				// Envelope claims a different generation than the filename carries.
				file.Set.Generation = 7
				b, _ := json.Marshal(file)
				writeRaw(t, dir, 2, b)
			},
		},
		{
			// The contract's requirement: the envelope copy and the payload copy must
			// agree. (A writer/reader version difference is NOT an error — see
			// TestLoaderAcceptsSnapshotFromAnotherCompilerVersion.)
			name: "envelope compiler differs from set compiler",
			tamper: func(t *testing.T, dir string, file policy.SnapshotFile) {
				file.Compiler = "9.9.9"
				writeFile(t, dir, 2, file)
			},
		},
		{
			name: "compiler not semver",
			tamper: func(t *testing.T, dir string, file policy.SnapshotFile) {
				file.Compiler = "not-semver"
				file.Set.Compiler = "not-semver"
				writeFile(t, dir, 2, file)
			},
		},
		{
			name: "digest mismatch",
			tamper: func(t *testing.T, dir string, file policy.SnapshotFile) {
				file.Set.ContentHash = policy.Hash(strings.Repeat("ab", 32))
				writeFile(t, dir, 2, file)
			},
		},
		{
			name: "invalid rule",
			tamper: func(t *testing.T, dir string, file policy.SnapshotFile) {
				file.Set.Rules[0].Pattern = "UPPER.test"
				writeFile(t, dir, 2, file)
			},
		},
		{
			name: "unknown field",
			tamper: func(t *testing.T, dir string, file policy.SnapshotFile) {
				b, _ := json.Marshal(file)
				b = append(b[:len(b)-1], []byte(`,"surprise":1}`)...)
				writeRaw(t, dir, 2, b)
			},
		},
		{
			name: "out of order",
			tamper: func(t *testing.T, dir string, file policy.SnapshotFile) {
				file.Set.Rules = []policy.Rule{
					blockedRule("r-2", "deep.a.blocked.test"),
					blockedRule("r-1", "blocked.test"),
				}
				writeFile(t, dir, 2, file)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSnapshot(t, dir, 1, good)
			l := newTestLoader(t, dir)
			if res := l.PollOnce(context.Background()); res.Generation != 1 || res.Err != nil {
				t.Fatalf("baseline poll = %+v", res)
			}

			tc.tamper(t, dir, compileFile(t, 2, good, testCompiler))

			res := l.PollOnce(context.Background())
			if res.Changed {
				t.Fatal("a malformed generation changed the live set")
			}
			if res.Generation != 1 || l.Current().Generation != 1 {
				t.Fatalf("live generation = %d/%d, want 1", res.Generation, l.Current().Generation)
			}
			if l.LoadErrors() != 1 {
				t.Fatalf("LoadErrors = %d, want exactly 1", l.LoadErrors())
			}
			if l.LastLoadError() == "" {
				t.Fatal("LastLoadError is empty after a malformed generation")
			}
			// M1 3(f)(iii): last-known-good is still enforcing, so Ready stays true
			// and LastKnownGood says the serving generation is older than the newest
			// candidate. A bad publish must not take a working resolver out of service.
			st := l.Status()
			if !st.Ready {
				t.Fatal("Ready went false while a non-empty last-known-good was enforcing")
			}
			if !st.LastKnownGood {
				t.Fatalf("status does not report last-known-good in use: %+v", st)
			}
			if !st.Published || st.Rules == 0 {
				t.Fatalf("status = %+v, want a published non-empty set", st)
			}
			// Generation N still resolves.
			dec := policy.Evaluate(l.Current(), policy.MatchInput{QName: "x.blocked.test", Now: testNow})
			if dec.Action != policy.ActionNXDomain {
				t.Fatalf("still-serving set decided %s, want nxdomain", dec.Action)
			}
		})
	}
}

// TestLoaderRejectsOutOfOrderNamingPair is M1 criterion 3(c): the refusal comes
// from policy.ValidateOrder and names both indices and both rule IDs.
func TestLoaderRejectsOutOfOrderNamingPair(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 1, []policy.Rule{blockedRule("r-1", "blocked.test")})
	l := newTestLoader(t, dir)
	l.PollOnce(context.Background())

	file := compileFile(t, 2, []policy.Rule{blockedRule("r-1", "blocked.test")}, testCompiler)
	// Two labels before four: the reverse of the documented order, so the first
	// offending pair is (0, 1).
	file.Set.Rules = []policy.Rule{
		blockedRule("aaa-first", "blocked.test"),
		blockedRule("zzz-last", "deep.a.blocked.test"),
	}
	writeFile(t, dir, 2, file)

	res := l.PollOnce(context.Background())
	if res.Err == nil {
		t.Fatal("out-of-order generation was accepted")
	}
	var ve *policy.ValueError
	if !errors.As(res.Err, &ve) {
		t.Fatalf("error %T is not a *policy.ValueError: %v", res.Err, res.Err)
	}
	msg := ve.Error()
	for _, want := range []string{"rules[0]", "rules[1]", "zzz-last", "aaa-first"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("order error %q does not name %q", msg, want)
		}
	}
	if l.Current().Generation != 1 {
		t.Fatalf("live generation = %d, want 1 (refused, not reordered)", l.Current().Generation)
	}
}

// TestLoaderFallsThroughToLowerGeneration is criterion 3(a): N+1 corrupt must not
// stall a later valid N+2.
func TestLoaderFallsThroughToLowerGeneration(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 1, []policy.Rule{blockedRule("r-1", "blocked.test")})
	l := newTestLoader(t, dir)
	l.PollOnce(context.Background())

	writeRaw(t, dir, 2, []byte("{"))
	writeSnapshot(t, dir, 3, []policy.Rule{blockedRule("r-9", "newer.test")})

	res := l.PollOnce(context.Background())
	if res.Err != nil {
		t.Fatalf("poll error: %v", res.Err)
	}
	if res.Generation != 3 || !res.Changed {
		t.Fatalf("poll = %+v, want generation 3 loaded past the corrupt 2", res)
	}
	dec := policy.Evaluate(l.Current(), policy.MatchInput{QName: "newer.test", Now: testNow})
	if dec.Action != policy.ActionNXDomain {
		t.Fatalf("generation 3 not serving: %s", dec.Action)
	}
}

// TestLoaderKeepsLastKnownGoodWhenEverythingIsCorrupt is criterion 3(b).
func TestLoaderKeepsLastKnownGoodWhenEverythingIsCorrupt(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 1, []policy.Rule{blockedRule("r-1", "blocked.test")})
	l := newTestLoader(t, dir)
	l.PollOnce(context.Background())

	writeRaw(t, dir, 2, []byte("{"))
	writeRaw(t, dir, 3, []byte(`{"format_version":2}`))

	res := l.PollOnce(context.Background())
	if res.Changed {
		t.Fatal("live set changed despite every newer generation being corrupt")
	}
	if l.Current().Generation != 1 {
		t.Fatalf("live generation = %d, want last-known-good 1", l.Current().Generation)
	}
	if l.LoadErrors() == 0 {
		t.Fatal("no load error counted")
	}
	dec := policy.Evaluate(l.Current(), policy.MatchInput{QName: "x.blocked.test", Now: testNow})
	if dec.Action != policy.ActionNXDomain {
		t.Fatal("last-known-good stopped blocking")
	}

	// M1 3(f)(iii): every file corrupt, last-known-good still enforcing -> ready.
	st := l.Status()
	if !st.Ready || !st.LastKnownGood || st.Generation != 1 || st.Rules != 1 {
		t.Fatalf("status = %+v, want ready LKG at generation 1 with 1 rule", st)
	}
	if !st.Published {
		t.Fatal("Published false while a set is serving")
	}
}

func hashPtr(s string) *Hash { h := Hash(s); return &h }

// TestEngineStatusSnapshotHashIsOptional is M1 criterion 3(g) (contract v1.0.4,
// D12): the zero status must marshal, with no snapshot_hash key, and a published
// status must carry the live ContentHash.
func TestEngineStatusSnapshotHashIsOptional(t *testing.T) {
	b, err := json.Marshal(EngineStatus{})
	if err != nil {
		t.Fatalf("json.Marshal(EngineStatus{}) = %v, want no error (cold start must be serialisable)", err)
	}
	var zero map[string]json.RawMessage
	if err := json.Unmarshal(b, &zero); err != nil {
		t.Fatalf("unmarshal zero status: %v", err)
	}
	if _, present := zero["snapshot_hash"]; present {
		t.Fatalf("zero status carries snapshot_hash: %s", b)
	}

	// After publication it is present and equals the live ContentHash.
	dir := t.TempDir()
	writeSnapshot(t, dir, 4, []policy.Rule{blockedRule("r-1", "blocked.test")})
	l := newTestLoader(t, dir)
	l.PollOnce(context.Background())

	st := l.Status()
	if st.SnapshotHash == nil {
		t.Fatal("published status has no SnapshotHash")
	}
	if *st.SnapshotHash != l.Current().ContentHash {
		t.Fatalf("SnapshotHash = %s, want %s", *st.SnapshotHash, l.Current().ContentHash)
	}
	b, err = json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal published status: %v", err)
	}
	var pub map[string]json.RawMessage
	if err := json.Unmarshal(b, &pub); err != nil {
		t.Fatalf("unmarshal published status: %v", err)
	}
	if got := string(pub["snapshot_hash"]); got != `"`+string(l.Current().ContentHash)+`"` {
		t.Fatalf("published snapshot_hash = %s, want %q", got, l.Current().ContentHash)
	}

	// A populated round trip preserves every field.
	var back EngineStatus
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if back.Generation != st.Generation || back.Rules != st.Rules || back.Ready != st.Ready ||
		back.Published != st.Published || back.WriterCompiler != st.WriterCompiler ||
		back.LoadErrors != st.LoadErrors || back.Uptime != st.Uptime {
		t.Fatalf("round trip lost fields: got %+v want %+v", back, st)
	}
	if back.SnapshotHash == nil || *back.SnapshotHash != *st.SnapshotHash {
		t.Fatalf("round trip lost SnapshotHash")
	}
}

// TestEngineStatusJSONShape pins that the struct must match the pinned
// v1.0.4 declaration field-for-field with its json tags, so a renderer emits the
// contract's member names rather than Go-cased ones.
func TestEngineStatusJSONShape(t *testing.T) {
	st := EngineStatus{
		Ready: true, Published: true, LastKnownGood: false,
		Generation: 7, SnapshotHash: hashPtr(testHash), Rules: 3,
		WriterCompiler: "0.1.0", LoadErrors: 2, LastLoadError: "boom",
		Failed:     &FailedCandidate{Path: "/x", Class: FailureDigest, Reason: "r", Attempts: 2},
		InstanceID: "node-1", Inflight: 4, DroppedEvents: 5, Uptime: time.Second,
	}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := []string{
		"ready", "published", "last_known_good", "generation", "snapshot_hash",
		"rules", "loaded_at", "writer_compiler", "load_errors", "last_load_error",
		"failed", "instance_id", "inflight", "dropped_events", "uptime",
		// v1.0.23: the packet-path counters are on the status observable, so M3's
		// gauge and /health render one value rather than keeping a second tally.
		// v1.0.29: unbound sources are a counter too (D44). v1.0.34: so are tagged
		// queries the route table could not answer (D50).
		"inflight_shed", "tcp_retries", "unbound_queries", "route_misses",
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("status JSON missing %q (got %s)", k, b)
		}
	}
	if len(got) != len(want) {
		t.Errorf("status JSON has %d members, want %d: %s", len(got), len(want), b)
	}
	if string(got["failed"]) != "" {
		var fc map[string]json.RawMessage
		if err := json.Unmarshal(got["failed"], &fc); err != nil {
			t.Fatalf("failed stamp: %v", err)
		}
		for _, k := range []string{"path", "generation", "class", "reason", "attempts", "first_seen", "size", "mod_time"} {
			if _, ok := fc[k]; !ok {
				t.Errorf("failed stamp missing %q", k)
			}
		}
	}
}

// TestSwappedSetIsCompileOutput is M1 criterion 3(d). The published pointer must be
// a *CompiledSet that Compile produced: Evaluate panics on anything else, so a
// successful decision on Current() is the proof that no decoded struct was swapped.
func TestSwappedSetIsCompileOutput(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 4, []policy.Rule{blockedRule("r-1", "blocked.test")})
	l := newTestLoader(t, dir)
	l.PollOnce(context.Background())

	// No panic: the swapped value came from Compile.
	if got := policy.Evaluate(l.Current(), policy.MatchInput{QName: "x.blocked.test", Now: testNow}); got.Action != policy.ActionNXDomain {
		t.Fatalf("swapped set decided %s", got.Action)
	}

	// And the decoded envelope itself is refused, which is the backstop.
	var decoded policy.CompiledSet
	b, _ := json.Marshal(compileFile(t, 4, nil, testCompiler).Set)
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("unmarshal set: %v", err)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("Evaluate accepted a decoded set; the swap contract is unenforced")
			}
		}()
		_ = policy.Evaluate(&decoded, policy.MatchInput{QName: "x.blocked.test", Now: testNow})
	}()
}

// TestLoaderAcceptsSnapshotFromAnotherCompilerVersion: the loader
// must not refuse a snapshot because it was written by a different compiler build:
// the contract detects incompatibility with FormatVersion and the ContentHash
// recompute, and refusing on the semver alone would make a routine upgrade reject
// every existing snapshot, publish the empty set, report ready and answer allow for
// everything — a fail-open behind green readiness.
func TestLoaderAcceptsSnapshotFromAnotherCompilerVersion(t *testing.T) {
	dir := t.TempDir()
	// Written by 0.0.9 (both envelope and set agree; digest is over these rules).
	writeFile(t, dir, 3, compileFile(t, 3, []policy.Rule{blockedRule("r-1", "blocked.test")}, "0.0.9"))

	l := newTestLoader(t, dir) // this loader is 0.1.0
	res := l.PollOnce(context.Background())
	if res.Err != nil {
		t.Fatalf("loader refused a snapshot from another compiler version: %v", res.Err)
	}
	if !l.Ready() || l.Current().Generation != 3 {
		t.Fatalf("ready=%v generation=%d, want ready at generation 3", l.Ready(), l.Current().Generation)
	}
	if n := len(l.Current().Rules); n != 1 {
		t.Fatalf("published %d rules, want 1 (an empty set here would be the fail-open)", n)
	}
	if dec := policy.Evaluate(l.Current(), policy.MatchInput{QName: "x.blocked.test", Now: testNow}); dec.Action != policy.ActionNXDomain {
		t.Fatalf("decision = %s, want nxdomain", dec.Action)
	}
}

func TestLoaderIgnoresNonCandidateFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"snapshot-1.json",
		"snapshot-00000000000000000002.json.tmp",
		"notes.txt",
		"snapshot-abcdefghijklmnopqrst.json",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	l := newTestLoader(t, dir)
	if l.Ready() {
		t.Fatal("loader ready before the first poll")
	}
	res := l.PollOnce(context.Background())
	if res.Changed || res.Generation != 0 {
		t.Fatalf("poll = %+v, want unchanged cold start", res)
	}
	// No file in the directory is a candidate: that is a true cold start, so the
	// empty compiled set is legitimately ready and nothing is a load error.
	if !l.Ready() {
		t.Fatal("cold-start publication did not make the loader ready")
	}
	if res.Err != nil || l.LoadErrors() != 0 {
		t.Fatalf("err=%v errors=%d, want no error for a directory with no candidates", res.Err, l.LoadErrors())
	}
}

func TestNewLoaderValidatesArguments(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name          string
		dir           string
		maxCandidates int
		maxBytes      int64
		compiler      string
	}{
		{"no dir", "", 8, 1 << 20, testCompiler},
		{"no candidates", dir, 0, 1 << 20, testCompiler},
		{"no bytes", dir, 8, 0, testCompiler},
		{"bad compiler", dir, 8, 1 << 20, "not-semver"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewLoader(tc.dir, tc.maxCandidates, tc.maxBytes, tc.compiler); err == nil {
				t.Fatal("NewLoader accepted invalid arguments")
			}
		})
	}
}

// TestLoadErrorCounterIsPerAttempt is D9: three polls against one unchanged corrupt
// file are +3, never reset, and the stamp names the same candidate with the attempt
// count while the counter says how often.
func TestLoadErrorCounterIsPerAttempt(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 1, []policy.Rule{blockedRule("r-1", "blocked.test")})
	l := newTestLoader(t, dir)
	l.PollOnce(context.Background())

	writeRaw(t, dir, 2, []byte("{"))

	for i := 1; i <= 3; i++ {
		res := l.PollOnce(context.Background())
		if res.Err == nil {
			t.Fatalf("poll %d: expected a refusal", i)
		}
		if got := l.LoadErrors(); got != uint64(i) {
			t.Fatalf("after poll %d LoadErrors = %d, want %d (per attempt, monotone)", i, got, i)
		}
		st := l.Status()
		if st.Failed == nil {
			t.Fatalf("after poll %d there is no failed-candidate stamp", i)
		}
		if st.Failed.Attempts != i {
			t.Fatalf("after poll %d stamp attempts = %d, want %d", i, st.Failed.Attempts, i)
		}
		if st.Failed.Class == "" || st.Failed.Path == "" || st.Failed.Generation != 2 {
			t.Fatalf("stamp does not identify the candidate: %+v", st.Failed)
		}
	}
}

// TestFailedStampIsReplacedAndCleared covers the other half of D9: a different
// candidate replaces the stamp (attempts restart at 1), and a success clears it
// while the counter keeps its value.
func TestFailedStampIsReplacedAndCleared(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 1, []policy.Rule{blockedRule("r-1", "blocked.test")})
	l := newTestLoader(t, dir)
	l.PollOnce(context.Background())

	writeRaw(t, dir, 2, []byte("{"))
	l.PollOnce(context.Background())
	l.PollOnce(context.Background())
	if got := l.Status().Failed.Attempts; got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}

	// A different candidate (new generation, different path) replaces the stamp.
	writeRaw(t, dir, 3, []byte("["))
	res := l.PollOnce(context.Background())
	if res.Err == nil {
		t.Fatal("expected a refusal for generation 3")
	}
	st := l.Status()
	if st.Failed.Generation != 3 {
		t.Fatalf("stamp generation = %d, want 3 (replaced)", st.Failed.Generation)
	}
	if st.Failed.Attempts != 1 {
		t.Fatalf("replaced stamp attempts = %d, want 1", st.Failed.Attempts)
	}
	before := l.LoadErrors()

	// A success clears the stamp and does NOT reset the counter.
	writeSnapshot(t, dir, 4, []policy.Rule{blockedRule("r-2", "newer.test")})
	res = l.PollOnce(context.Background())
	if res.Err != nil || !res.Changed {
		t.Fatalf("poll = %+v, want generation 4 loaded", res)
	}
	st = l.Status()
	if st.Failed != nil || st.LastLoadError != "" {
		t.Fatalf("stamp not cleared on success: %+v", st)
	}
	if l.LoadErrors() < before || l.LoadErrors() == 0 {
		t.Fatalf("counter reset by success: before=%d after=%d", before, l.LoadErrors())
	}
	if !st.Ready || st.Generation != 4 || st.Rules != 1 {
		t.Fatalf("status after success = %+v", st)
	}
	if st.WriterCompiler != testCompiler {
		t.Fatalf("status writer compiler = %q, want %q", st.WriterCompiler, testCompiler)
	}
}

// TestNoLKGIsNotReadyAndAllows covers the no-last-known-good half of the never-ready
// rule: candidates exist, none load, nothing was ever published but the empty set,
// so readiness is false while queries answer allow.
func TestNoLKGIsNotReadyAndAllows(t *testing.T) {
	dir := t.TempDir()
	writeRaw(t, dir, 1, []byte("{"))
	l := newTestLoader(t, dir)

	res := l.PollOnce(context.Background())
	if res.Err == nil {
		t.Fatal("expected a refusal")
	}
	if l.Ready() {
		t.Fatal("loader ready with candidates present and nothing enforcing")
	}
	st := l.Status()
	if st.Published {
		t.Fatal("Published is true although nothing was ever published")
	}
	if st.Failed == nil {
		t.Fatal("no failed-candidate stamp for the corrupt file")
	}
	if st.Generation != 0 || st.Rules != 0 || st.LastKnownGood {
		t.Fatalf("status = %+v, want empty non-LKG state", st)
	}
	if dec := policy.Evaluate(l.Current(), policy.MatchInput{QName: "x.test", Now: testNow}); dec.Action != policy.ActionAllow {
		t.Fatalf("pre-publication set decided %s, want allow while not ready", dec.Action)
	}
}

func writeRaw(t *testing.T, dir string, gen uint64, b []byte) {
	t.Helper()
	path := filepath.Join(dir, fmt.Sprintf("snapshot-%020d.json", gen))
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatalf("write raw %s: %v", path, err)
	}
}

// TestReadyEqualsPublished is D26(c): readiness describes the loader/engine relation,
// never the content of the set. A deliberately empty policy is enforcing the policy it
// was given; reporting it unready makes a healthy deployment look broken.
func TestReadyEqualsPublished(t *testing.T) {
	// 1. Cold start: nothing published yet.
	dir := t.TempDir()
	l := newTestLoader(t, dir)
	assertReadyEqualsPublished(t, l, "cold start")

	// 2. Cold-start empty set published: a zero-rule generation IS ready.
	l.PollOnce(context.Background())
	st := l.Status()
	if !st.Published || !st.Ready || st.Rules != 0 {
		t.Fatalf("zero-rule published set: published=%v ready=%v rules=%d", st.Published, st.Ready, st.Rules)
	}

	// 3. Last-known-good after a refused newer candidate.
	writeSnapshot(t, dir, 2, []policy.Rule{blockedRule("r-1", "blocked.test")})
	l.PollOnce(context.Background())
	writeRaw(t, dir, 3, []byte("not a snapshot"))
	l.PollOnce(context.Background())
	assertReadyEqualsPublished(t, l, "last-known-good")

	// 4. Refused candidate with no live generation.
	dir2 := t.TempDir()
	writeRaw(t, dir2, 1, []byte("not a snapshot"))
	l2 := newTestLoader(t, dir2)
	l2.PollOnce(context.Background())
	assertReadyEqualsPublished(t, l2, "refused, never published")
}

func assertReadyEqualsPublished(t *testing.T, l *Loader, what string) {
	t.Helper()
	st := l.Status()
	if st.Ready != st.Published {
		t.Fatalf("%s: ready=%v published=%v, want them equal (D26(c))", what, st.Ready, st.Published)
	}
}
