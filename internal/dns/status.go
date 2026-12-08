package dns

import (
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// Hash is the engine's spelling of the shared digest type (contract v1.0.4
// "Encoding rules" §1: declared in policy, aliased by every package permitted to
// import it; a duplicate would be a drift risk that needs a parity test, an alias
// cannot drift). The data plane already imports policy to call Compile and Evaluate.
type Hash = policy.Hash

// FailureClass is the typed discriminator for why a candidate was refused: the stage
// that rejected it, never a free-form string an operator has to parse.
type FailureClass string

const (
	// FailureIO is a read/stat failure: the file vanished, permissions changed.
	FailureIO FailureClass = "io"
	// FailureDecode is not JSON, not an envelope, or trailing content.
	FailureDecode FailureClass = "decode"
	// FailureEnvelope is a well-formed envelope violating a rule: format_version,
	// generation agreement, compiler agreement, size bound.
	FailureEnvelope FailureClass = "envelope"
	// FailureOrder is a rule slice that is not in the documented total order.
	FailureOrder FailureClass = "order"
	// FailureCompile is a rule set policy.Compile refused.
	FailureCompile FailureClass = "compile"
	// FailureDigest is a ContentHash that is not the recompute under "Encoding rules"
	// §7: a second encoding or damaged bytes, never a compiler-version difference.
	FailureDigest FailureClass = "digest"
)

// fileStamp identifies a candidate file's content for stamp replacement. An atomic
// publication renames a new file into place, so size+mtime changes when the
// candidate is replaced.
type fileStamp struct {
	size int64
	mod  time.Time
}

// FailedCandidate is the single-valued stamp of the candidate that failed most
// recently: which file, how many attempts against that same file, and why.
type FailedCandidate struct {
	Path       string       `json:"path"`
	Generation uint64       `json:"generation"` // from the filename, which is authoritative for selection
	Class      FailureClass `json:"class"`      // typed discriminator; branch on this, never on Reason
	Reason     string       `json:"reason"`     // human text from the typed error; not the identity signal
	Attempts   int          `json:"attempts"`   // failed attempts for THIS candidate identity, reset when replaced
	FirstSeen  time.Time    `json:"first_seen"`

	// Candidate identity: a different path, size or mtime is a different candidate,
	// so the stamp is replaced with Attempts reset.
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

// EngineStatus is the in-process readiness and liveness observable (D10). M1 has no
// HTTP, so the listener's accept path gates on this value and M3's /health and any
// metric become renderings of it.
// LoadState is the pre-publication state the answer path must distinguish (D24(a)):
// an empty directory has nothing to enforce, while a refused candidate means policy
// exists and is not in force. Answering NOERROR in the second case claims a name is
// clean when it was never checked.
type LoadState int

const (
	// LoadStateLive means a generation is published and enforcing.
	LoadStateLive LoadState = iota
	// LoadStateEmpty means no candidate existed yet: allow-on-nil, Detail
	// "not_published" (D13 stands).
	LoadStateEmpty
	// LoadStateRefused means a candidate existed and none could be loaded, with no
	// live generation: SERVFAIL, Detail "load_failed".
	LoadStateRefused
)

type EngineStatus struct {
	// Ready is the accept gate: "a Compile-produced set is being enforced". It stays
	// true while last-known-good serves, because a refused newer generation is
	// staleness, not an outage. It is false only when nothing is enforcing.
	Ready     bool `json:"ready"`
	Published bool `json:"published"`
	// LastKnownGood is true when the serving set came from an earlier successful load
	// and the newest load attempt is failing.
	LastKnownGood bool `json:"last_known_good"`

	Generation uint64 `json:"generation"`
	// SnapshotHash is the published ContentHash. It is a pointer so that "nothing
	// published yet" is the absence of the key rather than an unencodable empty
	// digest: Hash.MarshalJSON rejects "", and cold start is exactly the state this
	// payload exists to report (Encoding rules §1(e), M1 criterion 3(g)). A non-nil
	// value is still validated, so an invalid digest remains a hard error.
	SnapshotHash *Hash     `json:"snapshot_hash,omitempty"`
	Rules        int       `json:"rules"`
	LoadedAt     time.Time `json:"loaded_at"`

	// WriterCompiler is provenance (D11), never a gate: the semver of the build that
	// wrote the live snapshot.
	WriterCompiler string `json:"writer_compiler,omitempty"`

	// LoadErrors counts failed load attempts: monotone, never reset by a success.
	LoadErrors    uint64 `json:"load_errors"`
	LastLoadError string `json:"last_load_error,omitempty"`
	// Failed is the stamp of the most recently failed load attempt.
	Failed *FailedCandidate `json:"failed,omitempty"`

	InstanceID    string        `json:"instance_id,omitempty"`
	Inflight      int           `json:"inflight"`
	DroppedEvents uint64        `json:"dropped_events"` // from EventSink.Dropped()
	Uptime        time.Duration `json:"uptime"`
	// --- packet-path counters, filled by the engine from the listener ----------
	// InflightShed counts queries (unit: queries) dropped because limits.max_inflight
	// was already saturated. It is a MONOTONE counter: it only ever increases and is
	// never reset, so a rate can be derived from two readings. Nothing else in the tree
	// may hold a second copy; M3's gauge and /health render this value.
	InflightShed uint64 `json:"inflight_shed"`
	// TCPRetries counts queries (unit: queries) re-asked over TCP because the UDP answer
	// came back truncated. Monotone; never reset.
	TCPRetries uint64 `json:"tcp_retries"`
	// UnboundQueries counts queries (unit: queries) whose source address matched no
	// clients[] binding, so the question was answered from unscoped rules only (D44).
	// Monotone for the process lifetime; never reset. It is the observable that makes a
	// source losing its tag visible — at boot nothing can show it, and after a config
	// edit D43 refuses the widening, so this counter is how an operator sees the
	// question rather than the edit.
	UnboundQueries uint64 `json:"unbound_queries"`
	// RouteMisses counts queries (unit: queries) from a tagged client that the route
	// table could not answer: SERVFAIL with no upstream reached (D50). Monotone, never
	// reset. It is the routing twin of UnboundQueries — a scoped route that cannot answer
	// is indistinguishable from one that never matched unless the case is counted.
	RouteMisses uint64 `json:"route_misses"`
	// RestartRequired names the config paths a SIGHUP could not apply because they need
	// a rebind (D24(b)). Empty means the running config is the file on disk.
	RestartRequired []string `json:"restart_required,omitempty"`
}

// Status reports readiness and provenance. It performs no I/O.
func (l *Loader) Status() EngineStatus {
	live := l.live.Load()

	l.mu.Lock()
	st := EngineStatus{
		// D26(c): readiness describes the loader/engine relation, never the content of
		// the set. A published zero-rule generation is enforcing exactly the policy it
		// was given, so it is ready; emptiness is reported by Rules, not by readiness.
		Ready:          live != nil,
		Published:      live != nil,
		Generation:     0,
		WriterCompiler: l.writerCompiler,
		LoadedAt:       l.loadedAt,
		LastLoadError:  l.lastErr,
	}
	if l.failed != nil {
		cp := *l.failed
		st.Failed = &cp
	}
	failing := l.failing
	l.mu.Unlock()

	st.LoadErrors = l.loadErrors.Load()
	st.Uptime = time.Since(l.started)
	if live != nil {
		st.Generation = live.Generation
		h := Hash(live.ContentHash)
		st.SnapshotHash = &h
		st.Rules = len(live.Rules)
	}
	st.LastKnownGood = failing && st.Rules > 0
	return st
}

// failureClass maps an error to its typed discriminator when the loader did not
// attach one at the refusing stage.
func failureClass(err error) FailureClass {
	var me *MalformedError
	if errors.As(err, &me) {
		return me.Class
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return FailureIO
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return FailureIO
	}
	var se *json.SyntaxError
	var ute *json.UnmarshalTypeError
	if errors.As(err, &se) || errors.As(err, &ute) {
		return FailureDecode
	}
	return FailureDecode
}

// MalformedError attaches a typed class to a refusal so the stamp does not depend on
// message text.
type MalformedError struct {
	Class FailureClass
	Err   error
}

func (e *MalformedError) Error() string { return e.Err.Error() }
func (e *MalformedError) Unwrap() error { return e.Err }
