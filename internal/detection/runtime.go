package detection

// The periodic pass: read one batch of rows past the durable cursor, feed the detectors,
// collect their candidates, advance the cursor.
//
// The bounds the pass holds, from docs/design/detection.md:
//
//   - One pass does bounded work: one batch read, one collector call, one cursor write.
//     Passes never queue up behind each other — the ticker drops ticks while a pass
//     runs — so a slow pass is a late pass, not a growing backlog, and its lateness is
//     visible as cursor age in the status read.
//   - A panicking detector is isolated: the panic is caught at the detector boundary,
//     counted, named in status, and the pass continues with the other detectors. The
//     rows a faulted detector missed are a hole in that detector's state — a late or
//     wrong finding, the worst case the design allows — never a stopped pipeline.
//   - The cursor advances only after the pass's other writes succeeded. A pass that
//     fails after its rows were read will read them again on the next tick, so no row
//     is lost to a partial write.
//   - Restart replays state, not findings: rows at or behind the cursor rebuild the
//     detectors' windows in memory and their candidates are discarded, because those
//     rows already produced their findings before the restart. Rows past the cursor
//     are never part of the replay, so no row is ever observed twice by the same
//     running pass, and no finding is minted twice from one row.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// Config is the runtime's knobs, as the operator sets them. Every number is a bound:
// Interval bounds how often work starts, Batch and WarmupRows bound how much one pass
// and one replay read, and the caps bound the state the detectors keep.
type Config struct {
	// Enabled turns the pass on. Off stops the periodic pass; the status read still
	// reports this configuration and a cold runtime.
	Enabled bool `json:"enabled"`
	// Interval is how often a pass starts. A pass still running at the next tick
	// simply delays the one after it; ticks do not queue.
	Interval time.Duration `json:"interval"`
	// Batch is the most rows one pass reads. A busy hour is many small passes, not
	// one unbounded one.
	Batch int `json:"batch"`
	// WarmupRows is the most rows a restart's replay reads while rebuilding detector
	// state. The replay also bounds itself by the detectors' windows: it reads no row
	// older than the widest window.
	WarmupRows int `json:"warmup_rows"`
	// MaxClients caps every per-client structure the detectors keep.
	MaxClients int `json:"max_clients"`
	// MaxDomains caps every per-domain structure the detectors keep.
	MaxDomains int `json:"max_domains"`
	// QuietClose is how long a finding's behaviour must stay away before the finding
	// closes itself.
	QuietClose time.Duration `json:"quiet_close"`
	// UpdateEventWindow is how often one finding may announce finding.updated, however
	// often its behaviour repeats: at most one update event per finding per window. A
	// finding that repeats every pass still reaches subscribers, at this pace instead of
	// the pass's.
	UpdateEventWindow time.Duration `json:"update_event_window"`
}

// DefaultConfig is the shipped runtime: a pass a minute, five thousand rows at a time,
// a replay of fifty thousand rows at most, four thousand clients and sixteen thousand
// domains of state, and one finding.updated per finding every five minutes.
func DefaultConfig() Config {
	return Config{
		Enabled:           true,
		Interval:          time.Minute,
		Batch:             5000,
		WarmupRows:        50000,
		MaxClients:        4096,
		MaxDomains:        16384,
		QuietClose:        24 * time.Hour,
		UpdateEventWindow: 5 * time.Minute,
	}
}

// Validate rejects a configuration the runtime cannot keep bounded.
func (c Config) Validate() error {
	if c.Interval <= 0 {
		return errors.New("detection: interval must be positive")
	}
	if c.Batch < 1 {
		return errors.New("detection: batch must be at least 1")
	}
	if c.WarmupRows < 0 {
		return errors.New("detection: warmup rows must not be negative")
	}
	if c.MaxClients < 1 {
		return errors.New("detection: max clients must be at least 1")
	}
	if c.MaxDomains < 1 {
		return errors.New("detection: max domains must be at least 1")
	}
	if c.QuietClose < c.Interval {
		return errors.New("detection: the quiet-close interval must be at least the pass interval")
	}
	if c.UpdateEventWindow < c.Interval {
		return errors.New("detection: the update-event window must be at least the pass interval")
	}
	return nil
}

// Runtime is the detector runtime. Construct it, then run it in its own goroutine:
//
//	r := &detection.Runtime{Rows: store, Cursor: store, Findings: store, Config: cfg, Now: now, Log: log}
//	go r.Run(ctx)
//
// Rows and Cursor are satisfied by *storage.Store. Detectors is the registered set.
type Runtime struct {
	Rows      Rows
	Cursor    CursorStore
	Detectors []Detector
	// Findings stores what a pass raised and moves the cursor with it. Nil counts the
	// candidates and drops them, and only the cursor is written.
	Findings FindingStore
	// Events is the bus a committed pass announces its findings on. Nil announces nothing:
	// the findings are stored either way, and a runtime wired without a publisher holds no
	// gate to rate-limit announcements it never makes.
	Events Publisher
	// Memory reads back what learning detectors stored with the findings. Nil starts them empty.
	Memory MemoryStore
	// Dropped is the running count of recorded queries lost before they reached the query
	// log. Nil means nobody counts, and every finding then reads as complete.
	Dropped func() int64
	Config  Config
	// Now is the clock. The pass and every window computation read it here; tests
	// inject a deterministic one. Nil means time.Now.
	Now func() time.Time
	Log *slog.Logger

	// state below is written by the pass goroutine and read by Status; mu guards it.
	mu sync.Mutex
	// cursor is the durable position, cached after the start-up read and advanced with
	// the store on every committed pass.
	cursor int64
	// cursorErr is a failure to read the durable position at start-up: a runtime that
	// does not know where it is does not run.
	cursorErr error
	// lastRowAt is the newest row a committed pass processed.
	lastRowAt *time.Time
	// fedSince is the oldest row time the current in-memory state was built from:
	// replay rows on a restart, first-processed rows on a fresh start. A detector whose
	// fed history is younger than its window reads as warming.
	fedSince time.Time
	lastPass *PassStatus
	warmup   WarmupStatus
	faults   []detectorFaults
	// structures is each detector's bounded state as of the last time the pass fed it. A
	// detector takes no lock, so the status read never calls into one.
	structures [][]Structure
	// updateGateReport is the finding.updated rate limiter as of the last pass, snapshotted
	// the same way the detector structures are.
	updateGateReport UpdateGateStatus
	// learning is whether each detector was still learning then.
	learning []bool

	// the two below belong to the pass goroutine alone.
	// losses remembers when recorded queries were lost.
	losses lossLog
	// updates rate-limits finding.updated per finding. It is built on first announcement.
	updates *updateGate
}

// detectorFaults is one detector's panic record, for the status read.
type detectorFaults struct {
	count int64
	last  string
	at    time.Time
}

// PassStatus is what the last pass did, as the status read shows it.
type PassStatus struct {
	StartedAt  time.Time `json:"started_at"`
	DurationMS int64     `json:"duration_ms"`
	Rows       int       `json:"rows"`
	Candidates int       `json:"candidates"`
	// Faults is how many detectors faulted in this pass.
	Faults int `json:"faults"`
	// FindingsOpened, FindingsUpdated and FindingsClosed are what the pass changed in the
	// findings store; a pass that merged nothing reports zero updates.
	FindingsOpened  int `json:"findings_opened"`
	FindingsUpdated int `json:"findings_updated"`
	FindingsClosed  int `json:"findings_closed"`
	// UpdateEventsSuppressed is how many finding.updated events this pass's announcement
	// was refused by the per-finding window.
	UpdateEventsSuppressed int    `json:"update_events_suppressed"`
	Outcome                string `json:"outcome"` // ran, idle, failed
	Error                  string `json:"error,omitempty"`
}

// WarmupStatus is the restart replay's own report: what it read and whether that
// covered the detectors' windows.
type WarmupStatus struct {
	// Rows is how many rows the replay fed the detectors.
	Rows int `json:"rows"`
	// SpanSeconds is how far back the replay reached.
	SpanSeconds int64 `json:"span_seconds"`
	// Capped is true when the row budget ended the replay before the widest window
	// did: the replay covered less than the horizon and the detectors that need it all
	// read as warming.
	Capped bool `json:"capped"`
	// Skipped is true when no replay ran: nothing has been processed yet, or no
	// detector declared a window.
	Skipped bool `json:"skipped"`
	// Error names a failed replay: detectors restart cold and the fault is visible
	// here rather than hidden behind a quiet status.
	Error string `json:"error,omitempty"`
}

// DetectorStatus is one detector's live picture.
type DetectorStatus struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// WindowSeconds is the detector's declared evaluation window.
	WindowSeconds int `json:"window_seconds"`
	// Warming is true while the detector's fed history is younger than its window, or
	// while a detector that learns for longer is still learning: it has not seen its minimum baseline yet and raises nothing an operator should
	// act on. The runtime measures what it fed, so it can only over-report warming,
	// never under-report it.
	Warming bool `json:"warming"`
	// Structures are the bounded maps the detector keeps.
	Structures []Structure `json:"structures"`
	// Faults counts this detector's panics since start-up.
	Faults int64 `json:"faults"`
	// LastFault names the most recent panic.
	LastFault string `json:"last_fault,omitempty"`
}

// Status is the runtime's snapshot for the composite status read: the configuration in
// effect, how far behind the present the cursor is, what the last pass did, the restart
// replay, and each detector's state.
type Status struct {
	Config      Config           `json:"config"`
	LastRowAt   *time.Time       `json:"last_row_at,omitempty"`
	CursorAgeMS int64            `json:"cursor_age_ms"`
	LastPass    *PassStatus      `json:"last_pass,omitempty"`
	Warmup      WarmupStatus     `json:"warmup"`
	Detectors   []DetectorStatus `json:"detectors"`
	// UpdateGate is the finding.updated rate limiter's own bounded state: the window it
	// enforces, how full its map is, and what a full map or the window refused.
	UpdateGate UpdateGateStatus `json:"update_gate"`
	// StartError names a failure that stopped the runtime before its first pass.
	StartError string `json:"start_error,omitempty"`
}

func (r *Runtime) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// prepare sizes the per-detector fault records and takes the first state report. Run does it at start-up; Tick and
// warmUp do it again so a runtime driven directly (as tests and embedders may) never
// indexes a slice sized for a different detector set.
func (r *Runtime) prepare() {
	r.mu.Lock()
	sized := len(r.faults) == len(r.Detectors)
	if !sized {
		r.faults = make([]detectorFaults, len(r.Detectors))
	}
	r.mu.Unlock()
	if !sized {
		r.snapshotStructures()
	}
}

func (r *Runtime) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

// toRecord converts a stored row into the detector's view of it.
func toRecord(row storage.QueryRow) Record {
	return Record{
		ID:        row.ID,
		At:        row.At,
		ClientID:  row.ClientID,
		ClientTag: row.ClientTag,
		Name:      row.Name,
		QType:     row.QType,
		Rcode:     row.Rcode,
		Action:    row.Action,
	}
}

// Run starts the periodic pass and blocks until ctx ends. Start-up reads the durable
// cursor (a runtime that cannot learn its position does not run), replays state behind
// it, then passes once per interval. A pass failure is logged and retried on the next
// tick with the same rows.
func (r *Runtime) Run(ctx context.Context) {
	r.prepare()
	if !r.Config.Enabled {
		r.log().Info("detection pass disabled")
		return
	}
	cursor, err := r.Cursor.DetectionCursor(ctx)
	r.mu.Lock()
	r.cursor = cursor
	r.cursorErr = err
	r.mu.Unlock()
	if err != nil {
		// Fail closed: without its position the first pass would read every row as
		// new. The fault stays visible in status.
		r.log().Error("detection pass could not read its cursor; not running", "error", err)
		return
	}
	r.restore(ctx)
	r.warmUp(ctx)
	r.log().Info("detection pass started",
		"interval", r.Config.Interval.String(), "batch", r.Config.Batch,
		"detectors", len(r.Detectors))
	ticker := time.NewTicker(r.Config.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.log().Info("detection pass stopped")
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				r.log().Info("detection pass stopped")
				return
			}
			if err := r.Tick(ctx); err != nil {
				r.log().Warn("detection pass failed; retrying next tick", "error", err)
			}
		}
	}
}

// Tick runs one pass: read one batch past the cursor, feed the detectors, collect
// candidates, advance the cursor. It returns an error when the pass failed before
// committing, leaving the cursor untouched so the next tick re-reads the same rows.
func (r *Runtime) Tick(ctx context.Context) error {
	r.prepare()
	started := r.now()
	r.noteLosses(started)
	rows, err := r.Rows.RowsAfterID(ctx, r.cursor, r.Config.Batch)
	if err != nil {
		r.recordPass(started, passCounts{}, "failed", err)
		return err
	}
	if len(rows) == 0 {
		return r.idle(ctx, started)
	}
	counts, candidates := r.runDetectors(rows, started)
	return r.commit(ctx, rows, candidates, counts, started)
}

// passCounts is what one pass did, in numbers.
type passCounts struct {
	rows, candidates, faults int
	// what the pass changed in the findings store, and what the announcement was refused.
	opened, updated, closed, suppressed int
}

// runDetectors feeds one batch to every detector and returns the pass's counts and
// the candidates its detectors raised.
func (r *Runtime) runDetectors(rows []storage.QueryRow, now time.Time) (passCounts, []Candidate) {
	records := make([]Record, len(rows))
	for i, row := range rows {
		records[i] = toRecord(row)
	}
	raised, faults := r.feedDetectors(records, now)
	return passCounts{rows: len(rows), candidates: len(raised), faults: faults}, raised
}

// feedDetectors hands one batch of records to every detector with the panic boundary
// the design draws: a detector's panic is caught, counted and named — the pass keeps
// going without it. Each candidate's Detector name is stamped here, once, so a
// candidate never carries the detector's own word for itself.
func (r *Runtime) feedDetectors(records []Record, now time.Time) (raised []Candidate, faults int) {
	for i, d := range r.Detectors {
		found, fault := r.observe(d, records, now)
		if fault != nil {
			r.recordFault(i, d, fault, now)
			faults++
			continue
		}
		desc := d.Describe()
		malformed := 0
		for _, c := range found {
			if !c.storable() {
				malformed++
				continue
			}
			c.Detector, c.DetectorVersion = desc.Name, desc.Version
			raised = append(raised, c)
		}
		if malformed > 0 {
			r.recordFault(i, d, fmt.Errorf("%d candidates were malformed and left out", malformed), now)
			faults++
		}
	}
	faults += r.enrich(raised, now)
	r.snapshotStructures()
	return raised, faults
}

// snapshotStructures copies every detector's state report for the status read. Only the
// goroutine that feeds the detectors calls it.
func (r *Runtime) snapshotStructures() {
	reports := make([][]Structure, len(r.Detectors))
	learning := make([]bool, len(r.Detectors))
	for i, d := range r.Detectors {
		reports[i] = d.Structures()
		if l, ok := d.(Learner); ok {
			learning[i] = l.Learning()
		}
	}
	r.mu.Lock()
	r.structures, r.learning = reports, learning
	r.mu.Unlock()
}

// commit writes the pass's findings and the durable cursor in one transaction, then moves the
// runtime's own position past the batch and announces what the pass changed. A failed pass
// wrote nothing, announced nothing, and re-reads the same rows.
func (r *Runtime) commit(ctx context.Context, rows []storage.QueryRow, raised []Candidate, counts passCounts, started time.Time) error {
	last := rows[len(rows)-1]
	res, err := r.store(ctx, rows, raised, started)
	if err != nil {
		r.recordPass(started, counts, "failed", err)
		return err
	}
	counts.opened, counts.updated, counts.closed = len(res.Opened), len(res.Updated), len(res.Closed)
	counts.suppressed = r.announce(res, started)
	r.mu.Lock()
	r.cursor = last.ID
	at := last.At
	if r.lastRowAt == nil {
		r.lastRowAt = &at
	} else {
		*r.lastRowAt = at
	}
	if first := rows[0].At; r.fedSince.IsZero() || first.Before(r.fedSince) {
		r.fedSince = first
	}
	r.mu.Unlock()
	r.recordPass(started, counts, "ran", nil)
	return nil
}

// observe runs one detector over one batch with the panic boundary the design draws: a
// detector's panic is caught, counted and named — the pass keeps going. The fault is
// returned rather than logged here so the pass can count it as well.
func (r *Runtime) observe(d Detector, records []Record, now time.Time) (raised []Candidate, fault error) {
	defer func() {
		if p := recover(); p != nil {
			fault = fmt.Errorf("%v", p)
		}
	}()
	return d.Observe(records, now), nil
}

// recordPass stores a pass's outcome for the status read, and refreshes the update gate's
// snapshot with it: both are the pass goroutine's own state, written between passes.
func (r *Runtime) recordPass(started time.Time, counts passCounts, outcome string, err error) {
	r.snapshotGate()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastPass = &PassStatus{
		StartedAt:  started,
		DurationMS: r.now().Sub(started).Milliseconds(),
		Rows:       counts.rows,
		Candidates: counts.candidates,
		Faults:     counts.faults,

		FindingsOpened:         counts.opened,
		FindingsUpdated:        counts.updated,
		FindingsClosed:         counts.closed,
		UpdateEventsSuppressed: counts.suppressed,
		Outcome:                outcome,
	}
	if err != nil {
		r.lastPass.Error = err.Error()
	}
}

// recordFault counts a detector's panic for the status read and logs it by detector
// name only. A panic value can carry a client's query in its message, so the raw fault
// text is kept out of the log line — it lives in the status read, behind admin scope.
func (r *Runtime) recordFault(i int, d Detector, fault error, now time.Time) {
	r.mu.Lock()
	r.faults[i].count++
	r.faults[i].last = fault.Error()
	r.faults[i].at = now
	r.mu.Unlock()
	r.log().Warn("detector faulted; pass continues without it; fault detail is in the detection status read",
		"detector", d.Describe().Name)
}

// warmUp rebuilds detector state after a restart by replaying rows at or behind the
// cursor — the rows a previous pass already processed. Candidates from replayed rows
// are discarded: their findings were produced before the restart, and a replay that
// re-fired them would double every finding on every restart. The replay reads no row
// older than the widest declared window and no more than the configured row budget;
// when the budget ends the replay early, the detectors that needed the full horizon
// read as warming until their windows fill again.
func (r *Runtime) warmUp(ctx context.Context) {
	r.prepare()
	horizon := r.widestWindow()
	r.mu.Lock()
	r.warmup = WarmupStatus{Skipped: true}
	cursor := r.cursor
	r.mu.Unlock()
	if horizon == 0 || cursor == 0 {
		// Nothing has been processed yet (cursor 0), or no detector declared a window:
		// there is no state to rebuild and the first pass reads from the first row.
		return
	}
	now := r.now()
	rows, w, err := r.replayRows(ctx, cursor, now.Add(-horizon))
	if err != nil {
		r.mu.Lock()
		r.warmup = WarmupStatus{Skipped: true, Error: err.Error()}
		r.mu.Unlock()
		r.log().Warn("detection warm-up replay failed; detectors restart cold", "error", err)
		return
	}
	records := make([]Record, len(rows))
	for i, row := range rows {
		records[i] = toRecord(row)
	}
	r.feedDetectors(records, now)
	r.mu.Lock()
	r.warmup = w
	if len(records) > 0 && (r.fedSince.IsZero() || records[0].At.Before(r.fedSince)) {
		r.fedSince = records[0].At
	}
	r.mu.Unlock()
	r.log().Info("detection warm-up replay done",
		"rows", w.Rows, "span", time.Duration(w.SpanSeconds*int64(time.Second)).String(),
		"capped", w.Capped)
}

// widestWindow is the longest evaluation window any registered detector declared: the
// horizon a restart's replay reaches back to.
func (r *Runtime) widestWindow() (horizon time.Duration) {
	for _, d := range r.Detectors {
		if w := d.Describe().Window; w > horizon {
			horizon = w
		}
	}
	return horizon
}

// replayRows reads the rows a restart replays: the newest ones at or behind the cursor
// and within the horizon, bounded by the configured row budget. It asks for one row
// past the budget so a capped replay can say it was capped.
func (r *Runtime) replayRows(ctx context.Context, cursor int64, since time.Time) ([]storage.QueryRow, WarmupStatus, error) {
	rows, err := r.Rows.RowsAtOrBehind(ctx, cursor, since, r.Config.WarmupRows+1)
	if err != nil {
		return nil, WarmupStatus{}, err
	}
	w := WarmupStatus{}
	if len(rows) > r.Config.WarmupRows {
		// The row budget ended the replay: keep the newest rows, drop the oldest extra.
		rows = rows[1:]
		w.Capped = true
	}
	w.Rows = len(rows)
	if len(rows) > 0 {
		w.SpanSeconds = int64(rows[len(rows)-1].At.Sub(rows[0].At).Seconds())
	}
	return rows, w, nil
}

// Status snapshots the runtime for the composite status read. It reads the injected
// clock, so the cursor age it reports moves with the clock a test injected.
func (r *Runtime) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	s := Status{
		Config:     r.Config,
		Warmup:     r.warmup,
		Detectors:  make([]DetectorStatus, 0, len(r.Detectors)),
		UpdateGate: r.updateGateReport,
	}
	if r.cursorErr != nil {
		s.StartError = r.cursorErr.Error()
	}
	if r.lastRowAt != nil {
		at := *r.lastRowAt
		s.LastRowAt = &at
		s.CursorAgeMS = now.Sub(at).Milliseconds()
	}
	if r.lastPass != nil {
		s.LastPass = r.lastPass
	}
	for i, d := range r.Detectors {
		desc := d.Describe()
		ds := DetectorStatus{
			Name:          desc.Name,
			Version:       desc.Version,
			WindowSeconds: int(desc.Window.Seconds()),
			Structures:    []Structure{},
		}
		if i < len(r.structures) {
			ds.Structures = r.structures[i]
		}
		if i < len(r.faults) {
			ds.Faults = r.faults[i].count
			ds.LastFault = r.faults[i].last
		}
		switch {
		case desc.Window <= 0:
			ds.Warming = false
		case r.fedSince.IsZero():
			ds.Warming = true
		default:
			ds.Warming = now.Sub(r.fedSince) < desc.Window
		}
		if i < len(r.learning) && r.learning[i] {
			ds.Warming = true
		}
		s.Detectors = append(s.Detectors, ds)
	}
	return s
}
