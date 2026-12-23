// Package web is the dashboard: a server-rendered, read-only view of the service layer.
//
// Rules of this package:
//
//   - It holds the service interfaces and no logic beyond read, render and stream. Every
//     figure and every row the page shows comes from one service call, so a dashboard reading
//     and the REST API cannot disagree about what the platform is doing.
//   - It imports nothing from the storage package. The service layer owns the seam between the
//     product and a database; a view that reached past it would tie the page to one backend and
//     make the second backend a change here as well. The rule is held twice, deliberately: a
//     lint rule refuses the import as the build runs, and a test in this package reads the
//     package's own imports, because the test fails on the machine of whoever adds the import
//     without having to trust a linter's configuration to be current.
//   - Escaping is by construction: html/template, never string concatenation. A blocked name is
//     text an attacker chose, and a page that echoes it is a rendering path that would execute
//     it if the escaping were ever done by hand.
//   - Read-only, and no credential of its own. Totals, blocked names and policy text are visible
//     to anyone who can reach the listener, which is why the listener is loopback by default and
//     the whole section is off unless an operator turns it on. A page that showed less than this
//     would not be a dashboard; one that showed it on a wide-open port would be a leak.
package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/events"
)

// Keepalive is how often a quiet event stream writes a comment line. A proxy in front of the
// page may close a connection that has said nothing for a while; the comment costs a few bytes
// and tells the browser the stream is still there.
const Keepalive = 15 * time.Second

// PageSize is how many policy rows the dashboard lists. It is a view bound, not a page size a
// caller chooses, and the order is the service's: policies come back by name, so this is the
// first rows of that order and the caption says so rather than implying recency.
const PageSize = 50

// ReplayLimit bounds a resumed stream's catch-up read, as a request: the service clamps every page
// to a maximum of its own and may return fewer. What decides whether the page is told about a gap
// is the count comparison in replay, so a lower service maximum shows up as a truncation frame
// rather than as an invisible short page.
const ReplayLimit = 200

// The three interfaces below are the whole of what the page may ask. They are declared here
// rather than taken wholesale from the service layer so the set is visible in one place: a
// dashboard that grew a write would have to name the write here first, where it is one line
// against a list of reads rather than a call buried in a handler.
type (
	// QueryReader answers the traffic figures.
	QueryReader interface {
		Stats(ctx context.Context, f app.StatsFilter) (app.Stats, error)
	}
	// PolicyReader answers the policy table.
	PolicyReader interface {
		ListPolicies(ctx context.Context, f app.PolicyFilter) (app.PolicyPage, error)
	}
	// FindingReader answers the open-findings table.
	FindingReader interface {
		ListFindings(ctx context.Context, f app.FindingFilter) (app.FindingPage, error)
	}
	// EventStreamer answers the live list, and the retained window a reconnecting page catches
	// up from.
	EventStreamer interface {
		Subscribe(ctx context.Context) (*events.Subscription, error)
		ListEvents(ctx context.Context, f app.EventFilter) (app.EventPage, error)
	}
)

// Server renders the dashboard and streams events. Build it with New.
type Server struct {
	queries  QueryReader
	policies PolicyReader
	findings FindingReader
	bus      EventStreamer
	log      *slog.Logger
	now      func() time.Time
	page     *template.Template
	closing  chan struct{}
	stopOnce sync.Once
}

// Close ends the streams this server is holding. http.Server.Shutdown waits for handlers to
// return and does not cancel their request contexts, so a dashboard with a tab open would hold
// a shutdown for as long as its own deadline unless something tells the streams to stop; this is
// that something. Close is safe to call more than once and does not stop the listener, which is
// Shutdown's job.
func (s *Server) Close() {
	s.stopOnce.Do(func() { close(s.closing) })
}

// New wires the dashboard. The four services are the only things it may ask, and a nil one is
// a wiring mistake made at startup rather than a page that fails when a visitor arrives.
func New(queries QueryReader, policies PolicyReader, findings FindingReader, bus EventStreamer, log *slog.Logger) (*Server, error) {
	if queries == nil || policies == nil || findings == nil || bus == nil {
		return nil, fmt.Errorf("web: dashboard needs the query, policy, finding and event services; a nil one would fail when a visitor arrives")
	}
	if log == nil {
		log = slog.Default()
	}
	page, err := template.New("dashboard").Funcs(template.FuncMap{"count": formatCount}).Parse(dashboardHTML)
	if err != nil {
		return nil, fmt.Errorf("web: parse the dashboard template: %w", err)
	}
	return &Server{
		queries:  queries,
		policies: policies,
		findings: findings,
		bus:      bus,
		log:      log,
		now:      func() time.Time { return time.Now().UTC() },
		page:     page,
		closing:  make(chan struct{}),
	}, nil
}

// ListenAddress resolves the address the dashboard binds. An empty host means the loopback
// interface, because the page shows traffic figures, blocked names and policy text and carries no
// credential of its own: an operator who wants it reachable from elsewhere names the address that
// makes it so, and that is a line in a command rather than a default nobody chose.
func ListenAddress(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("dashboard address %q: %w", addr, err)
	}
	if port == "" {
		return "", fmt.Errorf("dashboard address %q: no port", addr)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}

// Exposed reports whether addr names a listener that reaches beyond this host: an empty host
// becomes loopback, so only an explicit address can be public, and the page shows blocked names
// and policy text to whoever connects. The caller warns on a true answer rather than refusing,
// because an operator who has put an authenticating proxy in front of the dashboard is making a
// reasonable choice, but it must be a choice rather than an accident of a flag's default.
func Exposed(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// An address the caller cannot parse is not one this function can call safe.
		return true
	}
	if host == "" {
		return false
	}
	if host == "localhost" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	// A name other than localhost may resolve anywhere, so it is treated as reachable.
	return true
}

// Handler is the dashboard's own mux. It is mounted on a listener of its own, so its patterns
// start at the root rather than under a path prefix.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.dashboard)
	mux.HandleFunc("GET /events", s.stream)
	return mux
}

// dashboardData is everything the page shows, gathered before a single byte is written so a
// failing call is an error status rather than half a page.
type dashboardData struct {
	Now           string
	WindowSeconds int
	Total         string
	Blocked       string
	CacheHitPct   string
	Dropped       string
	TopBlocked    []app.NameCount
	Policies      []policyRow
	Findings      []findingRow
	PageSize      int
}

// policyRow is one policy as the page shows it: the fields an operator reads at a glance, with
// the enum values rendered as their published spellings.
type policyRow struct {
	ID          string
	Name        string
	Mode        string
	State       string
	Enforcement string
}

// findingRow is one open finding as the page shows it: what behaviour it names, how bad it
// stands, and the span it covers. The client identifier and the detector name are operator
// text and domain names, so the template escapes them like every other field — a finding's
// subject comes from observed traffic, not from anything the page chose.
type findingRow struct {
	Detector    string
	Domain      string
	Severity    string
	Evidence    []findingEvidenceRow
	Occurrences int64
	FirstSeen   string
	LastSeen    string
}

// findingEvidenceRow is one measured value with the threshold it crossed, as the page shows
// it — the numbers that link a finding to why it stands. The examples quote parts of query
// names the observed client asked for, which is outside data the template escapes like every
// other field on the page.
type findingEvidenceRow struct {
	Metric     string
	Value      string
	Comparator string
	Threshold  string
	Examples   []string
}

// findingRowFor maps one finding from the service layer to the page's row: the span as RFC 3339
// text and each measured value with the threshold it crossed, in the shortest form that
// round-trips.
func findingRowFor(f app.FindingRow) findingRow {
	row := findingRow{
		Detector:    f.Detector,
		Domain:      f.Domain,
		Severity:    f.Severity,
		Occurrences: int64(f.Occurrences),
		FirstSeen:   f.FirstSeen.Format(time.RFC3339),
		LastSeen:    f.LastSeen.Format(time.RFC3339),
	}
	for _, e := range f.Evidence {
		row.Evidence = append(row.Evidence, findingEvidenceRow{
			Metric: e.Metric, Value: formatMeasurement(e.Value),
			Comparator: e.Comparator, Threshold: formatMeasurement(e.Threshold),
			Examples: e.Examples,
		})
	}
	return row
}

// pagePrincipal is the identity the page reads as: the process owner, holding the read scope and
// nothing else. Reads are not audited, so this identity writes no audit line in normal use; the
// transport is named because a refusal would be recorded, and the entry should say where the
// call came from rather than reading as an agent's. It is minted here rather than accepted from
// the request, which is what makes the listener credential-free without becoming anonymous: a
// caller cannot choose its own identity, and the interfaces this package holds expose no mutating
// method for that identity to reach.
func pagePrincipal() app.Principal {
	return app.Principal{AgentID: "aegisd-dashboard", Scopes: []app.Scope{app.ScopeRead}, Transport: "web"}
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := app.WithPrincipal(r.Context(), pagePrincipal())
	stats, err := s.queries.Stats(ctx, app.StatsFilter{})
	if err != nil {
		s.fail(w, r, "read stats", err)
		return
	}
	policies, err := s.policies.ListPolicies(ctx, app.PolicyFilter{Limit: PageSize})
	if err != nil {
		s.fail(w, r, "list policies", err)
		return
	}
	// Open findings only: the page is triage over what is happening now, and the acknowledged
	// and closed history belongs to the tools that page and filter it.
	open, err := s.findings.ListFindings(ctx, app.FindingFilter{Status: "open", Limit: PageSize})
	if err != nil {
		s.fail(w, r, "list findings", err)
		return
	}
	data := dashboardData{
		Now:           s.now().Format(time.RFC3339),
		WindowSeconds: stats.WindowSeconds,
		Total:         formatCount(stats.Total),
		Blocked:       formatCount(stats.Blocked),
		CacheHitPct:   strconv.FormatFloat(stats.CacheHitPct, 'f', 1, 64),
		Dropped:       formatCount(stats.Dropped),
		TopBlocked:    stats.TopBlocked,
		PageSize:      PageSize,
	}
	for _, p := range policies.Policies {
		data.Policies = append(data.Policies, policyRow{
			ID:          p.ID,
			Name:        p.Spec.Name,
			Mode:        p.Spec.Mode.String(),
			State:       p.State.String(),
			Enforcement: p.Enforcement.State.String(),
		})
	}
	for _, f := range open.Findings {
		data.Findings = append(data.Findings, findingRowFor(f))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err := s.page.Execute(w, data); err != nil {
		// The status line is already sent; the connection is what fails now, and the log line is
		// the only record that the page reached a visitor half-written.
		s.log.Warn("web: dashboard render stopped early", "err", err)
	}
}

// stream forwards the event bus to a browser as server-sent events. Sequence is the SSE id, so a
// reconnect that sends Last-Event-ID resumes from the last event the page saw. Everything is
// written as the default message type, because that is the one a browser dispatches to
// EventSource.onmessage: a named event is delivered to a listener the page would have to know the
// name of in advance, and the type already travels in the payload. A reconnect can repeat an
// event published between the subscription and the replay read, so the replay's last sequence
// bounds what the live arm will forward.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "this server cannot stream", http.StatusInternalServerError)
		return
	}
	from := uint64(0)
	if h := r.Header.Get("Last-Event-ID"); h != "" {
		if v, err := strconv.ParseUint(strings.TrimSpace(h), 10, 64); err == nil {
			from = v
		}
	}
	ctx := app.WithPrincipal(r.Context(), pagePrincipal())
	sub, err := s.bus.Subscribe(ctx)
	if err != nil {
		http.Error(w, "the event stream is not available", http.StatusServiceUnavailable)
		return
	}
	defer sub.Close()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	// A proxy that buffers would hold every frame until the stream ended, which for a live feed
	// is never.
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if _, err := fmt.Fprint(w, ": connected\n\n"); err != nil {
		return
	}
	flusher.Flush()

	// A resumed stream starts from the caller's cursor by replaying the retained window first;
	// live-only when there is no cursor, which is the common case for a page that just loaded.
	replayed := uint64(0)
	if from > 0 {
		replayed = s.replay(ctx, w, flusher, from)
	}

	keepalive := time.NewTicker(Keepalive)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.closing:
			// The process is shutting down and this handler is holding Shutdown open.
			_ = writeFrame(w, map[string]any{"kind": "stream-end", "reason": "shutting down"})
			flusher.Flush()
			return
		case <-sub.Done():
			// Both this arm and the closed-channel one can be ready at once, so the end frame is
			// written here and there rather than in one place that would only sometimes run.
			_ = writeFrame(w, map[string]any{"kind": "stream-end", "reason": sub.Reason()})
			flusher.Flush()
			return
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev, open := <-sub.C():
			if !open {
				_ = writeFrame(w, map[string]any{"kind": "stream-end", "reason": sub.Reason()})
				flusher.Flush()
				return
			}
			if ev.Sequence <= replayed {
				continue
			}
			if err := writeEvent(w, ev); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// replay writes the retained events after the caller's cursor. It reads the window once rather
// than subscribing from that point, because the subscription in stream() already covers live
// delivery and a second subscription would double every event.
//
// The gap is detected by counting, not by trusting the limit: the service clamps a page to its own
// maximum, which can be lower than the limit asked for here, and a page shorter than the events
// that exist after the cursor is a gap whether the cause was that clamp, this bound or the cursor
// falling out of the retained window. The check compares what arrived with Latest minus the
// cursor, so no configuration of the service can hide one.
func (s *Server) replay(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, from uint64) uint64 {
	page, err := s.bus.ListEvents(ctx, app.EventFilter{Since: from, Limit: ReplayLimit})
	if err != nil {
		s.log.Warn("web: replay the retained events", "after", from, "err", err)
		// The page would otherwise sit live-only and silently miss everything it asked for.
		_ = writeFrame(w, map[string]any{"kind": "replay-failed"})
		flusher.Flush()
		return 0
	}
	var last uint64
	for _, ev := range page.Events {
		if err := writeEvent(w, ev); err != nil {
			return last
		}
		last = ev.Sequence
	}
	delivered := uint64(len(page.Events))
	var wanted uint64
	if page.Latest > from {
		wanted = page.Latest - from
	}
	if page.Truncated || delivered < wanted {
		// The frame names where the list resumes, not where it ends: an evicted window delivers
		// the newest events, so the message that matters to a reader is the first one shown.
		first := from
		if delivered > 0 {
			first = page.Events[0].Sequence
		}
		_ = writeFrame(w, map[string]any{"kind": "truncated", "from": first})
	}
	flusher.Flush()
	return last
}

// writeEvent renders one event in the SSE framing: the sequence as the id and the event as one
// JSON data line, under the default message type. A write error here means the client has gone,
// which ends the stream; there is nothing else to do with it, because the response headers are
// already sent.
func writeEvent(w http.ResponseWriter, ev events.Event) error {
	_, err := fmt.Fprintf(w, "id: %d\ndata: %s\n\n", ev.Sequence, jsonString(ev))
	return err
}

// writeFrame writes one control frame the page acts on rather than lists. It carries no id, so it
// cannot move the reconnect cursor.
func writeFrame(w http.ResponseWriter, frame map[string]any) error {
	_, err := fmt.Fprintf(w, "data: %s\n\n", jsonString(frame))
	return err
}

// jsonString marshals a value for one SSE data line. A newline inside a payload would end the
// frame early, so the result is returned as a single-line string and any newline is escaped.
func jsonString(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return `{"error":"unrenderable"}`
	}
	return strings.ReplaceAll(string(raw), "\n", `\n`)
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, what string, err error) {
	s.log.Warn("web: "+what, "path", r.URL.Path, "err", err)
	http.Error(w, "the dashboard could not read from the service layer", http.StatusBadGateway)
}

// formatCount groups a count in thousands, because a dashboard that shows 1234567 asks the
// reader to count digits.
func formatCount(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	digits := strconv.FormatInt(n, 10)
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	for i, d := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(d)
	}
	return b.String()
}

// formatMeasurement keeps a detector's measurement as short as it can be read: the shortest
// form that round-trips, so a threshold of 16 does not parade as 16.000000.
func formatMeasurement(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// dashboardHTML is the whole page. The figures and tables are rendered on the server; the only
// script is the small one that appends the live list, and a browser with scripting disabled still
// gets every figure and row, with a note where the list would be. That is what the read-only rule
// buys: the page cannot do anything a visitor could not do by reading it.
const dashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aegis DNS</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;margin:0;padding:2rem;color:#101418;background:#fbfcfd}
h1{font-size:1.4rem;margin:0 0 .25rem}
p.sub{margin:0 0 2rem;color:#5b6570}
section{margin:0 0 2rem}
table{border-collapse:collapse;width:100%;max-width:60rem}
caption{text-align:left;font-weight:600;padding:0 0 .5rem}
th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #dfe3e7}
td.num{font-variant-numeric:tabular-nums}
ul.figures{display:flex;gap:2rem;list-style:none;padding:0;margin:0;flex-wrap:wrap}
ul.figures li{background:#fff;border:1px solid #dfe3e7;border-radius:.4rem;padding:.8rem 1.2rem}
ul.figures strong{display:block;font-size:1.6rem;font-variant-numeric:tabular-nums}
ul.figures span{color:#5b6570;font-size:.85rem}
code{font-size:.9em}
</style>
</head>
<body>
<h1>Aegis DNS</h1>
<p class="sub">Read-only view. Figures cover the last {{.WindowSeconds}} seconds; rendered {{.Now}}.</p>
<section aria-labelledby="traffic">
<h2 id="traffic">Traffic</h2>
<ul class="figures">
<li><strong>{{.Total}}</strong><span>queries</span></li>
<li><strong>{{.Blocked}}</strong><span>blocked</span></li>
<li><strong>{{.CacheHitPct}}%</strong><span>cache hits</span></li>
<li><strong>{{.Dropped}}</strong><span>telemetry dropped</span></li>
</ul>
</section>
<section aria-labelledby="top">
<table>
<caption id="top">Most blocked names</caption>
<thead><tr><th scope="col">Name</th><th scope="col">Queries</th></tr></thead>
<tbody>
{{- range .TopBlocked}}
<tr><td><code>{{.Name}}</code></td><td class="num">{{count .Count}}</td></tr>
{{- else}}
<tr><td colspan="2">No name was blocked in this window.</td></tr>
{{- end}}
</tbody>
</table>
</section>
<section aria-labelledby="policies">
<table>
<caption id="policies">Policies, first {{.PageSize}} by name</caption>
<thead><tr><th scope="col">Name</th><th scope="col">Mode</th><th scope="col">State</th><th scope="col">Enforcement</th></tr></thead>
<tbody>
{{- range .Policies}}
<tr><td>{{.Name}}</td><td>{{.Mode}}</td><td>{{.State}}</td><td>{{.Enforcement}}</td></tr>
{{- else}}
<tr><td colspan="4">No policy is defined.</td></tr>
{{- end}}
</tbody>
</table>
</section>
<section aria-labelledby="findings">
<table>
<caption id="findings">Open findings, first {{.PageSize}} newest first</caption>
<thead><tr><th scope="col">Detector</th><th scope="col">Domain</th><th scope="col">Severity</th><th scope="col">Evidence</th><th scope="col">Occurrences</th><th scope="col">First seen</th><th scope="col">Last seen</th></tr></thead>
<tbody>
{{- range .Findings}}
<tr><td><code>{{.Detector}}</code></td><td><code>{{.Domain}}</code></td><td>{{.Severity}}</td><td>{{range .Evidence}}{{.Metric}} {{.Value}} {{.Comparator}} {{.Threshold}}{{range .Examples}} <code>{{.}}</code>{{end}}<br>{{end}}</td><td class="num">{{count .Occurrences}}</td><td>{{.FirstSeen}}</td><td>{{.LastSeen}}</td></tr>
{{- else}}
<tr><td colspan="7">No finding is open.</td></tr>
{{- end}}
</tbody>
</table>
</section>
<section aria-labelledby="live">
<h2 id="live">Live events</h2>
<ul id="events" aria-live="polite"><li>Waiting for the next event.</li></ul>
<noscript><p>Live events need scripting; the figures above do not.</p></noscript>
<script>
const list = document.getElementById('events');
const source = new EventSource('/events');
let first = true;
function clearOnce() {
  if (first) { list.textContent = ''; first = false; }
}
source.onmessage = (m) => {
  const ev = JSON.parse(m.data);
  clearOnce();
  const item = document.createElement('li');
  if (ev.kind === 'stream-end') {
    item.textContent = 'The stream ended (' + ev.reason + '). Reload to reconnect.';
    source.close();
    list.prepend(item);
    return;
  }
  if (ev.kind === 'truncated') {
    item.textContent = 'Some events were not delivered; this list starts at #' + ev.from + '.';
    list.prepend(item);
    return;
  }
  if (ev.kind === 'replay-failed') {
    item.textContent = 'The earlier events could not be read; this list starts now.';
    list.prepend(item);
    return;
  }
  if (ev.sequence === undefined) {
    return; // a control frame this page does not know: never render it as an event
  }
  item.textContent = ev.at + ' ' + ev.type + ' #' + ev.sequence;
  list.prepend(item);
  while (list.children.length > 50) { list.lastChild.remove(); }
};
source.onerror = () => {
  clearOnce();
  const item = document.createElement('li');
  item.textContent = 'Reconnecting to the event stream.';
  list.prepend(item);
};
</script>
</body>
</html>
`
