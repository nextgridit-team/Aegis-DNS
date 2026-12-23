package web

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// fakeService is the services the dashboard asks, answering from memory. It is a fake
// rather than a real service layer because the page's job is to render what it is given: a test
// that built a database to check a table row would be testing the wrong package.
// fakeMaxPageSize is the service's default clamp (app.Services.MaxPageSize when unset).
const fakeMaxPageSize = 100

type fakeService struct {
	// beforeList, when set, runs inside ListEvents before the retained window is read.
	beforeList       func()
	stats            app.Stats
	statsErr         error
	policies         app.PolicyPage
	policyErr        error
	findings         app.FindingPage
	findingErr       error
	gotFindingFilter app.FindingFilter
	bus              *events.Bus
	subErr           error

	mu       sync.Mutex
	startsFn int
}

func (f *fakeService) ListFindings(_ context.Context, flt app.FindingFilter) (app.FindingPage, error) {
	f.mu.Lock()
	f.gotFindingFilter = flt
	f.mu.Unlock()
	return f.findings, f.findingErr
}

func (f *fakeService) Stats(ctx context.Context, _ app.StatsFilter) (app.Stats, error) {
	f.mu.Lock()
	f.startsFn++
	f.mu.Unlock()
	return f.stats, f.statsErr
}

func (f *fakeService) ListPolicies(ctx context.Context, _ app.PolicyFilter) (app.PolicyPage, error) {
	return f.policies, f.policyErr
}

func (f *fakeService) ListEvents(ctx context.Context, flt app.EventFilter) (app.EventPage, error) {
	if f.bus == nil {
		return app.EventPage{}, nil
	}
	// beforeList runs inside the call, which is how a test reproduces the real race: an event
	// published after the subscription is made and before the window is read lands in both.
	if f.beforeList != nil {
		f.beforeList()
	}
	// One read, the way the service asks: a fake that took the window and the newest sequence in
	// two calls would mirror a shape production no longer has, and a test built on it would let
	// that shape come back unseen.
	evs, latest, truncated := f.bus.Snapshot(flt.Since)
	// The service clamps a page to the caller's limit and then to its own maximum, which is the
	// smaller of the two and defaults to 100 — the real service's numbers, because a fake that
	// only honoured the caller's limit let a truncation path pass that production cannot reach.
	limit := flt.Limit
	if limit <= 0 || limit > fakeMaxPageSize {
		limit = fakeMaxPageSize
	}
	if len(evs) > limit {
		evs = evs[:limit]
	}
	return app.EventPage{Events: evs, Truncated: truncated, Latest: latest}, nil
}

func (f *fakeService) Subscribe(ctx context.Context) (*events.Subscription, error) {
	if f.subErr != nil {
		return nil, f.subErr
	}
	return f.bus.Subscribe(0, events.SubscribeOptions{})
}

func newServer(t *testing.T, f *fakeService) *Server {
	t.Helper()
	s, err := New(f, f, f, f, nil)
	if err != nil {
		t.Fatalf("new dashboard: %v", err)
	}
	return s
}

// TestDashboardRendersServiceFigures checks that the page shows the numbers the service
// returned, grouped, rather than a figure the page computed for itself.
func TestDashboardRendersServiceFigures(t *testing.T) {
	f := &fakeService{
		stats: app.Stats{
			Total:         1234567,
			Blocked:       4288,
			CacheHitPct:   91.5,
			Dropped:       3,
			WindowSeconds: 900,
			TopBlocked:    []app.NameCount{{Name: "ads.example", Count: 2048}},
		},
		policies: app.PolicyPage{Policies: []policy.Policy{{
			ID:    "pol_1",
			Spec:  policy.PolicySpec{Name: "block the ad exchange"},
			State: policy.PolicyActive,
			Enforcement: policy.EnforcementStatus{
				State: policy.EnforcementVerifiedBlocking,
			},
		}}},
	}
	rec := httptest.NewRecorder()
	newServer(t, f).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"1,234,567",   // total, grouped
		"4,288",       // blocked, grouped
		"91.5%",       // cache hit rate
		"900 seconds", // the window the figures cover
		"ads.example", // a blocked name
		"block the ad exchange",
		"verified_blocking",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	if strings.Contains(body, "1234567") {
		t.Error("the total is rendered ungrouped; formatCount did not run")
	}
}

// TestDashboardEscapesBlockedNames is the security property, not a formatting one: a blocked
// name is text an attacker chose. The template escapes it, so the page carries the characters
// and not an element.
func TestDashboardEscapesBlockedNames(t *testing.T) {
	f := &fakeService{
		stats: app.Stats{
			WindowSeconds: 60,
			TopBlocked: []app.NameCount{{
				Name:  `<script>alert("x")</script>`,
				Count: 1,
			}},
		},
	}
	rec := httptest.NewRecorder()
	newServer(t, f).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert") {
		t.Fatal("a blocked name reached the page as markup; the template did not escape it")
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("the hostile name is missing from the page entirely; the test proves nothing")
	}
}

// openFindingsPage builds a service answer from JSON rather than by naming the storage package,
// which this directory's tests may not import: the row's shape is the service's answer, and
// unmarshalling it is how the fake gives one without reaching past the service seam.
func openFindingsPage(t *testing.T, rows string) app.FindingPage {
	t.Helper()
	var page app.FindingPage
	if err := json.Unmarshal([]byte(rows), &page); err != nil {
		t.Fatalf("parse the findings answer: %v", err)
	}
	return page
}

// TestDashboardListsOpenFindings checks that the open-findings table shows what the service
// returned — detector, domain, severity, the evidence that crossed, occurrences and the span —
// and asks for open findings only, because the page is triage over what is happening now.
func TestDashboardListsOpenFindings(t *testing.T) {
	first := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	last := first.Add(3 * time.Hour)
	f := &fakeService{
		stats:    app.Stats{WindowSeconds: 60},
		findings: openFindingsPage(t, `{"findings":[{"detector":"tunnel.test","domain":"tunnel.example","severity":"high","occurrences":4200,"first_seen":"`+first.Format(time.RFC3339)+`","last_seen":"`+last.Format(time.RFC3339)+`","status":"open","evidence":[{"metric":"labels","value":40,"threshold":16,"comparator":">","examples":["aqb1zq.tunnel.example"]}]}]}`),
	}
	rec := httptest.NewRecorder()
	newServer(t, f).Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"Open findings", "tunnel.test", "tunnel.example", "high", "4,200",
		"labels 40 &gt; 16", "<code>aqb1zq.tunnel.example</code>",
		first.Format(time.RFC3339), last.Format(time.RFC3339),
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page is missing %q from the findings table", want)
		}
	}
	if f.gotFindingFilter.Status != "open" {
		t.Errorf("the page asked for status %q, want open only", f.gotFindingFilter.Status)
	}
	if f.gotFindingFilter.Limit != PageSize {
		t.Errorf("the page asked for %d findings, want the page size %d", f.gotFindingFilter.Limit, PageSize)
	}
}

// TestDashboardEscapesHostileFindingNames checks that a finding's subject — a domain name or
// client tag observed in traffic, not chosen by the page — reaches the browser as text, and
// that the evidence examples, which quote parts of query names, do too.
func TestDashboardEscapesHostileFindingNames(t *testing.T) {
	f := &fakeService{
		stats:    app.Stats{WindowSeconds: 60},
		findings: openFindingsPage(t, `{"findings":[{"detector":"<script>alert(\"d\")</script>","domain":"<script>alert(\"x\")</script>","status":"open","evidence":[{"metric":"labels","value":40,"threshold":16,"comparator":">","examples":["<script>alert(\"e\")</script>"]}]}]}`),
	}
	rec := httptest.NewRecorder()
	newServer(t, f).Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	body := rec.Body.String()
	if n := strings.Count(body, "&lt;script&gt;"); n < 3 {
		t.Fatalf("the detector, domain and evidence example must all reach the page as text; got %d escaped copies", n)
	}
	if strings.Contains(body, "<script>alert") {
		t.Fatal("a finding's detector, domain or evidence example reached the page as markup; the template did not escape it")
	}
}

// TestDashboardReportsAFindingReadFailure checks that a failing findings read is an error
// status rather than a page with an empty table on it, which would read as a quiet network.
func TestDashboardReportsAFindingReadFailure(t *testing.T) {
	f := &fakeService{statsErr: nil, findingErr: errors.New("the findings store is gone")}
	rec := httptest.NewRecorder()
	newServer(t, f).Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "No finding is open") {
		t.Fatal("a findings table was rendered after the read failed")
	}
}

// TestDashboardReportsAServiceFailure checks that a failing read is an error status rather than
// a page with zeroes on it, which would read as a quiet window.
func TestDashboardReportsAServiceFailure(t *testing.T) {
	f := &fakeService{statsErr: errors.New("database is gone")}
	rec := httptest.NewRecorder()
	newServer(t, f).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "1,234,567") {
		t.Fatal("a body was rendered after the read failed")
	}
}

// TestStreamDeliversLiveEvents reads the event stream the way a browser does: connect, then take
// frames off the wire and parse them.
func TestStreamDeliversLiveEvents(t *testing.T) {
	bus := events.NewBus(8)
	f := &fakeService{bus: bus, stats: app.Stats{WindowSeconds: 60}}
	srv := httptest.NewServer(newServer(t, f).Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/events")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/event-stream") {
		t.Fatalf("content-type = %q, want text/event-stream", got)
	}

	// The subscription is registered before the first frame is written, so a publish after the
	// connect line has been read cannot be lost to a race.
	reader := bufio.NewReader(resp.Body)
	if line, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, ":") {
		t.Fatalf("first line = %q, %v; want the connect comment", line, err)
	}
	if _, err := bus.Publish("policy.expired", map[string]string{"policy_id": "pol_1"}); err != nil {
		t.Fatalf("publish: %v", err)
	}

	// The read is bounded by a goroutine and a timer rather than by the loop condition: ReadString
	// has no deadline of its own, so a check that only looks at the clock between reads cannot
	// fire while the read is parked. A missing event must fail this test instead of hanging it.
	type frameRead struct {
		lines []string
		err   error
	}
	frames := make(chan frameRead, 1)
	go func() {
		var got []string
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				frames <- frameRead{lines: got, err: err}
				return
			}
			line = strings.TrimRight(line, "\n")
			if line == "" {
				if len(got) == 0 {
					continue // the blank line that ends the connect comment
				}
				frames <- frameRead{lines: got}
				return
			}
			got = append(got, line)
		}
	}()

	var fr frameRead
	select {
	case fr = <-frames:
	case <-time.After(5 * time.Second):
		t.Fatal("no complete frame arrived within 5s")
	}
	if fr.err != nil {
		t.Fatalf("read frame: %v", fr.err)
	}

	// The frame must be the default message type. A named one is dispatched to a listener for that
	// name, and the page only has onmessage, so a named event is an event the browser never shows.
	var (
		id, data string
	)
	for _, line := range fr.lines {
		switch {
		case strings.HasPrefix(line, "event: "):
			t.Errorf("frame carries a named event (%q); the page listens on the default message type", line)
		case strings.HasPrefix(line, "id: "):
			id = strings.TrimPrefix(line, "id: ")
		case strings.HasPrefix(line, "data: "):
			data = strings.TrimPrefix(line, "data: ")
		}
	}
	if id != "1" {
		t.Errorf("sse id = %q, want the bus sequence 1", id)
	}
	var ev events.Event
	if err := json.Unmarshal([]byte(data), &ev); err != nil {
		t.Fatalf("data is not JSON: %v (%q)", err, data)
	}
	if ev.Sequence != 1 || ev.Type != "policy.expired" {
		t.Errorf("payload = %+v, want sequence 1 policy.expired", ev)
	}
	if string(ev.Payload) != `{"policy_id":"pol_1"}` {
		t.Errorf("payload = %s, want the published bytes", ev.Payload)
	}
}

// TestStreamClosesWhenTheBusClosesTheSubscription checks the one exit a browser did not cause:
// the bus closed the subscription for being too slow, and the page learns why instead of
// hanging on a dead stream.
func TestStreamClosesWhenTheBusClosesTheSubscription(t *testing.T) {
	bus := events.NewBus(2)
	f := &fakeService{bus: bus}
	srv := httptest.NewServer(newServer(t, f).Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/events")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	reader := bufio.NewReader(resp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read connect line: %v", err)
	}
	// Closing every subscription is what the bus does to a subscriber that stopped reading; the
	// stream must end with a frame rather than an idle connection.
	bus.Close()
	body, err := io.ReadAll(reader)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read to end: %v", err)
	}
	if !strings.Contains(string(body), `"kind":"stream-end"`) {
		t.Fatalf("stream ended without a stream-end frame: %q", body)
	}
	if !strings.Contains(string(body), `"reason":"bus_closed"`) {
		t.Fatalf("the end frame does not say why the stream ended: %q", body)
	}
}

// TestExposedNamesWhatReachesBeyondThisHost pins the judgement the start-up warning rests on: an
// empty host is loopback, a loopback literal is not exposed, and anything a remote client could
// connect to is.
func TestExposedNamesWhatReachesBeyondThisHost(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{":8080", false},
		{"127.0.0.1:8080", false},
		{"[::1]:8080", false},
		{"localhost:8080", false},
		{"0.0.0.0:8080", true},
		{"192.0.2.10:8080", true},
		{"[2001:db8::1]:8080", true},
		{"dash.example.test:8080", true},
		{"not-an-address", true},
	} {
		if got := Exposed(tc.addr); got != tc.want {
			t.Errorf("Exposed(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

// TestListenAddressDefaultsToLoopback holds the rule the flag and the package comment state: an
// address with no host is the loopback interface, and an operator who wants the page elsewhere has
// to name the address that puts it there.
func TestListenAddressDefaultsToLoopback(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{":8080", "127.0.0.1:8080"},
		{"127.0.0.1:9000", "127.0.0.1:9000"},
		{"0.0.0.0:9000", "0.0.0.0:9000"},
		{"[::1]:9000", "[::1]:9000"},
	} {
		got, err := ListenAddress(c.in)
		if err != nil {
			t.Errorf("ListenAddress(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("ListenAddress(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if _, err := ListenAddress("8080"); err == nil {
		t.Error("an address with no port was accepted")
	}
	if _, err := ListenAddress(""); err == nil {
		t.Error("the empty address was accepted; it is the flag's off switch")
	}
}

// TestStreamResumesWithoutRepeating checks the two halves of a resumed stream: the retained window
// after the cursor is replayed, and an event published between the subscription and that read is
// delivered once rather than twice.
func TestStreamResumesWithoutRepeating(t *testing.T) {
	bus := events.NewBus(8)
	for i := 1; i <= 3; i++ {
		if _, err := bus.Publish("policy.expired", map[string]int{"n": i}); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	f := &fakeService{bus: bus}
	// The subscription is made before the retained window is read, which is the window in which a
	// published event lands in both. Recreating it here is what makes the dedupe load-bearing.
	f.beforeList = func() {
		f.beforeList = nil
		if _, err := bus.Publish("policy.expired", map[string]int{"n": 4}); err != nil {
			t.Errorf("publish inside the replay read: %v", err)
		}
	}
	srv := httptest.NewServer(newServer(t, f).Handler())
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/events", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Last-Event-ID", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	reader := bufio.NewReader(resp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read connect line: %v", err)
	}

	readFrame := func() (id string, payload events.Event) {
		t.Helper()
		type result struct {
			lines []string
			err   error
		}
		ch := make(chan result, 1)
		go func() {
			var got []string
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					ch <- result{lines: got, err: err}
					return
				}
				line = strings.TrimRight(line, "\n")
				if line == "" {
					if len(got) == 0 {
						continue
					}
					ch <- result{lines: got}
					return
				}
				got = append(got, line)
			}
		}()
		var r result
		select {
		case r = <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("no frame arrived within 5s")
		}
		if r.err != nil {
			t.Fatalf("read frame: %v", r.err)
		}
		var data string
		for _, line := range r.lines {
			if strings.HasPrefix(line, "id: ") {
				id = strings.TrimPrefix(line, "id: ")
			}
			if strings.HasPrefix(line, "data: ") {
				data = strings.TrimPrefix(line, "data: ")
			}
		}
		if err := json.Unmarshal([]byte(data), &payload); err != nil {
			t.Fatalf("frame data is not JSON: %v (%q)", err, data)
		}
		return id, payload
	}

	if id, ev := readFrame(); id != "2" || ev.Sequence != 2 {
		t.Fatalf("first replayed frame = id %q sequence %d, want 2 and 2", id, ev.Sequence)
	}
	if id, ev := readFrame(); id != "3" || ev.Sequence != 3 {
		t.Fatalf("second replayed frame = id %q sequence %d, want 3 and 3", id, ev.Sequence)
	}
	// Event 4 was published while the window was being read, so it is in the replay. The live arm
	// must not write it a second time: the replay's last sequence is the bound.
	if id, ev := readFrame(); id != "4" || ev.Sequence != 4 {
		t.Fatalf("third replayed frame = id %q sequence %d, want 4 and 4", id, ev.Sequence)
	}
	if _, err := bus.Publish("policy.expired", map[string]int{"n": 5}); err != nil {
		t.Fatalf("publish 5: %v", err)
	}
	id, ev := readFrame()
	if id != "5" || ev.Sequence != 5 {
		t.Fatalf("next frame after the replay = id %q sequence %d, want 5 and 5 (a repeat of 4 means the replay was not bounded)", id, ev.Sequence)
	}
}

// TestStreamReplaySaysWhenItCouldNotCatchUp checks that a page which fell further behind than the
// replay bound is told so, instead of being handed a silent gap.
func TestStreamReplaySaysWhenItCouldNotCatchUp(t *testing.T) {
	// More events than the service will return in one page, so the dashboard asks for a window it
	// cannot be given: that is the case the frame exists for.
	total := fakeMaxPageSize + 50
	bus := events.NewBus(4 * total)
	for i := 1; i <= total; i++ {
		if _, err := bus.Publish("policy.expired", map[string]int{"n": i}); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	f := &fakeService{bus: bus}
	srv := httptest.NewServer(newServer(t, f).Handler())
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/events", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Last-Event-ID", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	// The stream stays open after the replay, so the read stops when the truncation frame
	// arrives rather than at end of body, which never comes.
	reader := bufio.NewReader(resp.Body)
	type seen struct {
		ids       int
		truncated bool
		frame     string
	}
	got := make(chan seen, 1)
	go func() {
		var s seen
		var frame strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				got <- s
				return
			}
			if strings.TrimRight(line, "\n") == "" {
				if strings.Contains(frame.String(), `"kind":"truncated"`) {
					s.truncated = true
					s.frame = frame.String()
					got <- s
					return
				}
				frame.Reset()
				continue
			}
			if strings.HasPrefix(line, "id: ") {
				s.ids++
			}
			frame.WriteString(line)
		}
	}()
	select {
	case s := <-got:
		if !s.truncated {
			t.Fatalf("a replay longer than the bound did not say it was truncated after %d events", s.ids)
		}
		if s.ids != fakeMaxPageSize {
			t.Fatalf("replayed %d events, want the service page of %d", s.ids, fakeMaxPageSize)
		}
		// The frame told the reader where the list resumes. With events 1..150 retained and a cursor
		// at 1, the page carries 2..101, so the first event shown is 2 and everything before it is
		// the gap. Naming the last event delivered instead would point past the data on an evicted
		// ring.
		if !strings.Contains(s.frame, `"from":2`) {
			t.Fatalf("the truncation frame did not name the first event shown: %q", s.frame)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the replay of a full window did not reach its truncation frame within 10s")
	}
}

// TestStreamReplayDoesNotClaimAGapWhenThereIsNone checks the other side of the counting rule: a
// cursor that is already at the newest event has nothing to catch up, and a truncation frame there
// would be a warning about a gap that does not exist.
func TestStreamReplayDoesNotClaimAGapWhenThereIsNone(t *testing.T) {
	bus := events.NewBus(8)
	for i := 1; i <= 3; i++ {
		if _, err := bus.Publish("policy.expired", map[string]int{"n": i}); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	f := &fakeService{bus: bus}
	srv := httptest.NewServer(newServer(t, f).Handler())
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/events", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Last-Event-ID", "3")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	reader := bufio.NewReader(resp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read connect line: %v", err)
	}
	if _, err := bus.Publish("policy.expired", map[string]int{"n": 4}); err != nil {
		t.Fatalf("publish 4: %v", err)
	}
	// The first frame must be the live event, not a truncation notice.
	type result struct {
		lines []string
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		var got []string
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				ch <- result{lines: got, err: err}
				return
			}
			line = strings.TrimRight(line, "\n")
			if line == "" {
				if len(got) == 0 {
					continue
				}
				ch <- result{lines: got}
				return
			}
			got = append(got, line)
		}
	}()
	var r result
	select {
	case r = <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no frame arrived within 5s")
	}
	if r.err != nil {
		t.Fatalf("read frame: %v", r.err)
	}
	if joined := strings.Join(r.lines, "\n"); strings.Contains(joined, `"kind":"truncated"`) {
		t.Fatalf("a cursor at the newest event was told it had missed events: %q", joined)
	}
	if !strings.Contains(strings.Join(r.lines, "\n"), `"sequence":4`) {
		t.Fatalf("the first frame was not the live event: %q", strings.Join(r.lines, "\n"))
	}
}

// TestPageIsCompleteWithoutScripting holds the promise the page makes in its own markup: the
// figures and both tables are server-rendered, and the live list is the only part that needs a
// script. A read-only view that only shows its data once a script has run is not read-only from
// the reader's side, and there is no way to notice the regression except by removing the script.
func TestPageIsCompleteWithoutScripting(t *testing.T) {
	// The page is given rows to render, so "both tables still complete" is a statement about
	// content and not only about a caption: a body emptied into a script leaves the caption in
	// place, and a test that only looked for the caption would stay green over it.
	f := &fakeService{
		bus: events.NewBus(8),
		stats: app.Stats{
			Total:         1234,
			Blocked:       57,
			CacheHitPct:   91.5,
			Dropped:       3,
			WindowSeconds: 900,
			TopBlocked:    []app.NameCount{{Name: "ads.example", Count: 20}, {Name: "tracker.example", Count: 5}},
		},
		policies: app.PolicyPage{Policies: []policy.Policy{{
			ID:    "pol_1",
			Spec:  policy.PolicySpec{Name: "block the ad exchange"},
			State: policy.PolicyActive,
			Enforcement: policy.EnforcementStatus{
				State: policy.EnforcementVerifiedBlocking,
			},
		}}},
	}
	srv := httptest.NewServer(newServer(t, f).Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read page: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// Everything the page shows without a script: four figures, two table headers, one caption.
	scriptless := stripScripts(string(body))
	// Each figure is asserted with its own value, because a label alone can be satisfied by
	// something else on the page: "blocked" also appears in the table caption, so deleting the
	// blocked counter would leave a label-only check green.
	for _, want := range []string{
		"<strong>1,234</strong><span>queries</span>",
		"<strong>57</strong><span>blocked</span>",
		"<strong>91.5%</strong><span>cache hits</span>",
		"<strong>3</strong><span>telemetry dropped</span>",
		"Policies, first",
		// The rows themselves, which is what "still complete" has to mean.
		"ads.example", "tracker.example", "block the ad exchange",
	} {
		if !strings.Contains(scriptless, want) {
			t.Fatalf("the page without its script no longer carries %q", want)
		}
	}
	// The rehearsal of what a reader without a script sees: the notice that says so.
	if !strings.Contains(scriptless, "Live events need scripting") {
		t.Fatalf("the page does not tell a reader without scripting what is missing")
	}
	// The page carries no control at all. The day it grows one, a control that cannot be reached
	// from a keyboard or read by a screen reader is the thing this page must not acquire silently,
	// so this assertion is where the missing checks are noticed.
	for _, control := range []string{"<form", "<input", "<button", "<select", "<textarea"} {
		if strings.Contains(scriptless, control) {
			t.Fatalf("the page grew %s; a control must be labelled and reachable from a keyboard, "+
				"so this test needs the assertions that say so", control)
		}
	}
}

// stripScripts removes script elements and their contents, which is what a browser does when
// scripting is off.
func stripScripts(page string) string {
	var out strings.Builder
	for {
		start := strings.Index(page, "<script")
		if start < 0 {
			out.WriteString(page)
			return out.String()
		}
		out.WriteString(page[:start])
		end := strings.Index(page[start:], "</script>")
		if end < 0 {
			return out.String()
		}
		page = page[start+end+len("</script>"):]
	}
}

// TestCloseEndsAHeldStream checks the shutdown path: Shutdown does not cancel a handler's request
// context, so a dashboard with a tab open would hold a shutdown until its own deadline expired
// unless Close tells the stream to stop.
func TestCloseEndsAHeldStream(t *testing.T) {
	bus := events.NewBus(4)
	f := &fakeService{bus: bus}
	dash := newServer(t, f)
	srv := httptest.NewServer(dash.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/events")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	reader := bufio.NewReader(resp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read connect line: %v", err)
	}

	done := make(chan string, 1)
	go func() {
		body, _ := io.ReadAll(reader)
		done <- string(body)
	}()
	dash.Close()
	select {
	case body := <-done:
		if !strings.Contains(body, `"reason":"shutting down"`) {
			t.Fatalf("the stream ended without saying why: %q", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end the stream; a shutdown would wait out its deadline")
	}
}

// TestDashboardNeedsEveryService checks the construction rule: a nil service is refused where it
// is wired, not where it is first used.
func TestDashboardNeedsEveryService(t *testing.T) {
	f := &fakeService{bus: events.NewBus(4)}
	if _, err := New(nil, f, f, f, nil); err == nil {
		t.Error("a nil query service was accepted")
	}
	if _, err := New(f, nil, f, f, nil); err == nil {
		t.Error("a nil policy service was accepted")
	}
	if _, err := New(f, f, nil, f, nil); err == nil {
		t.Error("a nil findings service was accepted")
	}
	if _, err := New(f, f, f, nil, nil); err == nil {
		t.Error("a nil event service was accepted")
	}
}

// TestFormatCount checks the grouping the page relies on, including the zero and negative cases
// a reader never sees but a wrong implementation gets wrong first.
func TestFormatCount(t *testing.T) {
	for _, c := range []struct {
		in   int64
		want string
	}{
		{0, "0"}, {7, "7"}, {999, "999"}, {1000, "1,000"},
		{1234567, "1,234,567"}, {-4000, "-4,000"},
	} {
		if got := formatCount(c.in); got != c.want {
			t.Errorf("formatCount(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}
