package api_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/events"
)

// sseFrame is one parsed Server-Sent Events frame.
type sseFrame struct {
	ID    string
	Event string
	Data  map[string]any
}

// readFrames reads until want frames arrived or the deadline passed.
func readFrames(t *testing.T, r *bufio.Scanner, want int, deadline time.Duration) []sseFrame {
	t.Helper()
	var (
		frames []sseFrame
		cur    sseFrame
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for r.Scan() {
			line := r.Text()
			switch {
			case line == "":
				if cur.Event != "" || cur.Data != nil {
					frames = append(frames, cur)
					cur = sseFrame{}
					if len(frames) >= want {
						return
					}
				}
			case strings.HasPrefix(line, ": "):
				// heartbeat comment
			case strings.HasPrefix(line, "id: "):
				cur.ID = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "event: "):
				cur.Event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				_ = json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &cur.Data)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(deadline):
	}
	return frames
}

// TestEventStreamDeliversLiveEvents is D70's REST half: an event published to the bus
// reaches an open stream, with a strictly increasing sequence and the emitter's payload.
func TestEventStreamDeliversLiveEvents(t *testing.T) {
	f := newFixture(t)
	ts := httptest.NewServer(f.server.Handler())
	defer ts.Close()

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+f.tokens["read"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type = %q, want text/event-stream", ct)
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)

	// The first frame describes the stream; the second is ours.
	first := readFrames(t, sc, 1, 3*time.Second)
	if len(first) != 1 || first[0].Event != "aegis.stream" || first[0].ID != "" {
		t.Fatalf("first frame = %+v, want an id-less aegis.stream frame", first)
	}

	if _, err := f.bus.Publish(events.TypeFeedStale, map[string]any{
		"feed_id": 1, "feed_name": "phish", "class": "phishing", "state": "warning",
		"last_sync": "2026-12-07T00:00:00Z", "threshold": "2h0m0s", "interval": 1,
	}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	got := readFrames(t, sc, 1, 3*time.Second)
	for len(got) == 1 && got[0].Event != events.TypeFeedStale {
		// A publication made while the fixture was being built is also on this stream;
		// the frame this test asserts on is the feed.stale it just published.
		got = readFrames(t, sc, 1, 3*time.Second)
	}
	if len(got) != 1 {
		t.Fatalf("frames = %+v, want one event after the stream frame", got)
	}
	ev := got[0]
	if ev.Event != events.TypeFeedStale {
		t.Fatalf("event = %q, want feed.stale", ev.Event)
	}
	seq, ok := ev.Data["sequence"].(float64)
	if !ok {
		t.Fatalf("data has no sequence: %v", ev.Data)
	}
	if ev.ID != strconv.FormatUint(uint64(seq), 10) {
		t.Fatalf("id = %q, want the event's sequence as the SSE id", ev.ID)
	}
	payload, ok := ev.Data["payload"].(map[string]any)
	if !ok {
		t.Fatalf("data has no payload: %v", ev.Data)
	}
	if payload["feed_name"] != "phish" || payload["threshold"] != "2h0m0s" {
		t.Fatalf("payload = %v", payload)
	}
}

// TestEventStreamRefusesWithoutScope keeps the stream behind the same authorization as any
// other read: no credential is 401, and the body is problem+json.
func TestEventStreamRefusesWithoutScope(t *testing.T) {
	f := newFixture(t)
	code, body, hdr := f.do(t, "GET", "/api/v1/events?follow=0", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", code)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Fatalf("content-type = %q", ct)
	}
	if !strings.Contains(string(body), "unauthenticated") {
		t.Fatalf("body = %s", body)
	}
}

// TestEventStreamReportsTruncation is M4 criterion 7 on the REST face: resuming from a
// sequence the ring has already evicted says `truncated`, and a resume inside the window
// replays only later events.
func TestEventStreamReportsTruncation(t *testing.T) {
	f := newFixture(t)
	ts := httptest.NewServer(f.server.Handler())
	defer ts.Close()

	// The fixture's own publication is already on the bus; count from the head rather
	// than assuming the stream starts at sequence 1.
	base := f.bus.Latest()
	for i := 0; i < 5; i++ {
		if _, err := f.bus.Publish(events.TypeFeedStale, map[string]any{"i": i}); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}
	last := base + 5

	// Resume from the fourth of the five: only the last comes back, not truncated.
	frames := getFrames(t, ts.URL+"/api/v1/events?follow=0", f.tokens["read"], strconv.FormatUint(last-1, 10), 3*time.Second)
	if len(frames) != 2 {
		t.Fatalf("frames = %+v, want stream frame + one event", frames)
	}
	if frames[0].Data["truncated"] != false {
		t.Fatalf("truncated = %v, want false", frames[0].Data["truncated"])
	}
	if frames[1].ID != strconv.FormatUint(last, 10) {
		t.Fatalf("replayed id = %q, want %d", frames[1].ID, last)
	}

	// A cursor beyond the head is empty and reports the real head.
	frames = getFrames(t, ts.URL+"/api/v1/events?follow=0", f.tokens["read"], "99", 3*time.Second)
	if len(frames) != 1 {
		t.Fatalf("frames = %+v, want only the stream frame", frames)
	}
	if frames[0].Data["latest"] != float64(last) {
		t.Fatalf("latest = %v, want %d", frames[0].Data["latest"], last)
	}
}

// TestEventStreamTruncatedFlag proves the truncated bit is real rather than always false,
// using a bus small enough that the cursor provably falls out of the window.
func TestEventStreamTruncatedFlag(t *testing.T) {
	f := newFixtureBus(t, 2)
	base := f.bus.Latest()
	for i := 0; i < 4; i++ {
		if _, err := f.bus.Publish(events.TypeFeedStale, map[string]any{"i": i}); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}
	last := base + 4
	ts := httptest.NewServer(f.server.Handler())
	defer ts.Close()
	frames := getFrames(t, ts.URL+"/api/v1/events?follow=0", f.tokens["read"], strconv.FormatUint(last-3, 10), 3*time.Second)
	if len(frames) == 0 {
		t.Fatal("no frames")
	}
	if frames[0].Data["truncated"] != true {
		t.Fatalf("truncated = %v, want true after the cursor was evicted", frames[0].Data["truncated"])
	}
	if frames[0].Data["latest"] != float64(last) {
		t.Fatalf("latest = %v, want %d", frames[0].Data["latest"], last)
	}
	if len(frames) != 3 || frames[1].ID != strconv.FormatUint(last-1, 10) || frames[2].ID != strconv.FormatUint(last, 10) {
		t.Fatalf("frames = %+v, want the two newest ids", frames)
	}
}

// getFrames opens one backlog-only stream and returns its frames.
func getFrames(t *testing.T, url, token, since string, deadline time.Duration) []sseFrame {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if since != "" {
		req.Header.Set("Last-Event-ID", since)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	return readFramesUntilEOF(t, sc, deadline)
}

func readFramesUntilEOF(t *testing.T, sc *bufio.Scanner, deadline time.Duration) []sseFrame {
	t.Helper()
	var frames []sseFrame
	var cur sseFrame
	type result struct{ frames []sseFrame }
	ch := make(chan result, 1)
	go func() {
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				if cur.Event != "" || cur.Data != nil {
					frames = append(frames, cur)
					cur = sseFrame{}
				}
				continue
			}
			switch {
			case strings.HasPrefix(line, "id: "):
				cur.ID = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "event: "):
				cur.Event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				_ = json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &cur.Data)
			}
		}
		ch <- result{frames}
	}()
	select {
	case r := <-ch:
		return r.frames
	case <-time.After(deadline):
		return frames
	}
}

// gatedStream is a ResponseWriter whose first Flush blocks until the test releases it. That is
// the only way to stand inside the handler at the exact moment the hello frame reaches a client:
// bytes are written, the flush is waiting, and whatever the handler does next has not happened.
type gatedStream struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	header  http.Header
	code    int
	flushed chan struct{}
	release chan struct{}
	once    sync.Once
}

func newGatedStream() *gatedStream {
	return &gatedStream{header: http.Header{}, flushed: make(chan struct{}), release: make(chan struct{})}
}

func (g *gatedStream) Header() http.Header { return g.header }

func (g *gatedStream) WriteHeader(code int) {
	g.mu.Lock()
	g.code = code
	g.mu.Unlock()
}

func (g *gatedStream) Write(b []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.Write(b)
}

func (g *gatedStream) Flush() {
	g.once.Do(func() { close(g.flushed) })
	<-g.release
}

func (g *gatedStream) body() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.String()
}

// TestEventStreamSubscribesBeforeItSaysItIsOpen is the window a client cannot see. The hello frame
// is when a client learns the stream is open, so it is the earliest moment it can reasonably
// publish anything; if the handler subscribes only after writing that frame, an event published
// in between is in neither the backlog nor the tail — Subscribe is live-only by design — and the
// stream looks idle rather than lossy. The gate found this: the event test above failed once under
// -race on a loaded machine with "frames = [], want one event after the stream frame".
//
// The gated writer holds the handler at the flush, so the publish below lands in the gap on the
// old ordering every single time rather than sometimes.
func TestEventStreamSubscribesBeforeItSaysItIsOpen(t *testing.T) {
	f := newFixture(t)
	w := newGatedStream()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+f.tokens["read"])
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.server.Handler().ServeHTTP(w, req)
	}()

	select {
	case <-w.flushed:
	case <-time.After(3 * time.Second):
		t.Fatalf("the stream never wrote its hello frame and flushed; body = %q", w.body())
	}
	if !strings.Contains(w.body(), "event: aegis.stream") {
		t.Fatalf("the first frame is not the stream hello: %q", w.body())
	}

	// The client has the hello frame and nothing else has happened in the handler.
	if _, err := f.bus.Publish(events.TypeFeedStale, map[string]any{
		"feed_id": 1, "feed_name": "phish", "class": "phishing", "state": "warning",
		"last_sync": "2026-12-07T00:00:00Z", "threshold": "2h0m0s", "interval": 1,
	}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	close(w.release)

	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(w.body(), "event: "+events.TypeFeedStale) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("the stream did not end when its context was cancelled")
	}
	if body := w.body(); !strings.Contains(body, "event: "+events.TypeFeedStale) {
		t.Fatalf("an event published the instant the hello frame arrived was never delivered: the "+
			"subscription must exist before the stream says it is open, or the one window a client "+
			"can see is silent. body = %q", body)
	}
}

// overlapEventsService publishes one event between the handler's Subscribe and its ListEvents
// call. That is the overlap the subscribe-before-page ordering creates: the subscription is
// already live when the backlog is read, so an event published in that step is in both the page
// and the subscription's queue. The handler must send it once, from the page, and drop the tail
// copy.
type overlapEventsService struct {
	app.EventsService
	bus       *events.Bus
	published bool
}

func (o *overlapEventsService) ListEvents(ctx context.Context, f app.EventFilter) (app.EventPage, error) {
	if !o.published {
		o.published = true
		if _, err := o.bus.Publish(events.TypeFeedStale, map[string]any{"feed_id": 1, "feed_name": "overlap"}); err != nil {
			return app.EventPage{}, err
		}
	}
	return o.EventsService.ListEvents(ctx, f)
}

// TestEventStreamSendsThePageTailOverlapOnce is the proof the page/tail dedupe is load-bearing.
// Subscribing before reading the page is what closes the loss window, and it creates this
// duplicate by construction; deleting `if ev.Sequence <= lastSent { continue }` must fail here.
// Without it a client sees the same policy expiry (or feed warning) twice, which reads as two
// events that happened rather than one event delivered twice.
func TestEventStreamSendsThePageTailOverlapOnce(t *testing.T) {
	f := newFixture(t)
	overlap := &overlapEventsService{EventsService: f.app.Events, bus: f.bus}
	f.app.Events = overlap

	w := newGatedStream()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+f.tokens["read"])
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.server.Handler().ServeHTTP(w, req)
	}()

	select {
	case <-w.flushed:
	case <-time.After(3 * time.Second):
		t.Fatalf("the stream never wrote its hello frame and flushed; body = %q", w.body())
	}
	// The page read has now happened (it ran before the flush) and it contained the event the
	// wrapper published. Publish a second event so the tail has a reason to move past the
	// duplicate deterministically.
	if _, err := f.bus.Publish(events.TypeFeedStale, map[string]any{"feed_id": 2, "feed_name": "after"}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	close(w.release)

	deadline := time.Now().Add(3 * time.Second)
	for strings.Count(w.body(), "id: 2\n") == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("the stream did not end when its context was cancelled")
	}
	body := w.body()
	if got := strings.Count(body, "id: 1\n"); got != 1 {
		t.Fatalf("the event at the page/tail overlap was written %d times, want 1: the subscription "+
			"is made before the page is read, so the page and the tail both hold it and the tail copy "+
			"must be dropped. body = %q", got, body)
	}
	if !strings.Contains(body, "id: 2\n") {
		t.Fatalf("the stream stopped after the overlap event instead of continuing the tail; body = %q", body)
	}
}
