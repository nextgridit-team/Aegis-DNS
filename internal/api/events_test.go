package api_test

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	if len(got) != 1 {
		t.Fatalf("frames = %+v, want one event after the stream frame", got)
	}
	ev := got[0]
	if ev.Event != events.TypeFeedStale {
		t.Fatalf("event = %q, want feed.stale", ev.Event)
	}
	if ev.ID != "1" {
		t.Fatalf("id = %q, want the sequence as the SSE id", ev.ID)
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

	for i := 0; i < 5; i++ {
		if _, err := f.bus.Publish(events.TypeFeedStale, map[string]any{"i": i}); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}

	// Resume from 4: only sequence 5 comes back, and it is not truncated.
	frames := getFrames(t, ts.URL+"/api/v1/events?follow=0", f.tokens["read"], "4", 3*time.Second)
	if len(frames) != 2 {
		t.Fatalf("frames = %+v, want stream frame + one event", frames)
	}
	if frames[0].Data["truncated"] != false {
		t.Fatalf("truncated = %v, want false", frames[0].Data["truncated"])
	}
	if frames[1].ID != "5" {
		t.Fatalf("replayed id = %q, want 5", frames[1].ID)
	}

	// An evicted cursor (the fixture bus holds 128, so force a small one by asking for a
	// sequence that never existed) is not truncated; a cursor beyond the head is empty.
	frames = getFrames(t, ts.URL+"/api/v1/events?follow=0", f.tokens["read"], "99", 3*time.Second)
	if len(frames) != 1 {
		t.Fatalf("frames = %+v, want only the stream frame", frames)
	}
	if frames[0].Data["latest"] != float64(5) {
		t.Fatalf("latest = %v, want 5", frames[0].Data["latest"])
	}
}

// TestEventStreamTruncatedFlag proves the truncated bit is real rather than always false,
// using a bus small enough that the cursor provably falls out of the window.
func TestEventStreamTruncatedFlag(t *testing.T) {
	f := newFixtureBus(t, 2)
	for i := 0; i < 4; i++ {
		if _, err := f.bus.Publish(events.TypeFeedStale, map[string]any{"i": i}); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}
	ts := httptest.NewServer(f.server.Handler())
	defer ts.Close()
	frames := getFrames(t, ts.URL+"/api/v1/events?follow=0", f.tokens["read"], "1", 3*time.Second)
	if len(frames) == 0 {
		t.Fatal("no frames")
	}
	if frames[0].Data["truncated"] != true {
		t.Fatalf("truncated = %v, want true after cursor 1 was evicted", frames[0].Data["truncated"])
	}
	if frames[0].Data["latest"] != float64(4) {
		t.Fatalf("latest = %v, want 4", frames[0].Data["latest"])
	}
	if len(frames) != 3 || frames[1].ID != "3" || frames[2].ID != "4" {
		t.Fatalf("frames = %+v, want ids 3 and 4", frames)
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
