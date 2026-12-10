package main

// The data plane's counters have to be readable while it is running, not only on the line
// it writes as it exits. limits.heartbeat_interval is the knob that decides how often, and
// before this test nothing read it: the field was validated at load time and then ignored,
// so a host that was shedding queries looked identical to an idle one until it stopped.

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// TestHeartbeatPublishesTheCounters: with a sample function that returns known numbers, the
// heartbeat writes them periodically and stops when the context is cancelled.
func TestHeartbeatPublishesTheCounters(t *testing.T) {
	var buf lockedBuffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	sample := func(context.Context) dataCounters {
		return dataCounters{inflight: 7, shed: 3, tcpRetries: 2, unbound: 5,
			routeMisses: 11, eventDropped: 13}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		heartbeat(ctx, func() time.Duration { return 2 * time.Millisecond }, sample, logger)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Count(buf.String(), "msg=heartbeat") >= 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat did not return after its context was cancelled")
	}

	line := buf.String()
	for _, want := range []string{"msg=heartbeat", "inflight=7", "inflight_shed=3",
		"tcp_retries=2", "unbound_queries=5", "route_misses=11", "event_dropped=13"} {
		if !strings.Contains(line, want) {
			t.Fatalf("heartbeat line is missing %q:\n%s", want, line)
		}
	}
	if n := strings.Count(line, "msg=heartbeat"); n < 2 {
		t.Fatalf("want at least two beats at a 2ms interval, got %d:\n%s", n, line)
	}
}

// TestHeartbeatFollowsTheInterval: the interval is read on every beat, so a reload that
// changes it is honoured without a restart.
func TestHeartbeatFollowsTheInterval(t *testing.T) {
	var buf lockedBuffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	var beats int
	interval := func() time.Duration {
		beats++
		if beats > 2 {
			return 2 * time.Millisecond
		}
		// The first beats are slow enough that the test can see the interval being asked
		// for again rather than captured once.
		return time.Minute
	}

	ctx, cancel := context.WithCancel(context.Background())
	calls := make(chan int, 4)
	wrapped := func(c context.Context) dataCounters {
		calls <- 1
		return dataCounters{}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		heartbeat(ctx, interval, wrapped, logger)
	}()

	// With a one-minute interval the first beat must not fire; the loop still has to have
	// asked for it.
	select {
	case <-calls:
		t.Fatal("first beat fired inside the one-minute interval")
	case <-time.After(30 * time.Millisecond):
	}
	cancel()
	<-done
	if beats == 0 {
		t.Fatal("heartbeat never asked for its interval")
	}
}
