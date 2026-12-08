package main

// The data plane's query log is the evidence for M1.5 criterion 5: dig cannot see a
// client tag, and neither can it see which upstream answered, so the log line and the
// answer's address are what a reader checks.

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
)

// lockedBuffer is a log destination the test goroutine can read while the query-log
// goroutine writes: bytes.Buffer alone is a data race under -race.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestQueryLogWritesTheTagAndUpstream: one answered query produces one line carrying the
// resolved tag and the upstream, which is what makes a per-tag routing proof readable.
func TestQueryLogWritesTheTagAndUpstream(t *testing.T) {
	var buf lockedBuffer
	q := newQueryLog(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), 8, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go q.Run(ctx)

	q.Emit(dns.QueryEvent{
		ClientTag:  "staff",
		ClientIP:   netip.MustParseAddr("127.0.0.2"),
		Name:       "blocked.test",
		QType:      1,
		Protocol:   dns.ProtoUDP,
		Rcode:      0,
		Upstream:   "127.0.0.1:5399",
		Generation: 7,
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		out := buf.String()
		if strings.Contains(out, "client_tag=staff") && strings.Contains(out, "upstream=127.0.0.1:5399") {
			for _, want := range []string{"msg=query", "name=blocked.test", "generation=7", "protocol=udp"} {
				if !strings.Contains(out, want) {
					t.Fatalf("query line does not carry %q:\n%s", want, out)
				}
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no query line written:\n%s", buf.String())
}

// TestQueryLogDropsTheNewestRatherThanBlocks is the ruled EventSink behaviour (D51): Emit
// never blocks the answer path, and a full buffer drops the NEWEST event, so what stays in
// the queue is the oldest and the order is never changed. Run is deliberately not started,
// which is the full-buffer state.
func TestQueryLogDropsTheNewestRatherThanBlocks(t *testing.T) {
	q := newQueryLog(slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), 1, nil)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10; i++ {
			q.Emit(dns.QueryEvent{ClientTag: "staff", Name: "flood.test", RuleID: fmt.Sprintf("n%d", i)})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Emit blocked on a full buffer")
	}
	if got := q.Dropped(); got != 9 {
		t.Fatalf("Dropped() = %d, want 9 (one fit, nine shed)", got)
	}
	// The survivor is the oldest event, which is what "drops the newest" means: a queue
	// that dropped the oldest would leave n9 here.
	select {
	case ev := <-q.events:
		if ev.RuleID != "n0" {
			t.Fatalf("the buffered event is %q, want the oldest (n0)", ev.RuleID)
		}
	default:
		t.Fatal("nothing was buffered")
	}
}
