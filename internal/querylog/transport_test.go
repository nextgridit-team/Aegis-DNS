package querylog_test

// The transport's unit proofs: the sender never blocks and
// counts what it could not hand over, the receiver refuses what it cannot read and counts it, and
// the record mapping loses nothing. The end-to-end proof (a real resolver process and a real
// aegisd process) lives in test/acceptance, because that is where two processes can be started.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/querylog"
)

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

func socketPath(t *testing.T) string {
	t.Helper()
	// A short path under the test's own directory: sockaddr_un caps at 107 bytes and a deep
	// TempDir on a CI host can approach that, so the file name is deliberately short.
	dir, err := os.MkdirTemp("", "ql")
	if err != nil {
		t.Fatalf("tempdir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "q.sock")
}

func blockedEvent(name string) dns.QueryEvent {
	return dns.QueryEvent{
		At:         time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
		ClientTag:  "staff",
		ClientID:   "staff-lab",
		ClientIP:   netip.MustParseAddr("192.0.2.10"),
		Name:       name,
		QType:      1,
		QClass:     1,
		Protocol:   dns.ProtoUDP,
		Rcode:      3,
		Action:     policy.ActionNXDomain,
		RuleID:     "rule-1",
		Generation: 7,
		Upstream:   "",
		Elapsed:    1500 * time.Microsecond,
	}
}

// TestRecordRoundTripsEveryField is the mapping's proof by removal: drop a field from Record and
// this test names the one that no longer arrives.
func TestRecordRoundTripsEveryField(t *testing.T) {
	in := blockedEvent("blocked.example.test")
	in.FromCache = true
	in.Truncated = true
	in.Detail = "not_published"
	rec := querylog.RecordOf(in, 9)
	out, err := rec.Event()
	if err != nil {
		t.Fatalf("Event: %v", err)
	}
	if out.Name != in.Name || out.Action != in.Action || out.Rcode != in.Rcode ||
		out.ClientTag != in.ClientTag || out.ClientID != in.ClientID || out.ClientIP != in.ClientIP || out.QType != in.QType ||
		out.QClass != in.QClass || out.Protocol != in.Protocol || out.RuleID != in.RuleID ||
		out.Generation != in.Generation || out.FromCache != in.FromCache ||
		out.Truncated != in.Truncated || out.Upstream != in.Upstream ||
		out.Elapsed != in.Elapsed || out.Detail != in.Detail || !out.At.Equal(in.At) {
		t.Fatalf("round trip lost or changed a field:\n in %+v\nout %+v", in, out)
	}
	if rec.Dropped != 9 {
		t.Fatalf("Dropped = %d, want 9 carried on the record", rec.Dropped)
	}
}

// TestUnknownActionIsRefused: a peer cannot make the log claim an action this build does not
// emit, and "allow" is not a default a malformed record may fall back to.
func TestUnknownActionIsRefused(t *testing.T) {
	rec := querylog.RecordOf(blockedEvent("x.test"), 0)
	rec.Action = "maybe"
	if _, err := rec.Event(); err == nil {
		t.Fatal("unknown action was accepted; a record must not be reinterpreted into a decision")
	}
	rec.Action = "allow"
	if _, err := rec.Event(); err != nil {
		t.Fatalf("allow was refused: %v", err)
	}
}

// TestSendWithNoListenerCountsAndDoesNotBlock is the failure path at its smallest: the socket
// path does not exist, so every send is ENOENT. The sender must return promptly and report it.
func TestSendWithNoListenerCountsAndDoesNotBlock(t *testing.T) {
	path := socketPath(t)
	snd, err := querylog.NewSender(path)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	defer func() { _ = snd.Close() }()

	start := time.Now()
	for i := 0; i < 100; i++ {
		if err := snd.Send(blockedEvent("a.test"), uint64(i)); err == nil {
			t.Fatal("send with no listener succeeded; the datagram had nowhere to go")
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("100 sends with no listener took %s: the answer path waited on telemetry", elapsed)
	}
}

// TestOversizedRecordIsRefusedBeforeItIsSent: the sender refuses what the receiver would refuse,
// so the bound is one number on both ends rather than two guesses.
func TestOversizedRecordIsRefusedBeforeItIsSent(t *testing.T) {
	path := socketPath(t)
	snd, err := querylog.NewSender(path)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	defer func() { _ = snd.Close() }()
	big := blockedEvent("x.test")
	big.Detail = strings.Repeat("d", querylog.MaxRecord)
	if err := snd.Send(big, 0); !errors.Is(err, querylog.ErrRecordTooLarge) {
		t.Fatalf("oversized send err = %v, want ErrRecordTooLarge", err)
	}
}

// TestReceiverTakesARecordOffTheSocket is the happy path in one process: bind, send, read from the
// bounded buffer the drainer reads.
func TestReceiverTakesARecordOffTheSocket(t *testing.T) {
	path := socketPath(t)
	rcvr, err := querylog.Listen(path, 8, quiet())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = rcvr.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rcvr.Run(ctx)

	snd, err := querylog.NewSender(path)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	defer func() { _ = snd.Close() }()
	if err := snd.Send(blockedEvent("recorded.example.test"), 0); err != nil {
		t.Fatalf("send: %v", err)
	}

	select {
	case ev := <-rcvr.Sink().Records():
		if ev.Name != "recorded.example.test" || ev.Action != policy.ActionNXDomain {
			t.Fatalf("received %+v, want the blocked example query", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no record arrived within 5s")
	}
}

// TestListenSizesTheQueueFromItsArgument is the F5 half that survives removal of the config
// key: the depth an operator sets with aegisd's -query-log-buffer is the depth of the queue the
// drainer reads. Filling past it drops (and counts) rather than blocking the receiver, which is
// the property the number buys.
func TestListenSizesTheQueueFromItsArgument(t *testing.T) {
	path := socketPath(t)
	rcvr, err := querylog.Listen(path, 3, quiet())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = rcvr.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rcvr.Run(ctx)

	snd, err := querylog.NewSender(path)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	defer func() { _ = snd.Close() }()
	for i := 0; i < 8 && rcvr.Sink().Buffered() < 3; i++ {
		if err := snd.Send(blockedEvent(fmt.Sprintf("fill-%d.example.test", i)), 0); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for rcvr.Sink().Buffered() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := rcvr.Sink().Buffered(); got != 3 {
		t.Fatalf("queue depth = %d with buffer=3, want 3: the argument must size the queue", got)
	}
}

// TestReceiverRejectsOversizedAndCountsIt proves the receiver's own bound, by sending raw bytes:
// a peer that does not share this build's sender must still not be able to push a 5 KiB datagram
// into the buffer, and the refusal must be visible in Dropped rather than silent.
func TestReceiverRejectsOversizedAndCountsIt(t *testing.T) {
	path := socketPath(t)
	rcvr, err := querylog.Listen(path, 8, quiet())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = rcvr.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rcvr.Run(ctx)

	conn, err := net.Dial("unixgram", path)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// A structurally valid record padded past the bound: the length is what must refuse it, not
	// an unmarshal error that would have been counted as malformed instead.
	rec := querylog.RecordOf(blockedEvent("big.example.test"), 0)
	rec.Detail = strings.Repeat("d", querylog.MaxRecord)
	buf, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	buf = append(buf, '\n')
	if _, err := conn.Write(buf); err != nil {
		t.Fatalf("write oversized datagram: %v", err)
	}
	waitDropped(t, rcvr, 1)
	if got := rcvr.Oversized(); got != 1 {
		t.Fatalf("Oversized() = %d, want 1", got)
	}
	if n := len(rcvr.Sink().Records()); n != 0 {
		t.Fatalf("%d records reached the buffer; an oversized datagram must be refused, not truncated", n)
	}
}

// TestReceiverRemovesAStaleSocketAndRebinds is the restart path: a previous process left its
// socket file behind, and the next start must recover rather than fail.
func TestReceiverRemovesAStaleSocketAndRebinds(t *testing.T) {
	path := socketPath(t)
	first, err := querylog.Listen(path, 8, quiet())
	if err != nil {
		t.Fatalf("first Listen: %v", err)
	}
	// Deliberately NOT closed: this is what a killed process leaves — the file, no listener.
	_ = first

	second, err := querylog.Listen(path, 8, quiet())
	if err != nil {
		t.Fatalf("second Listen over a stale socket: %v", err)
	}
	defer func() { _ = second.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go second.Run(ctx)
	snd, err := querylog.NewSender(path)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	defer func() { _ = snd.Close() }()
	if err := snd.Send(blockedEvent("after-rebind.test"), 0); err != nil {
		t.Fatalf("send after rebind: %v", err)
	}
	select {
	case ev := <-second.Sink().Records():
		if ev.Name != "after-rebind.test" {
			t.Fatalf("received %q", ev.Name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the rebound socket received nothing")
	}
}

// TestReceiverRefusesToDeleteANonSocket guards the removal above: the stale-file recovery must not
// become a licence to delete whatever happens to be at the configured path.
func TestReceiverRefusesToDeleteANonSocket(t *testing.T) {
	path := socketPath(t)
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := querylog.Listen(path, 8, quiet()); err == nil {
		t.Fatal("Listen removed a regular file and bound over it")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the regular file was removed: %v", err)
	}
}

// TestSenderDropsCountTowardTheSink is the one-number rule: a record that fails to send is counted
// in the same Dropped Stats reports, and the next record carries the count to the other process.
func TestSenderDropsCountTowardTheSink(t *testing.T) {
	path := socketPath(t)
	rcvr, err := querylog.Listen(path, 8, quiet())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = rcvr.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rcvr.Run(ctx)

	snd, err := querylog.NewSender(path)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	defer func() { _ = snd.Close() }()
	// The sender reports four drops it could not hand over; the receiver folds them into the
	// same counter Stats reads.
	if err := snd.Send(blockedEvent("with-drops.test"), 4); err != nil {
		t.Fatalf("send: %v", err)
	}
	waitDropped(t, rcvr, 4)
}

func waitDropped(t *testing.T, rcvr *querylog.Receiver, want uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rcvr.Sink().Dropped() >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("Dropped() = %d, want at least %d", rcvr.Sink().Dropped(), want)
}
