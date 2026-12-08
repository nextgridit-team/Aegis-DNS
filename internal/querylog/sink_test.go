package querylog_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/querylog"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
)

func event(name string) dns.QueryEvent {
	return dns.QueryEvent{At: time.Now().UTC(), Name: name, QType: 1, Action: policy.ActionNXDomain}
}

// TestSinkDropsAndCountsWhenFull is the drop counter's proof. With one slot and no reader, the
// second Emit has nowhere to go: it must return (never block) and it must be counted. Deleting
// the increment in Emit makes this test fail on the count, which is the point — a drop that is
// not counted is a silent gap in Stats.
func TestSinkDropsAndCountsWhenFull(t *testing.T) {
	s := querylog.New(1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Emit(event("first.example"))
		s.Emit(event("second.example")) // buffer full: dropped, counted
		s.Emit(event("third.example"))
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Emit blocked with a full buffer: the answer path is waiting on telemetry")
	}
	if got := s.Dropped(); got != 2 {
		t.Fatalf("dropped = %d after two overflowing emits, want 2", got)
	}
	if s.Buffered() != 1 {
		t.Fatalf("buffered = %d, want the single queued record", s.Buffered())
	}
}

// TestSinkKeepsTheOrderItWasGiven: drops go to the newest record, so what is queued is a prefix
// of what was emitted. A sink that popped to make room would reorder the log.
func TestSinkKeepsTheOrderItWasGiven(t *testing.T) {
	s := querylog.New(4)
	for _, n := range []string{"a.example", "b.example", "c.example"} {
		s.Emit(event(n))
	}
	want := []string{"a.example", "b.example", "c.example"}
	for i, w := range want {
		ev := <-s.Records()
		if ev.Name != w {
			t.Fatalf("record %d = %q, want %q", i, ev.Name, w)
		}
	}
}

// TestSinkSatisfiesTheEventSinkContract keeps the two seams tied: the data plane hands the sink
// to dns.NewServer as an EventSink, so the method set is not free to drift.
func TestSinkSatisfiesTheEventSinkContract(t *testing.T) {
	var _ dns.EventSink = querylog.New(1)
	_ = netip.Addr{}
}
