package dns

import (
	"context"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// blockingExchanger holds a query in flight until the test releases it, which is what gives
// Shutdown a drain that takes measurable time.
type blockingExchanger struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingExchanger) Exchange(ctx context.Context, req *mdns.Msg, proto Protocol, tag string) (*mdns.Msg, string, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.release
	m := new(mdns.Msg)
	m.SetReply(req)
	return m, "", nil
}

// TestSecondShutdownWaitsForTheFirstAndReportsItsOutcome pins the contract that a second caller
// is a waiter, not an absentee. Shutdown's doc comment promises it waits for in-flight queries to
// drain, and D28(a) turns its return value into an exit status (0 when everything was answered,
// drain_overrun when it was not). An earlier version returned nil immediately to any caller after
// the first, which meant a caller that exits on nil could outrun the drain and report a clean stop
// for a stop that had not happened.
//
// The three assertions, in the order they matter:
//
//  1. the second caller does NOT return while the first is still draining;
//  2. it returns the SAME error the first returned — nil now means "the drain finished", never
//     "someone else is doing it";
//  3. a caller whose own deadline has expired, arriving while the drain is still running, gets its
//     own error instead of blocking on a stop it cannot wait for.
//
// Assertion 1 is the discriminating one: against the nil-immediately guard it fails on the spot,
// because that guard's second caller returns in microseconds while the drain is still blocked on an
// in-flight query.
func TestSecondShutdownWaitsForTheFirstAndReportsItsOutcome(t *testing.T) {
	set := compileTagged(t, 1, nil,
		policy.Rule{ID: "drain-1", Pattern: "blocked.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual},
	)
	ex := &blockingExchanger{entered: make(chan struct{}, 1), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(ex.release) }) }
	// Deferred as well as called at the end, so a Fatal above cannot leave the handler blocked.
	defer release()

	srv, err := NewServer(ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 64},
		func() *policy.CompiledSet { return set }, ex, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	addr := addrs[0].String()

	// One query in flight, held by the exchanger, so the drain has something to wait for.
	queryDone := make(chan struct{})
	go func() {
		defer close(queryDone)
		m := new(mdns.Msg)
		m.SetQuestion("example.com.", mdns.TypeA)
		c := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
		_, _, _ = c.Exchange(m, addr)
	}()
	select {
	case <-ex.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the query never reached the exchanger")
	}

	// The first caller drains and runs out of time, because the query cannot be answered until
	// the test releases it. Its error is the drain's real outcome.
	firstErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		firstErr <- srv.Shutdown(ctx)
	}()

	// Let the first caller get well inside its drain before the second one arrives.
	time.Sleep(100 * time.Millisecond)

	secondErr := make(chan error, 1)
	go func() { secondErr <- srv.Shutdown(context.Background()) }()

	select {
	case err := <-secondErr:
		t.Fatalf("the second caller returned %v while the first was still draining: nil from Shutdown must mean the drain is done", err)
	case <-time.After(120 * time.Millisecond):
		// Still waiting, which is the point of the test.
	}

	// While that drain is still running, a caller whose own context has already expired must get
	// its own error rather than block: asserted here, before the drain finishes, because once it
	// has finished the recorded outcome is the correct answer to everyone.
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if err := srv.Shutdown(expired); err == nil || err.Error() != context.Canceled.Error() {
		t.Fatalf("a caller whose own context was already cancelled got %v, want %v", err, context.Canceled)
	}

	var err1 error
	select {
	case err1 = <-firstErr:
	case <-time.After(3 * time.Second):
		t.Fatal("the first caller never returned")
	}
	if err1 == nil {
		t.Fatal("the first caller returned nil for a drain its own deadline cut short")
	}

	var err2 error
	select {
	case err2 = <-secondErr:
	case <-time.After(3 * time.Second):
		t.Fatal("the second caller never returned after the drain finished")
	}
	if err2 == nil {
		t.Fatalf("the second caller returned nil; the first returned %v — a waiter must report the drain's outcome", err1)
	}
	if err2.Error() != err1.Error() {
		t.Fatalf("second caller returned %q, first returned %q: a waiter reports the same outcome, not its own", err2, err1)
	}

	release()
	<-queryDone
}
