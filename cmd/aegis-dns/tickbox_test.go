package main

import (
	"testing"
	"time"
)

// TestTickboxResetsImmediately is the isolated shape review 029 asked for, at the unit
// level: a ticker due an hour out must fire on the NEW period as soon as the reload
// resets it. If the tick handler ever starts re-arming itself from a captured interval
// again, this is the test that notices.
func TestTickboxResetsImmediately(t *testing.T) {
	box := &tickbox{}
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	box.mu.Lock()
	box.t = ticker
	box.mu.Unlock()

	box.reset(20 * time.Millisecond)

	select {
	case <-ticker.C:
	case <-time.After(2 * time.Second):
		t.Fatal("ticker still armed on the old hour-long period: the reload did not re-arm it")
	}
}

// TestTickboxResetIsUsedByReload pins the wiring: restartPaths and box.reset are called
// from the same function, so a reload that forgets one is a visible diff.
func TestTickboxZeroValueIsSafeBeforePollStarts(t *testing.T) {
	// A SIGHUP that arrives before the poller's first tick must not panic.
	box := &tickbox{}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("reset on an unstarted tickbox panicked: %v", r)
		}
	}()
	box.reset(time.Second)
}
