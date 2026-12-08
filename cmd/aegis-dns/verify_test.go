package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/config"
)

// TestAnUnbindableProbeSocketDoesNotStopTheResolver is the data-plane guarantee at the wiring seam.
// A verification socket that cannot be created may not stop the resolver: DNS availability must not
// depend on a management-plane channel, so the failure is a warning naming the remedy and the
// resolver starts without one. Every probe then reports the engine unreachable, which is true.
func TestAnUnbindableProbeSocketDoesNotStopTheResolver(t *testing.T) {
	dir := t.TempDir()
	notADir := filepath.Join(dir, "state")
	if err := os.WriteFile(notADir, []byte("a file where the socket's directory should be"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	var logged strings.Builder
	logger := slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg := config.Default()
	cfg.DNS.VerifySocket = filepath.Join(notADir, "verify.sock")
	if got := startVerification(context.Background(), cfg, nil, logger); got != nil {
		t.Fatalf("startVerification returned a server for an unbindable path; close it and fix the test")
	}
	out := logged.String()
	if !strings.Contains(out, "verification channel unavailable") {
		t.Fatalf("log = %q, want the unbindable channel named", out)
	}
	if !strings.Contains(out, cfg.DNS.VerifySocket) {
		t.Fatalf("log = %q, want the socket path in it so an operator knows which path to fix", out)
	}

	// Empty is a legitimate resolver-only deployment: no channel, no complaint, no warning.
	logged.Reset()
	cfg.DNS.VerifySocket = ""
	if got := startVerification(context.Background(), cfg, nil, logger); got != nil {
		t.Fatalf("startVerification returned a server with the channel switched off")
	}
	if strings.Contains(logged.String(), "unavailable") {
		t.Fatalf("log = %q, want no warning when the channel is deliberately off", logged.String())
	}
}
