package main

import (
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/config"
)

// TestRestartPathsGrammar is D27(a): a container change names the container, an element
// change names the element, and cache bounds name their field. Each entry is a dotted
// path a test can assert.
func TestRestartPathsGrammar(t *testing.T) {
	base := config.Default()

	t.Run("element change names the element", func(t *testing.T) {
		next := base
		next.Listeners = []config.ServerSpec{base.Listeners[0]}
		next.Listeners[0].Address = "127.0.0.1:15454"
		got := restartPaths(base, next)
		if len(got) != 1 || got[0] != "listeners[0].address" {
			t.Fatalf("paths = %v, want [listeners[0].address]", got)
		}
	})

	t.Run("count change names the container", func(t *testing.T) {
		next := base
		next.Listeners = append([]config.ServerSpec{}, base.Listeners...)
		second := base.Listeners[0]
		second.Name = "dns-tcp"
		second.Protocol = "tcp"
		next.Listeners = append(next.Listeners, second)
		got := restartPaths(base, next)
		if len(got) != 1 || got[0] != "listeners" {
			t.Fatalf("paths = %v, want [listeners] for a count change", got)
		}
	})

	t.Run("cache bound names the field", func(t *testing.T) {
		next := base
		next.Cache.MaxTTL = time.Hour + time.Minute
		got := restartPaths(base, next)
		if len(got) != 1 || got[0] != "cache.max_ttl" {
			t.Fatalf("paths = %v, want [cache.max_ttl]", got)
		}
	})

	t.Run("verification socket names its field", func(t *testing.T) {
		next := base
		next.DNS.VerifySocket = "/run/aegis/other-verify.sock"
		got := restartPaths(base, next)
		if len(got) != 1 || got[0] != "dns.verify_socket" {
			t.Fatalf("paths = %v, want [dns.verify_socket]", got)
		}
	})

	t.Run("no change is no entry", func(t *testing.T) {
		if got := restartPaths(base, base); len(got) != 0 {
			t.Fatalf("paths = %v, want none", got)
		}
	})
}
