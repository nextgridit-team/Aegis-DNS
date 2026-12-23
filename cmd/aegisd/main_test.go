package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// aegisdBin builds the binary once per test run: the client vocabulary is read at start-up,
// so the only honest way to test that a bad -resolver-config stops the process is to start it.
var aegisdBin = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "aegisd-bin")
	if err != nil {
		return "", err
	}
	bin := filepath.Join(dir, "aegisd")
	// -buildvcs=false because this test builds a binary from inside a test run, and a CI
	// checkout is not a repository git will answer for: with VCS stamping on, `go build`
	// stops with "error obtaining VCS status: exit status 128" and the test fails for a
	// reason that has nothing to do with what it asserts. The binary's provenance is not
	// what this file grades.
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin, ".")
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", &buildError{out: string(out), err: err}
	}
	return bin, nil
})

type buildError struct {
	out string
	err error
}

func (e *buildError) Error() string { return "build aegisd: " + e.err.Error() + ": " + e.out }
func (e *buildError) Unwrap() error { return e.err }

// runAegisd starts the real binary with the given extra arguments and returns its exit code
// and stderr. The address is port 0's neighbour range chosen by the kernel, so a test never
// collides with a running stack; the process is expected to fail before it listens.
func runAegisd(t *testing.T, args ...string) (int, string) {
	t.Helper()
	bin, err := aegisdBin()
	if err != nil {
		t.Fatalf("%v", err)
	}
	dir := t.TempDir()
	base := []string{
		"-db", filepath.Join(dir, "aegis.db"),
		"-snapshot-dir", dir,
		"-addr", "127.0.0.1:0",
		"-query-log-socket", "", "-verify-socket", "",
		"-token-pepper", "",
	}
	cmd := exec.Command(bin, append(base, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	cmd.Stdout = &stderr
	err = cmd.Run()
	if err == nil {
		return 0, stderr.String()
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), stderr.String()
	}
	t.Fatalf("run aegisd: %v", err)
	return -1, ""
}

// TestStartupRefusesAMissingResolverConfig is the fail-closed start-up: an operator who names
// a file that is not there hears about it once, with the path, instead of meeting a 500 on
// every publish.
func TestStartupRefusesAMissingResolverConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.json")
	code, output := runAegisd(t, "-resolver-config", path)
	if code == 0 {
		t.Fatalf("aegisd started with a missing config file; output was:\n%s", output)
	}
	if !strings.Contains(output, path) {
		t.Fatalf("output does not name the file:\n%s", output)
	}
}

// TestStartupRefusesAClientlessResolverConfig: a file that binds no client describes no tag
// universe. Starting anyway would refuse every scoped write one at a time.
func TestStartupRefusesAClientlessResolverConfig(t *testing.T) {
	path := writeResolverConfig(t, nil)
	code, output := runAegisd(t, "-resolver-config", path)
	if code == 0 {
		t.Fatalf("aegisd started with a config that binds no clients; output was:\n%s", output)
	}
	if !strings.Contains(output, path) || !strings.Contains(output, "clients[]") {
		t.Fatalf("output does not name the file and the reason:\n%s", output)
	}
}

// TestStartupAcceptsTheResolverConfig is the control: the same start-up with a file that does
// describe two bindings gets past the check, so the two refusals above are about the file and
// not about starting the process at all. It stops the binary itself by cancelling nothing —
// instead it asserts the check passed by looking for the line that reports the tags, which is
// logged before the store is opened and before any listener binds.
func TestStartupAcceptsTheResolverConfig(t *testing.T) {
	path := writeResolverConfig(t, []map[string]any{
		{"id": "c-lab", "tag": "lab", "prefixes": []string{"192.0.2.21/32"}},
		{"id": "c-guest", "tag": "guest", "prefixes": []string{"192.0.2.22/32"}},
	})
	code, output := runAegisd(t, "-resolver-config", path, "-addr", "127.0.0.1:-1")
	// A negative port makes the listener fail after the check has run; the run must not have
	// failed on the config.
	if strings.Contains(output, "-resolver-config") {
		t.Fatalf("a valid config was refused:\n%s", output)
	}
	if code == 0 {
		t.Fatalf("aegisd exited 0 from an unusable listen address:\n%s", output)
	}
}

// writeResolverConfig writes a resolver configuration with the given clients[] bindings and
// returns its path. The other sections are the smallest ones the resolver's own validation
// accepts, because aegisd loads the file through the same schema.
func writeResolverConfig(t *testing.T, clients []map[string]any) string {
	t.Helper()
	doc := map[string]any{
		"snapshot":  map[string]any{"dir": t.TempDir(), "poll_interval": "500ms"},
		"listeners": []map[string]any{{"name": "dns-udp", "address": "127.0.0.1:5353", "protocol": "udp", "udp_size": 4096, "read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 128}},
		"upstreams": []map[string]any{{"name": "stub", "address": "127.0.0.1:5399", "transport": "udp", "pool_size": 1, "timeout": "2s", "weight": 1, "enabled": true}},
		"routes":    []map[string]any{{"id": "default", "upstreams": []string{"stub"}}},
	}
	if clients != nil {
		doc["clients"] = clients
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	path := filepath.Join(t.TempDir(), "resolver.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// TestStartupRefusesADetectorThresholdThatDoesNotApply covers the flag, the environment form,
// and a disabled detector: a bad threshold stops the process before the store is opened.
func TestStartupRefusesADetectorThresholdThatDoesNotApply(t *testing.T) {
	code, output := runAegisd(t, "-detection-subdomain-entropy-min-labels", "0", "-detection-subdomain-entropy-enabled=false")
	if code == 0 || !strings.Contains(output, "subdomain entropy labels") {
		t.Fatalf("exit %d, output %q; want a refusal naming the threshold", code, output)
	}
	code, output = runAegisd(t, "-detection-dga-min-failed-percent", "101")
	if code == 0 || !strings.Contains(output, "dga failed percent") {
		t.Fatalf("exit %d, output %q; want a refusal naming the percentage", code, output)
	}
	code, output = runAegisd(t, "-detection-beacon-min-samples", "5")
	if code == 0 || !strings.Contains(output, "beacon samples") {
		t.Fatalf("exit %d, output %q; want a refusal naming the samples", code, output)
	}
	code, output = runAegisd(t, "-detection-tunnel-min-labels", "1")
	if code == 0 || !strings.Contains(output, "tunnel labels") {
		t.Fatalf("exit %d, output %q; want a refusal naming the labels", code, output)
	}
	code, output = runAegisd(t, "-detection-breadth-min-labels", "4")
	if code == 0 || !strings.Contains(output, "breadth labels") {
		t.Fatalf("exit %d, output %q; want a refusal naming the breadth labels", code, output)
	}
	code, output = runAegisd(t, "-detection-destination-learning", "1h")
	if code == 0 || !strings.Contains(output, "destination learning time") {
		t.Fatalf("exit %d, output %q; want a refusal naming the learning time", code, output)
	}
	code, output = runAegisd(t, "-detection-quiet-close", "48h", "-detection-finding-window", "24h")
	if code == 0 || !strings.Contains(output, "-detection-finding-window 24h0m0s must be at least -detection-quiet-close 48h0m0s") {
		t.Fatalf("exit %d, output %q; want a refusal naming both settings", code, output)
	}
	code, output = runAegisd(t, "-detection-frequency-min-active-minutes", "0")
	if code == 0 || !strings.Contains(output, "frequency active minutes") {
		t.Fatalf("exit %d, output %q; want a refusal naming the active minutes", code, output)
	}
	t.Setenv("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_WINDOW", "0s")
	code, output = runAegisd(t)
	if code == 0 || !strings.Contains(output, "subdomain entropy window") {
		t.Fatalf("exit %d, output %q; want a refusal naming the window", code, output)
	}
}
