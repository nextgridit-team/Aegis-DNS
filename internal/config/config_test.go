package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

// decode runs a document through the pipeline with a valid snapshot dir unless the
// test supplies its own, so a rule under test is not masked by rule 3.
func decode(t *testing.T, doc string) (Config, error) {
	t.Helper()
	var tree map[string]any
	if err := json.Unmarshal([]byte(doc), &tree); err != nil {
		t.Fatalf("test document is not valid JSON: %v", err)
	}
	snap, _ := tree["snapshot"].(map[string]any)
	if snap == nil {
		snap = map[string]any{}
	}
	if _, ok := snap["dir"]; !ok {
		snap["dir"] = t.TempDir()
	}
	tree["snapshot"] = snap
	body, err := json.Marshal(tree)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return Decode(strings.NewReader(string(body)))
}

// TestDurationMustBeAString is rule 1: a bare number is rejected, and the error names
// the dotted field rather than reporting "unknown type".
func TestDurationMustBeAString(t *testing.T) {
	_, err := decode(t, `{"snapshot":{"dir":"/tmp","poll_interval":1000}}`)
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *config.ValueError", err)
	}
	if ve.Field != "snapshot.poll_interval" {
		t.Fatalf("field = %q, want snapshot.poll_interval", ve.Field)
	}
	if !strings.Contains(ve.Reason, "quoted Go duration") {
		t.Fatalf("reason = %q", ve.Reason)
	}
	if !strings.Contains(ve.Error(), "config: invalid snapshot.poll_interval 1000:") {
		t.Fatalf("message shape = %q", ve.Error())
	}
}

// TestUnknownKeyIsRejected is D17(b): a typo is a start-up failure whose Field is the
// parent path plus the stray key, so a transport can name it without string-matching.
func TestUnknownKeyIsRejected(t *testing.T) {
	_, err := decode(t, `{"limits":{"max_in_flight":10}}`)
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *config.ValueError", err)
	}
	if ve.Field != "limits.max_in_flight" || ve.Value != `"max_in_flight"` || !strings.Contains(ve.Reason, "unknown field") {
		t.Fatalf("field/reason = %q/%q", ve.Field, ve.Reason)
	}

	// The nested case: a misspelled field inside an upstream element, not only at the top level.
	_, err = decode(t, `{"upstreams":[{"name":"u","address":"1.1.1.1:53","trasport":"udp","pool_size":1,"timeout":"1s","weight":1,"enabled":true}]}`)
	if !errors.As(err, &ve) || ve.Field != "upstreams[0].trasport" || ve.Value != `"trasport"` {
		t.Fatalf("field = %q, want upstreams[0].trasport", ve.Field)
	}

	// A JSON type mismatch is typed too.
	_, err = decode(t, `{"limits":{"max_inflight":"4096"}}`)
	if !errors.As(err, &ve) || ve.Field != "limits.max_inflight" {
		t.Fatalf("type mismatch = %v", err)
	}
}

// TestVerifySocketIsValidatedLikeTheQueryLog: the verification socket is the query log's twin in
// the other direction, so it gets the same shape rules — absolute, inside sockaddr_un — and one
// rule the query log does not need, because one path must not carry both directions at once.
func TestVerifySocketIsValidatedLikeTheQueryLog(t *testing.T) {
	cases := []struct {
		name  string
		doc   string
		field string
		want  string
	}{
		{"relative", `{"dns":{"verify_socket":"run/aegis/verify.sock"}}`, "dns.verify_socket", "absolute"},
		{"too long", `{"dns":{"verify_socket":"/run/aegis/` + strings.Repeat("v", 100) + `.sock"}}`,
			"dns.verify_socket", "107 bytes"},
		{"same as the query log", `{"dns":{"query_log_socket":"/run/aegis/one.sock","verify_socket":"/run/aegis/one.sock"}}`,
			"dns.verify_socket", "cannot carry both directions"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decode(t, tc.doc)
			var ve *ValueError
			if !errors.As(err, &ve) {
				t.Fatalf("%s was accepted: %v", tc.name, err)
			}
			if ve.Field != tc.field {
				t.Fatalf("field = %q, want %q", ve.Field, tc.field)
			}
			if !strings.Contains(ve.Reason, tc.want) {
				t.Fatalf("reason = %q, want it to name %q", ve.Reason, tc.want)
			}
		})
	}

	// An empty path is a deployment with no verification channel, which is a legal
	// resolver-only arrangement: the resolver still answers DNS and the management plane reports
	// the probe it could not make. It must not be forced on, and it must not collide.
	if _, err := decode(t, `{"dns":{"verify_socket":""}}`); err != nil {
		t.Fatalf("an empty verify_socket was refused: %v", err)
	}
	if got := Default().DNS.VerifySocket; got != "/run/aegis/verify.sock" {
		t.Fatalf("default verify socket = %q, want it beside the query log on the runtime volume", got)
	}
}

// TestVerifySocketIsValidatedByTheAddressItActuallyBinds is F3. The configured path is not the only
// name this configuration causes to be bound: the asking process binds a derived address beside it
// in the same directory. Validating only the configured path accepts a path the asker cannot bind,
// and the failure surfaces later, in another process, at bind time as a bare EINVAL. The rule has to
// measure what is actually bound.
func TestVerifySocketIsValidatedByTheAddressItActuallyBinds(t *testing.T) {
	// A directory long enough that the socket path fits but the requester's derived address does
	// not: the path itself is legal, the deployment is not.
	dir := "/run/" + strings.Repeat("d", 80)
	path := dir + "/v.sock"
	if len(path) > unixgram.MaxPath {
		t.Fatalf("the fixture's own path is %d bytes, above the %d this test wants to accept",
			len(path), unixgram.MaxPath)
	}
	_, err := decode(t, `{"dns":{"verify_socket":"`+path+`"}}`)
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("a %d-byte socket in a %d-byte directory was accepted, and its requester's %d-byte "+
			"derived address cannot bind beside it: %v", len(path), len(dir),
			unixgram.RequesterNameLength(path), err)
	}
	if ve.Field != "dns.verify_socket" || !strings.Contains(ve.Reason, "requester") {
		t.Fatalf("error = %s %q, want it to name the requester's address", ve.Field, ve.Reason)
	}

	// The complement, so the rule is measured rather than replaced by a smaller constant: a path of
	// 103 bytes binds perfectly well when its directory leaves room for the derived address, and it
	// must be accepted. A rule that refused it would be as wrong as the one that accepted the case
	// above - both measure the wrong thing.
	short := "/run/" + strings.Repeat("s", 55)
	long := short + "/" + strings.Repeat("v", 103-len(short)-1)
	if len(long) != 103 {
		t.Fatalf("fixture path is %d bytes, want 103", len(long))
	}
	if n := unixgram.RequesterNameLength(long); n > unixgram.MaxPath {
		t.Fatalf("fixture leaves %d bytes for the requester, which is more than the kernel carries",
			n)
	}
	if _, err := decode(t, `{"dns":{"verify_socket":"`+long+`"}}`); err != nil {
		t.Fatalf("a %d-byte path whose directory leaves room for the requester's %d-byte address "+
			"was refused: %v", len(long), unixgram.RequesterNameLength(long), err)
	}
	// And the thing the rule is about: that path, plus the requester's derived name, is a name the
	// kernel will carry - proven by binding it. A rule about binding that is not checked against a
	// bind is a guess. The directory is padded to the fixture's own length, so what binds here is
	// the geometry the rule accepted and not a shorter one that happens to fit.
	root, err := os.MkdirTemp("/tmp", "vg")
	if err != nil {
		t.Fatalf("make a directory to bind in: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	bound := root
	if len(root) < len(short) {
		bound = filepath.Join(root, strings.Repeat("p", len(short)-len(root)-1))
		if err := os.Mkdir(bound, 0o755); err != nil {
			t.Fatalf("pad the bind directory to %d bytes: %v", len(short), err)
		}
	}
	if len(bound) != len(short) {
		t.Fatalf("bind directory is %d bytes, want the fixture's %d: the proof has to be at the "+
			"length the rule accepted", len(bound), len(short))
	}
	addr := unixgram.RequesterName(filepath.Join(bound, "v.sock"), 4242, 1)
	if len(addr) > unixgram.MaxPath {
		t.Fatalf("derived address %q is %d bytes, above %d", addr, len(addr), unixgram.MaxPath)
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		t.Fatalf("the address the config accepted does not bind: %v", err)
	}
	_ = conn.Close()
}

// TestQueryLogLimitsAreNotResolverConfig is the schema rule for the query-log queue. The three
// keys sized the management plane's queue but sat in the resolver's schema, so an operator who
// tuned limits.query_log_buffer changed nothing in the data plane. They are gone, and a document
// that still carries one is refused by name rather than silently ignored.
func TestQueryLogLimitsAreNotResolverConfig(t *testing.T) {
	for _, doc := range []string{
		`{"limits":{"query_log_buffer":4096}}`,
		`{"limits":{"query_log_batch":256}}`,
		`{"limits":{"query_log_flush":"100ms"}}`,
	} {
		_, err := decode(t, doc)
		var ve *ValueError
		if !errors.As(err, &ve) {
			t.Fatalf("%s was accepted by the resolver's config: %v", doc, err)
		}
		if !strings.HasPrefix(ve.Field, "limits.") || !strings.Contains(ve.Reason, "unknown field") {
			t.Fatalf("%s gave %q/%q, want limits.* named as an unknown field", doc, ve.Field, ve.Reason)
		}
	}
}

// TestCapabilityGateRejectsTLS is rule 13 / D14: the value parses, the build refuses
// it, and the error is typed rather than "unknown transport".
func TestCapabilityGateRejectsTLS(t *testing.T) {
	_, err := decode(t, `{"upstreams":[{"name":"u","address":"1.1.1.1:853","transport":"tls","pool_size":1,"timeout":"1s","weight":1,"enabled":true}]}`)
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *config.ValueError", err)
	}
	if ve.Field != "upstreams[0].transport" {
		t.Fatalf("field = %q", ve.Field)
	}
	if !strings.Contains(ve.Reason, "not implemented") {
		t.Fatalf("reason = %q, want a capability refusal", ve.Reason)
	}

	if _, err := decode(t, `{"listeners":[{"name":"l","address":":53","protocol":"dot","tls_cert_file":"c","tls_key_file":"k"}]}`); err == nil {
		t.Fatal("dot listener was accepted")
	}
}

// TestValidDocumentLoadsAndAppliesDefaults.
func TestValidDocumentLoadsAndAppliesDefaults(t *testing.T) {
	dir := t.TempDir()
	doc := `{
	  "snapshot": {"dir": "` + dir + `", "poll_interval": "500ms"},
	  "upstreams": [{"name":"u","address":"1.1.1.1:53","transport":"udp","pool_size":4,"timeout":"2s","enabled":true}],
	  "routes": [{"id":"default","upstreams":["u"]}]
	}`
	cfg, err := decode(t, doc)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Snapshot.PollInterval != 500*time.Millisecond {
		t.Fatalf("poll_interval = %v", cfg.Snapshot.PollInterval)
	}
	if cfg.Snapshot.MaxCandidates != 8 || cfg.Cache.MaxEntries != 100000 || cfg.Limits.MaxInflight != 4096 {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if cfg.Upstreams[0].Weight != 1 {
		t.Fatalf("weight default = %d", cfg.Upstreams[0].Weight)
	}
	if cfg.Log.Level != "info" || cfg.Log.Format != "json" {
		t.Fatalf("log defaults = %+v", cfg.Log)
	}
}

// TestRouteKeysMustBeUnique: first-match-wins makes an ambiguous table an error.
func TestRouteKeysMustBeUnique(t *testing.T) {
	_, err := decode(t, `{"upstreams":[`+`{"name":"u","address":"1.1.1.1:53","transport":"udp","pool_size":4,"timeout":"2s","enabled":true}`+`],"routes":[{"id":"a","zones":["x.test"],"upstreams":["u"]},{"id":"b","zones":["x.test"],"upstreams":["u"]}]}`)
	if err == nil || !strings.Contains(err.Error(), "first-match-wins") {
		t.Fatalf("error = %v, want a duplicate-key rejection", err)
	}
}

// TestNestedClientPrefixesAreLegal is D42: a host inside a network held by another
// binding is ordinary (staff /8 plus one guest machine), so nesting is accepted and the
// most specific prefix wins at query time.
func TestNestedClientPrefixesAreLegal(t *testing.T) {
	cfg, err := decode(t, `{"clients":[
	  {"id":"a","tag":"staff","prefixes":["10.0.0.0/8"]},
	  {"id":"b","tag":"guest","prefixes":["10.1.2.3"]}
	]}`)
	if err != nil {
		t.Fatalf("nested prefixes refused: %v", err)
	}
	if len(cfg.Clients) != 2 {
		t.Fatalf("bindings = %d, want 2", len(cfg.Clients))
	}
}

// TestCacheBoundsAndShutdownBudget cover rules 11 and 12.
func TestCacheBoundsAndShutdownBudget(t *testing.T) {
	if _, err := decode(t, `{"cache":{"min_ttl":"1h","max_ttl":"5m"}}`); err == nil {
		t.Fatal("max_ttl < min_ttl was accepted")
	}
	if _, err := decode(t, `{"limits":{"drain_timeout":"5m"}}`); err == nil ||
		!strings.Contains(err.Error(), "TimeoutStopSec") {
		t.Fatalf("error = %v, want a shutdown-budget rejection", err)
	}
}

// TestSnapshotDirIsValidatedPurelyAndCheckedOnTheHost is D17(a)/D17(b): Validate is
// pure (a default config validates on any host), and CheckEnvironment names what the
// host cannot satisfy.
func TestSnapshotDirMustExist(t *testing.T) {
	// Validate must not touch the filesystem: a missing directory is fine here.
	cfg, err := decode(t, `{"snapshot":{"dir":"/nonexistent/aegis"}}`)
	if err != nil {
		t.Fatalf("Validate rejected a merely-absent directory: %v", err)
	}
	var ve *ValueError
	if err := cfg.CheckEnvironment(); !errors.As(err, &ve) || !strings.Contains(ve.Reason, "does not exist") {
		t.Fatalf("CheckEnvironment = %v, want a typed does-not-exist", err)
	}

	// A relative path is a schema error, not an environment one.
	if _, err := decode(t, `{"snapshot":{"dir":"relative/dir"}}`); err == nil ||
		!strings.Contains(err.Error(), "absolute") {
		t.Fatalf("error = %v, want an absolute-path rejection", err)
	}

	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = decode(t, `{"snapshot":{"dir":"`+file+`"}}`)
	if err != nil {
		t.Fatalf("Validate touched the filesystem: %v", err)
	}
	if err := cfg.CheckEnvironment(); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("CheckEnvironment = %v, want a not-a-directory rejection", err)
	}
}

// TestDefaultIsInternallyConsistent except for the snapshot directory, which is the
// caller's to supply: every other default must pass its own rules.
func TestDefaultIsInternallyConsistent(t *testing.T) {
	cfg := Default()
	dir := t.TempDir()
	cfg.Snapshot.Dir = dir
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default() + a real snapshot dir does not validate: %v", err)
	}
	// D17(a) criterion 12(i): the default validates on any host, and the host check is
	// what reports the directory a fresh install is missing.
	bare := Default()
	if err := bare.Validate(); err != nil {
		t.Fatalf("Default().Validate() = %v, want nil on any host", err)
	}
	if err := bare.CheckEnvironment(); err == nil {
		t.Fatal("CheckEnvironment accepted a snapshot dir this host does not have")
	} else if !strings.Contains(err.Error(), "snapshot.dir") {
		t.Fatalf("CheckEnvironment error does not name snapshot.dir: %v", err)
	}
}

// TestEnvOverrideIsApplied is review 018 B1: the file says one thing, the environment
// says another, and the environment wins (service-interfaces.md, "defaults -> file ->
// env overrides -> validation").
func TestEnvOverrideIsApplied(t *testing.T) {
	dir := t.TempDir()
	doc := `{"limits":{"max_inflight":64},"snapshot":{"dir":"` + dir + `"}}`

	cfg, err := decode(t, doc)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Limits.MaxInflight != 64 {
		t.Fatalf("file value = %d, want 64 before any override", cfg.Limits.MaxInflight)
	}

	t.Setenv(EnvName("limits", "max_inflight"), "1234")
	cfg, err = decode(t, doc)
	if err != nil {
		t.Fatalf("decode with override: %v", err)
	}
	if cfg.Limits.MaxInflight != 1234 {
		t.Fatalf("max_inflight = %d, want the 1234 override", cfg.Limits.MaxInflight)
	}

	// Durations, strings and booleans go through the same table.
	t.Setenv(EnvName("snapshot", "poll_interval"), "250ms")
	cfg, err = decode(t, doc)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Snapshot.PollInterval != 250*time.Millisecond {
		t.Fatalf("poll_interval = %v, want 250ms", cfg.Snapshot.PollInterval)
	}
}

// TestEnvOverrideViolatingARuleIsRejected: an override is a value like any other, so a
// rule break fails start-up. Clamping it would make the environment silently unable to
// state an intent.
func TestEnvOverrideViolatingARuleIsRejected(t *testing.T) {
	t.Setenv(EnvName("limits", "max_inflight"), "0")
	_, err := decode(t, `{"snapshot":{"dir":"/tmp"}}`)
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *config.ValueError", err)
	}
	// A parse failure names the variable (what to unset); a rule failure names the
	// config field (what is wrong with it). Both are *ValueError, which is what a
	// transport reads to build a 400.
	if ve.Field != "limits.max_inflight" {
		t.Fatalf("field = %q, want limits.max_inflight", ve.Field)
	}

	t.Setenv(EnvName("limits", "max_inflight"), "not-a-number")
	_, err = decode(t, `{}`)
	if !errors.As(err, &ve) || !strings.Contains(err.Error(), "not an integer") {
		t.Fatalf("error = %v, want a conversion rejection", err)
	}
	if ve.Field != EnvName("limits", "max_inflight") {
		t.Fatalf("field = %q, want the variable name for a parse failure", ve.Field)
	}
}

// TestTokenPepperOverrideIsRefused is D18: a prohibited override is refused, never
// ignored. Silence would protect nothing (the exposure already happened by the time we
// read it) and would hide which secret is actually in force.
func TestTokenPepperOverrideIsRefused(t *testing.T) {
	t.Setenv(EnvName("auth", "token_pepper_file"), "/tmp/leak")
	_, err := decode(t, `{}`)
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *config.ValueError", err)
	}
	if ve.Field != "AEGIS_AUTH_TOKEN_PEPPER_FILE" {
		t.Fatalf("field = %q, want the variable name", ve.Field)
	}
	if !strings.Contains(ve.Reason, "config file") {
		t.Fatalf("reason = %q, want a pointer to the config file", ve.Reason)
	}
	if strings.Contains(ve.Error(), "/tmp/leak") {
		t.Fatalf("the refused value was echoed into the error: %q", ve.Error())
	}

	// Even a value identical to the file's is refused: the confusion is the hazard.
	t.Setenv(EnvName("auth", "token_pepper_file"), "")
	if _, err := decode(t, `{}`); err == nil {
		t.Fatal("an empty pepper override was accepted")
	}
}

// TestEnvVariableForUnknownFieldIsRejected is D17(c): iterating the schema would drop
// such a variable silently: an unknown field in the schema that an environment variable sets is
// the fail-silent case this closes. Field is
// the VARIABLE NAME, because the operator's action is to unset it.
func TestEnvVariableForUnknownFieldIsRejected(t *testing.T) {
	t.Setenv("AEGIS_LIMITS_MAX_INFLIGHTS", "10") // plural typo
	_, err := decode(t, `{}`)
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *config.ValueError", err)
	}
	if ve.Field != "AEGIS_LIMITS_MAX_INFLIGHTS" {
		t.Fatalf("field = %q, want the variable name", ve.Field)
	}
	if !strings.Contains(ve.Reason, "no overridable field") {
		t.Fatalf("reason = %q", ve.Reason)
	}
}

// TestUnparseableEnvValueNamesTheVariable: same rule for a bad value.
func TestUnparseableEnvValueNamesTheVariable(t *testing.T) {
	t.Setenv("AEGIS_SNAPSHOT_POLL_INTERVAL", "5 seconds")
	_, err := decode(t, `{}`)
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *config.ValueError", err)
	}
	if ve.Field != "AEGIS_SNAPSHOT_POLL_INTERVAL" {
		t.Fatalf("field = %q, want the variable name", ve.Field)
	}
}

// TestUnreadableFileIsTyped is D17(b)'s last named case: a wrong mount or permission is
// the likeliest first-deploy failure, so it must reach a transport as a ValueError — and
// still answer errors.Is(err, fs.ErrNotExist) for anything that asks.
func TestUnreadableFileIsTyped(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "absent.json"))
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v (%T), want *config.ValueError", err, err)
	}
	if !strings.Contains(ve.Field, "absent.json") {
		t.Fatalf("field = %q, want the path", ve.Field)
	}
	if ve.Value == "" {
		t.Fatal("value is empty; every ValueError carries all three fields")
	}
	if !strings.Contains(ve.Value, "absent.json") {
		t.Fatalf("value = %q, want the quoted path", ve.Value)
	}
	if ve.Reason == "" {
		t.Fatal("reason carries no OS text")
	}
	if strings.Contains(ve.Error(), "  ") {
		t.Fatalf("message has a double space: %q", ve.Error())
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("errors.Is(err, fs.ErrNotExist) = false; the cause was dropped: %v", err)
	}

	// A directory is readable as a path that cannot be read as a file.
	dir := t.TempDir()
	if _, err := Load(dir); err == nil {
		t.Fatal("reading a directory as a config file succeeded")
	} else if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *config.ValueError", err)
	}
}

// TestTypeMismatchReportsTheLiteral: the operator sees what they wrote, not its type.
func TestTypeMismatchReportsTheLiteral(t *testing.T) {
	_, err := decode(t, `{"limits":{"max_inflight":"4096"}}`)
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v", err)
	}
	if ve.Value != `"4096"` {
		t.Fatalf("value = %q, want the literal \"4096\"", ve.Value)
	}
}

// TestCheckEnvironmentNamesTheObservedFault is D19(b): a permission fault must not be
// reported as a missing directory, or an operator creates one that already exists.
func TestCheckEnvironmentNamesTheObservedFault(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores mode bits, so the fault cannot be produced")
	}
	parent := t.TempDir()
	blocked := filepath.Join(parent, "blocked")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blocked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o700) })

	cfg := Default()
	cfg.Snapshot.Dir = filepath.Join(blocked, "snapshots")
	err := cfg.CheckEnvironment()
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *config.ValueError", err)
	}
	if strings.Contains(ve.Reason, "does not exist") {
		t.Fatalf("reason = %q: a permission fault describes a directory that exists", ve.Reason)
	}
	if !strings.Contains(ve.Reason, "permission denied") {
		t.Fatalf("reason = %q, want permission denied", ve.Reason)
	}
}

// TestLongTokensAreCappedExplicitly is D19(a)/N1: a pasted 4 KB key cannot become a
// 4 KB log line, and truncation is stated as a count rather than a bare ellipsis.
func TestLongTokensAreCappedExplicitly(t *testing.T) {
	long := strings.Repeat("k", 4000)
	_, err := decode(t, `{"limits":{"`+long+`":1}}`)
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v", err)
	}
	if len(ve.Value) > 300 || len(ve.Field) > 300 {
		t.Fatalf("token not capped: value %d bytes, field %d bytes", len(ve.Value), len(ve.Field))
	}
	if !regexp.MustCompile(`…\(\d+ bytes\)$`).MatchString(ve.Value) {
		t.Fatalf("value = %q, want an explicit truncation count", ve.Value)
	}
	if strings.HasSuffix(ve.Value, "...") || ve.Value == "..." {
		t.Fatalf("value = %q: a bare ellipsis is not a token", ve.Value)
	}
}

// TestEveryRuleErrorIsCapped is review 023 B1: the cap must not live only in the schema
// walk. A 900-character value reaches a 400 body through every string field.
func TestEveryRuleErrorIsCapped(t *testing.T) {
	long := strings.Repeat("x", 900)

	for _, doc := range []string{
		`{"log":{"level":"` + long + `"}}`,
		`{"api":{"listen":"` + long + `"}}`,
		`{"listeners":[{"name":"l","address":":53","protocol":"` + long + `"}]}`,
	} {
		_, err := decode(t, doc)
		var ve *ValueError
		if !errors.As(err, &ve) {
			t.Fatalf("error = %v, want *config.ValueError", err)
		}
		if len(ve.Value) > 300 || len(ve.Field) > 300 {
			t.Fatalf("uncapped rule error: field %d bytes, value %d bytes", len(ve.Field), len(ve.Value))
		}
		if !strings.Contains(ve.Value, "…(") && !strings.Contains(ve.Field, "…(") {
			t.Fatalf("no truncation marker on a %d-byte token: %q", len(ve.Value), ve.Value)
		}
	}
}

// TestTruncationHappensOnce is review 024 B1 / D22: the marker's one job is to name
// the full length, so the struct and the rendered body must agree byte for byte.
func TestTruncationHappensOnce(t *testing.T) {
	long := strings.Repeat("k", 4000)
	_, err := decode(t, `{"limits":{"`+long+`":1}}`)

	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v", err)
	}
	// Field is the dotted path (7 + 4000 raw bytes); Value is the quoted key (4002).
	if !strings.Contains(ve.Field, "…(4007 bytes)") {
		t.Fatalf("field marker = %q, want the raw length", ve.Field[len(ve.Field)-18:])
	}
	if !strings.Contains(ve.Value, "…(4002 bytes)") {
		t.Fatalf("value marker = %q, want the escaped length", ve.Value[len(ve.Value)-19:])
	}
	// (i) the token rendered in the body IS the token in the struct.
	if !strings.Contains(ve.Error(), ve.Value) {
		t.Fatalf("rendered body does not contain Value verbatim: %q", ve.Error())
	}
}

// TestMultibyteMarkerNamesTheFullEscapedLength pins D21(b)/D22 together: the cut is
// rune-safe AND the marker still reports the untruncated escaped rendering.
func TestMultibyteMarkerNamesTheFullEscapedLength(t *testing.T) {
	long := strings.Repeat("é", 300) // 600 bytes, 602 escaped
	_, err := decode(t, `{"log":{"level":"`+long+`"}}`)

	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v", err)
	}
	if !utf8.ValidString(ve.Value) {
		t.Fatalf("Value is not valid UTF-8")
	}
	if !strings.Contains(ve.Value, "…(602 bytes)") {
		t.Fatalf("marker = %q, want 602", ve.Value[len(ve.Value)-17:])
	}
	if !strings.Contains(ve.Error(), ve.Value) {
		t.Fatalf("body disagrees with the struct: %q", ve.Error())
	}
}

// TestMarkerShapeCannotSpoofTheCap is review 025 N1: Field is built from the raw key, so
// an operator key that merely ENDS in a marker shape must not be treated as truncated.
func TestMarkerShapeCannotSpoofTheCap(t *testing.T) {
	key := strings.Repeat("k", 300) + "…(999 bytes)"
	_, err := decode(t, `{"limits":{"`+key+`":1}}`)

	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v", err)
	}
	if len(ve.Field) > maxToken+40 {
		t.Fatalf("Field escaped the cap via a spoofed marker: %d bytes", len(ve.Field))
	}
	if !strings.Contains(ve.Field, "…(308 bytes)") && !strings.Contains(ve.Field, "…(") {
		t.Fatalf("field was not truncated at all: %q", ve.Field[len(ve.Field)-20:])
	}
	// The spoofed count must not survive as the reported length.
	if strings.Contains(ve.Field, "…(999 bytes)") {
		t.Fatalf("field reports the spoofed length: %q", ve.Field[len(ve.Field)-20:])
	}
}

// TestClientBindingsAreValidated is M1.5 criterion 1's config half: overlapping prefixes,
// duplicate tags and more than 16 distinct tags are refused, each as a *ValueError that
// names the offenders, and policy_sets is no longer part of the surface.
func TestClientBindingsAreValidated(t *testing.T) {
	var ve *ValueError

	// D42: NESTING IS LEGAL. A /24 inside a /16 held by another binding is accepted,
	// because 10.0.0.0/8 staff plus one guest machine is ordinary.
	if _, err := decode(t, `{"clients":[
	  {"id":"a","tag":"staff","prefixes":["10.0.0.0/16"]},
	  {"id":"b","tag":"guest","prefixes":["10.0.1.0/24"]}
	]}`); err != nil {
		t.Fatalf("nested prefixes refused: %v", err)
	}

	// An IDENTICAL prefix in two bindings is refused: no rule can choose between them.
	_, err := decode(t, `{"clients":[
	  {"id":"a","tag":"staff","prefixes":["10.0.0.0/16"]},
	  {"id":"b","tag":"guest","prefixes":["10.0.0.0/16"]}
	]}`)
	if !errors.As(err, &ve) || !strings.Contains(ve.Reason, "identical prefix") {
		t.Fatalf("identical prefix not refused: %v", err)
	}

	// Shared tags are legal: the tag is the identity, the prefixes are its networks.
	if _, err := decode(t, `{"clients":[
	  {"id":"a","tag":"vpn","prefixes":["10.0.0.0/16"]},
	  {"id":"b","tag":"vpn","prefixes":["192.168.5.0/24"]}
	]}`); err != nil {
		t.Fatalf("shared tag refused: %v", err)
	}

	// D20(a): the rejected VALUE is the operator's token, not the form the check
	// normalised it to. 10.0.0.1/8 and 10.0.0.0/8 are the same network, so the second
	// binding is what the error names — and it must be quoted as it was written, or
	// the operator searches the file for a string that is not in it.
	_, err = decode(t, `{"clients":[
	  {"id":"a","tag":"staff","prefixes":["10.0.0.0/8"]},
	  {"id":"b","tag":"guest","prefixes":["10.0.0.1/8"]}
	]}`)
	if !errors.As(err, &ve) {
		t.Fatalf("identical network in another notation was not refused: %v", err)
	}
	if ve.Value != `"10.0.0.1/8"` {
		t.Errorf("Value = %s, want the binding's own text", ve.Value)
	}
	if strings.Contains(ve.Error(), "10.0.0.0/8") {
		t.Errorf("error quotes the normalised prefix: %s", ve.Error())
	}
	if ve.Field != "clients[1].prefixes" {
		t.Errorf("Field = %q, want clients[1].prefixes", ve.Field)
	}

	// Seventeen distinct tags exceed the ceiling.
	var sb strings.Builder
	sb.WriteString(`{"clients":[`)
	for i := 0; i < 17; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"id":"c%d","tag":"t%d","prefixes":["10.%d.0.0/16"]}`, i, i, i)
	}
	sb.WriteString(`]}`)
	_, err = decode(t, sb.String())
	if !errors.As(err, &ve) || ve.Field != "clients" || !strings.Contains(ve.Reason, "17") {
		t.Fatalf("17 tags not refused: %v", err)
	}

	// Sixteen is allowed.
	var ok strings.Builder
	ok.WriteString(`{"clients":[`)
	for i := 0; i < 16; i++ {
		if i > 0 {
			ok.WriteString(",")
		}
		fmt.Fprintf(&ok, `{"id":"c%d","tag":"t%d","prefixes":["10.%d.0.0/16"]}`, i, i, i)
	}
	ok.WriteString(`]}`)
	if _, err := decode(t, ok.String()); err != nil {
		t.Fatalf("16 tags refused: %v", err)
	}

	// policy_sets is gone: a file that still sets it is an unknown field.
	_, err = decode(t, `{"clients":[{"id":"a","tag":"lab","prefixes":["10.0.0.0/16"],"policy_sets":["x"]}]}`)
	if !errors.As(err, &ve) || !strings.Contains(ve.Reason, "unknown field") {
		t.Fatalf("policy_sets still accepted: %v", err)
	}
}

// TestRouteClientScopeIsValidated is M1.5 criterion 3's config half: a route may carry
// client tags, a tag no binding produces is refused by name (the same rule a scoped rule
// gets at compile), and the route identity used for the ambiguity check is
// (clients, zones, qtypes) — not zones and qtypes alone, or two tags could not be routed
// to different upstreams for one name.
func TestRouteClientScopeIsValidated(t *testing.T) {
	var ve *ValueError
	const upstreams = `"upstreams":[{"name":"u","address":"127.0.0.1:53","transport":"udp","pool_size":1,"timeout":"2s","enabled":true}]`
	const clients = `"clients":[{"id":"a","tag":"staff","prefixes":["127.0.0.2"]},{"id":"b","tag":"guest","prefixes":["127.0.0.3"]}]`

	// A tag no binding produces is refused, naming it.
	_, err := decode(t, `{`+upstreams+`,`+clients+`,
	  "routes":[{"id":"r","clients":["gests"],"upstreams":["u"]}]}`)
	if !errors.As(err, &ve) {
		t.Fatalf("route naming an unproduced tag not refused: %v", err)
	}
	if ve.Field != "routes[0].clients" || !strings.Contains(ve.Value, "gests") {
		t.Fatalf("error = %s %s, want routes[0].clients naming gests", ve.Field, ve.Value)
	}

	// An empty tag is not an identity and is refused.
	_, err = decode(t, `{`+upstreams+`,`+clients+`,
	  "routes":[{"id":"r","clients":[""],"upstreams":["u"]}]}`)
	if !errors.As(err, &ve) || ve.Field != "routes[0].clients" {
		t.Fatalf("empty route tag not refused: %v", err)
	}

	// Two tags routed to different upstreams for the same name is the point of the
	// feature, so it must be accepted.
	if _, err := decode(t, `{`+upstreams+`,`+clients+`,
	  "routes":[
	    {"id":"staff","clients":["staff"],"zones":["corp.test"],"upstreams":["u"]},
	    {"id":"guest","clients":["guest"],"zones":["corp.test"],"upstreams":["u"]},
	    {"id":"default","zones":["corp.test"],"upstreams":["u"]}]}`); err != nil {
		t.Fatalf("per-tag routes for one zone refused: %v", err)
	}

	// The same scope twice is ambiguous: first-match-wins could not choose.
	_, err = decode(t, `{`+upstreams+`,`+clients+`,
	  "routes":[
	    {"id":"one","clients":["staff"],"zones":["corp.test"],"upstreams":["u"]},
	    {"id":"two","clients":["staff"],"zones":["corp.test"],"upstreams":["u"]}]}`)
	if !errors.As(err, &ve) || !strings.Contains(ve.Reason, "(clients, zones, qtypes)") {
		t.Fatalf("duplicate route scope not refused: %v", err)
	}

	// The scope is a set: the same tags in another order are the same route.
	_, err = decode(t, `{`+upstreams+`,`+clients+`,
	  "routes":[
	    {"id":"one","clients":["staff","guest"],"zones":["corp.test"],"upstreams":["u"]},
	    {"id":"two","clients":["guest","staff"],"zones":["corp.test"],"upstreams":["u"]}]}`)
	if !errors.As(err, &ve) {
		t.Fatalf("reordered clients[] not treated as the same scope: %v", err)
	}
}
