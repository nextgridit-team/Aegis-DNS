package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

// durationKeys is every field whose value must be a quoted Go duration string
// (validation rule 1). The check runs on the raw document before decoding, because
// json.Unmarshal happily reads a bare number into a time.Duration — which is exactly
// the millisecond/second confusion the rule exists to prevent.
var durationKeys = map[string]bool{
	"poll_interval": true, "drain_timeout": true,
	"heartbeat_interval": true, "read_timeout": true, "write_timeout": true,
	"timeout": true, "min_ttl": true, "max_ttl": true, "negative_ttl": true,
	"max_temp_ttl": true, "auto_approve_ttl": true, "verify_ttl": true,
	"approval_ttl": true, "max_token_ttl": true, "default_token_ttl": true,
	"revocation_cache_ttl": true, "request_timeout": true, "sse_keepalive": true,
}

// Load decodes path with DisallowUnknownFields (a typo is a start-up failure, never a
// silently ignored field), applies defaults to zero values, then Validate.
func Load(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		// D17(b): an unreadable file is the likeliest first-deploy failure (wrong
		// mount, wrong perms, a typo in the unit file), so it is typed like every
		// other Load error. The cause is kept so errors.Is(err, fs.ErrNotExist)
		// still answers.
		return Config{}, newErr(path, strconv.Quote(path), err.Error(), err)
	}
	cfg, err := Decode(bytes.NewReader(raw))
	if err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// normaliseDurations walks the decoded document, rejecting a non-string duration and
// replacing a valid one with its nanosecond count. path is the dotted field name.
func normaliseDurations(node any, path string) error {
	switch v := node.(type) {
	case map[string]any:
		for key, child := range v {
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if durationKeys[key] {
				s, ok := child.(string)
				if !ok {
					return newErr(childPath, fmt.Sprintf("%v", child),
						"durations must be quoted Go duration strings, never bare numbers")
				}
				d, err := time.ParseDuration(s)
				if err != nil {
					return newErr(childPath, strconv.Quote(s), "not a Go duration string")
				}
				v[key] = int64(d)
				continue
			}
			if err := normaliseDurations(child, childPath); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range v {
			childPath := path + "[" + strconv.Itoa(i) + "]"
			if err := normaliseDurations(child, childPath); err != nil {
				return err
			}
		}
	}
	return nil
}

// applyZeroDefaults fills sections a file left out. Load cannot simply start from a
// zero Config and overlay, because "absent" and "explicitly zero" are different for
// every field with a non-zero default; the JSON decoder leaves absent fields at their
// pre-decode value, which is why Default() is decoded into.
func applyZeroDefaults(cfg *Config) {
	if cfg.Log.Level == "" {
		cfg.Log.Level = "info"
	}
	if cfg.Log.Format == "" {
		cfg.Log.Format = "json"
	}
	for i := range cfg.Upstreams {
		if cfg.Upstreams[i].Weight == 0 {
			cfg.Upstreams[i].Weight = 1
		}
	}
	for i := range cfg.Listeners {
		if cfg.Listeners[i].UDPSize == 0 {
			cfg.Listeners[i].UDPSize = 4096
		}
	}
}

// Validate is the single gate: it is called by Load, by the SIGHUP reload, and by
// tests. Every error is a *ValueError naming the dotted field.
func (c *Config) Validate() error {
	if err := c.validateSnapshot(); err != nil {
		return err
	}
	if err := c.validateLimits(); err != nil {
		return err
	}
	if err := c.validateListeners(); err != nil {
		return err
	}
	if err := c.validateUpstreams(); err != nil {
		return err
	}
	if err := c.validateRoutes(); err != nil {
		return err
	}
	if err := c.validateClients(); err != nil {
		return err
	}
	if err := c.validatePolicy(); err != nil {
		return err
	}
	if err := c.validateAuth(); err != nil {
		return err
	}
	if err := c.validateAPI(); err != nil {
		return err
	}
	if err := c.validateCache(); err != nil {
		return err
	}
	if err := c.validateLog(); err != nil {
		return err
	}
	if err := c.validateDNS(); err != nil {
		return err
	}
	return c.validateShutdownBudget()
}

// validateDNS checks the socket paths only as far as Validate is allowed to: shape, not
// existence. An empty path is "no handoff" or "no verification channel". A path that cannot fit a
// sockaddr_un would fail every send with EINVAL, so the bound is checked here where the operator can
// still fix it.
//
// The two paths are checked by the same rule because they are the same kind of thing: a datagram
// socket on the runtime volume, in one direction or the other. A path that is legal for one and not
// the other would be an accident of which paragraph was written first.
func (c *Config) validateDNS() error {
	for _, sock := range []struct {
		key  string
		path string
	}{
		{"dns.query_log_socket", c.DNS.QueryLogSocket},
		{"dns.verify_socket", c.DNS.VerifySocket},
	} {
		if sock.path == "" {
			continue
		}
		if !filepath.IsAbs(sock.path) {
			return newErr(sock.key, strconv.Quote(sock.path), "must be an absolute path")
		}
		// 108 bytes including the terminating NUL is the kernel's sockaddr_un.sun_path. The
		// rule lives in internal/unixgram so aegisd's own flag validation asks the same
		// question rather than a copy of it that can drift.
		if err := unixgram.PathFits(sock.path); err != nil {
			return newErr(sock.key, strconv.Quote(sock.path), err.Error())
		}
		// A verification socket is not the only address this configuration causes to be bound:
		// the process that asks binds a derived address beside it, and that address is what
		// actually has to fit. Checking only the configured path accepts a path the asker cannot
		// bind, and the failure then surfaces at start-up as an EINVAL in the other process.
		if sock.key == "dns.verify_socket" {
			if err := unixgram.RequesterFits(sock.path); err != nil {
				return newErr(sock.key, strconv.Quote(sock.path), err.Error())
			}
		}
	}
	if c.DNS.QueryLogSocket != "" && c.DNS.QueryLogSocket == c.DNS.VerifySocket {
		// Two directions on one socket would have the resolver answering its own query-log records.
		return newErr("dns.verify_socket", strconv.Quote(c.DNS.VerifySocket),
			"must differ from dns.query_log_socket: one socket cannot carry both directions")
	}
	return nil
}

func (c *Config) validateSnapshot() error {
	if c.Snapshot.Dir == "" {
		return newErr("snapshot.dir", `""`, "required")
	}
	// D17(a): Validate is pure — no filesystem, no clock, no network. Existence,
	// directory-ness and readability are CheckEnvironment's job, run once at start-up
	// and never on the SIGHUP reload path.
	if !filepath.IsAbs(c.Snapshot.Dir) {
		return newErr("snapshot.dir", strconv.Quote(c.Snapshot.Dir), "must be an absolute path")
	}
	if !within(c.Snapshot.PollInterval, 100*time.Millisecond, time.Minute) {
		return newErr("snapshot.poll_interval", c.Snapshot.PollInterval.String(), "must be in [100ms, 1m]")
	}
	if c.Snapshot.MaxCandidates < 1 {
		return newErr("snapshot.max_candidates", strconv.Itoa(c.Snapshot.MaxCandidates), "must be >= 1")
	}
	if c.Snapshot.MaxBytes < 1 {
		return newErr("snapshot.max_bytes", strconv.FormatInt(c.Snapshot.MaxBytes, 10), "must be >= 1")
	}
	return nil
}

func (c *Config) validateLimits() error {
	if c.Limits.MaxInflight < 1 {
		return newErr("limits.max_inflight", strconv.Itoa(c.Limits.MaxInflight), "must be >= 1")
	}
	if !within(c.Limits.DrainTimeout, time.Second, 5*time.Minute) {
		return newErr("limits.drain_timeout", c.Limits.DrainTimeout.String(), "must be in [1s, 5m]")
	}
	if !within(c.Limits.HeartbeatInterval, time.Second, time.Minute) {
		return newErr("limits.heartbeat_interval", c.Limits.HeartbeatInterval.String(), "must be in [1s, 1m]")
	}
	// A sweep faster than once a second would spend the process's time on a query that changes
	// only when a policy's deadline passes; slower than an hour and a short incident's expiry
	// would be announced long after the thing it describes stopped mattering.
	if !within(c.Limits.ExpirySweepInterval, time.Second, time.Hour) {
		return newErr("limits.expiry_sweep_interval", c.Limits.ExpirySweepInterval.String(), "must be in [1s, 1h]")
	}
	for _, f := range []struct {
		name string
		v    int
	}{
		{"limits.event_sink_size", c.Limits.EventSinkSize},
		{"limits.log_sink_size", c.Limits.LogSinkSize},
	} {
		if f.v < 1 {
			return newErr(f.name, strconv.Itoa(f.v), "must be >= 1")
		}
	}
	return nil
}

func (c *Config) validateListeners() error {
	if len(c.Listeners) == 0 {
		return newErr("listeners", "[]", "at least one listener is required")
	}
	names := make(map[string]bool, len(c.Listeners))
	pairs := make(map[string]bool, len(c.Listeners))
	for i, l := range c.Listeners {
		field := fmt.Sprintf("listeners[%d]", i)
		if l.Name == "" {
			return newErr(field+".name", `""`, "required")
		}
		if names[l.Name] {
			return newErr(field+".name", strconv.Quote(l.Name), "duplicate listener name")
		}
		names[l.Name] = true

		if _, _, err := net.SplitHostPort(l.Address); err != nil {
			return newErr(field+".address", strconv.Quote(l.Address), "must be host:port")
		}
		key := l.Address + "/" + l.Protocol
		if pairs[key] {
			return newErr(field, key, "duplicate (address, protocol) pair")
		}
		pairs[key] = true

		switch l.Protocol {
		case "udp", "tcp":
		case "dot":
			// Rule 13: dot parses but is refused because this build serves udp/tcp only.
			return newErr(field+".protocol", strconv.Quote(l.Protocol), "DoT is declared but not implemented in this build ("+errNotImplemented.Error()+")")
		default:
			return newErr(field+".protocol", strconv.Quote(l.Protocol), "must be one of udp, tcp, dot")
		}

		if l.UDPSize < 512 || l.UDPSize > 4096 {
			return newErr(field+".udp_size", strconv.Itoa(int(l.UDPSize)), "must be in [512, 4096]")
		}
	}
	return nil
}

func (c *Config) validateUpstreams() error {
	if len(c.Upstreams) == 0 {
		return newErr("upstreams", "[]", "at least one upstream is required")
	}
	names := make(map[string]bool, len(c.Upstreams))
	enabled := 0
	for i, u := range c.Upstreams {
		field := fmt.Sprintf("upstreams[%d]", i)
		if u.Name == "" {
			return newErr(field+".name", `""`, "required")
		}
		if names[u.Name] {
			return newErr(field+".name", strconv.Quote(u.Name), "duplicate upstream name")
		}
		names[u.Name] = true

		if _, _, err := net.SplitHostPort(u.Address); err != nil {
			return newErr(field+".address", strconv.Quote(u.Address), "must be host:port")
		}
		switch u.Transport {
		case "udp", "tcp":
		case "tls":
			// Rule 13: parses, refused, because the pool implements udp/tcp only.
			return newErr(field+".transport", strconv.Quote(u.Transport), "TLS upstreams are declared but not implemented in this build ("+errNotImplemented.Error()+")")
		default:
			return newErr(field+".transport", strconv.Quote(u.Transport), "must be one of udp, tcp, tls")
		}
		if u.PoolSize < 1 {
			return newErr(field+".pool_size", strconv.Itoa(u.PoolSize), "must be >= 1")
		}
		if u.Timeout < 100*time.Millisecond || u.Timeout > 10*time.Second {
			return newErr(field+".timeout", u.Timeout.String(), "must be in [100ms, 10s]")
		}
		if u.Weight < 1 {
			return newErr(field+".weight", strconv.Itoa(u.Weight), "must be >= 1")
		}
		if u.Enabled {
			enabled++
		}
	}
	if enabled == 0 {
		return newErr("upstreams", "[]", "at least one upstream must be enabled")
	}
	return nil
}

func (c *Config) validateRoutes() error {
	live := make(map[string]bool, len(c.Upstreams))
	for _, u := range c.Upstreams {
		if u.Enabled {
			live[u.Name] = true
		}
	}
	// A route may only name a tag some binding produces. Same rule as a scoped rule's
	// compile check (D38(c)): a route scoped to a tag nobody carries governs nothing,
	// and it reads exactly like a route that is working.
	tags := make(map[string]bool, len(c.Clients))
	for _, b := range c.Clients {
		if b.Tag != "" {
			tags[b.Tag] = true
		}
	}
	ids := make(map[string]bool, len(c.Routes))
	keys := make(map[string]bool, len(c.Routes))
	for i, r := range c.Routes {
		field := fmt.Sprintf("routes[%d]", i)
		if r.ID == "" {
			return newErr(field+".id", `""`, "required")
		}
		if ids[r.ID] {
			return newErr(field+".id", strconv.Quote(r.ID), "duplicate route id")
		}
		ids[r.ID] = true

		for _, tag := range r.Clients {
			if tag == "" {
				return newErr(field+".clients", `""`, "empty client tag")
			}
			if !tags[tag] {
				return newErr(field+".clients", strconv.Quote(tag),
					"no clients[] binding produces this tag; a route scoped to it would govern no question")
			}
		}

		for _, name := range r.Upstreams {
			if !live[name] {
				return newErr(field+".upstreams", strconv.Quote(name), "names no existing, enabled upstream")
			}
		}
		if len(r.Upstreams) == 0 {
			return newErr(field+".upstreams", "[]", "at least one upstream is required")
		}

		// The identity of a route is (client scope, zones, qtypes): two routes that agree
		// on all three cannot be told apart by selection, so first-match-wins would be a
		// precedence puzzle rather than a table. Sorted so a reordered clients[] list is
		// the same scope.
		scope := append([]string(nil), r.Clients...)
		sort.Strings(scope)
		key := strings.Join(scope, ",") + "|" + strings.Join(r.Zones, ",") + "|" + fmt.Sprint(r.QTypes)
		if keys[key] {
			return newErr(field, strconv.Quote(r.ID), "duplicate (clients, zones, qtypes) key; route selection is first-match-wins")
		}
		keys[key] = true
	}
	return nil
}

// maxClientTags is the ceiling on distinct client tags in one config (M1.5).
const maxClientTags = 16

func (c *Config) validateClients() error {
	ids := make(map[string]bool, len(c.Clients))
	tags := make(map[string]bool, len(c.Clients))
	// The cap counts distinct tags; shared tags are legal, so this is NOT the number of
	// bindings.
	var tagNames []string
	var prefixes []struct {
		p    netip.Prefix
		raw  string // the operator's text, so an error can quote what the file says
		id   string
		base string
	}
	for i, b := range c.Clients {
		field := fmt.Sprintf("clients[%d]", i)
		if b.ID == "" {
			return newErr(field+".id", `""`, "required")
		}
		if ids[b.ID] {
			return newErr(field+".id", strconv.Quote(b.ID), "duplicate client id")
		}
		ids[b.ID] = true
		// A policy's client_ids are stored as one comma-joined string, so a comma inside an
		// id could never be read back: it would split into two ids and refuse a legitimate
		// binding. Restricting the id here makes that unrepresentable at the source instead
		// of a refusal an operator meets when a policy names the id.
		if err := validClientID(b.ID); err != nil {
			return newErr(field+".id", strconv.Quote(b.ID), err.Error())
		}
		if b.Tag == "" {
			return newErr(field+".tag", `""`, "required")
		}
		// Shared tags are legal (two VPN ranges, one policy): the tag is the identity.
		if !tags[b.Tag] {
			tagNames = append(tagNames, b.Tag)
		}
		tags[b.Tag] = true

		for _, raw := range b.Prefixes {
			p, err := parsePrefix(raw)
			if err != nil {
				return newErr(field+".prefixes", strconv.Quote(raw), "not a CIDR prefix or address")
			}
			prefixes = append(prefixes, struct {
				p    netip.Prefix
				raw  string
				id   string
				base string
			}{p, raw, b.ID, field})
		}
	}
	if len(tagNames) > maxClientTags {
		return newErr("clients", strconv.Itoa(len(tagNames)),
			"defines "+strconv.Itoa(len(tagNames))+" distinct tags; the limit is "+strconv.Itoa(maxClientTags))
	}

	for i := 0; i < len(prefixes); i++ {
		for j := i + 1; j < len(prefixes); j++ {
			if prefixes[i].id == prefixes[j].id {
				continue
			}
			// Only an identical prefix in two bindings is refused: it is the one case
			// where no rule can choose. Nesting is legal and the most specific wins.
			// Compared masked, so equality does not depend on parsePrefix masking.
			if prefixes[i].p.Masked() == prefixes[j].p.Masked() {
				// Value is the binding's own text (D20(a)): the operator wrote
				// 10.0.0.1/8, so that is what the message quotes, not the /8 network
				// the comparison happened to use.
				return newErr(prefixes[j].base+".prefixes", strconv.Quote(prefixes[j].raw), "is bound to both "+prefixes[i].id+" and "+prefixes[j].id+"; an identical prefix cannot resolve to two tags")
			}
		}
	}
	return nil
}

// validClientID keeps a binding id to characters a comma-joined policy field can carry back.
// The set is deliberately plain: an id is matched against what an operator typed, not parsed
// as an address or a pattern.
func validClientID(id string) error {
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.', r == ':':
		default:
			return fmt.Errorf("must consist of letters, digits, '-', '_', '.', or ':'; " +
				"a comma cannot appear because a policy's client_ids are stored comma-joined")
		}
	}
	return nil
}

func (c *Config) validatePolicy() error {
	if c.Policy.MaxTempTTL <= 0 || c.Policy.MaxTempTTL > 30*24*time.Hour {
		return newErr("policy.max_temp_ttl", c.Policy.MaxTempTTL.String(), "must be in (0, 30d]")
	}
	if c.Policy.AutoApproveTTL > c.Policy.MaxTempTTL {
		return newErr("policy.auto_approve_ttl", c.Policy.AutoApproveTTL.String(), "must be <= policy.max_temp_ttl")
	}
	if !within(c.Policy.VerifyTTL, time.Minute, time.Hour) {
		return newErr("policy.verify_ttl", c.Policy.VerifyTTL.String(), "must be in [1m, 1h]")
	}
	if c.Policy.MaxProbesPerCycle < 1 {
		return newErr("policy.max_probes_per_cycle", strconv.Itoa(c.Policy.MaxProbesPerCycle), "must be >= 1")
	}
	if c.Policy.ApprovalTTL <= 0 {
		return newErr("policy.approval_ttl", c.Policy.ApprovalTTL.String(), "must be > 0")
	}
	return nil
}

func (c *Config) validateAuth() error {
	if c.Auth.MaxTokenTTL > 30*24*time.Hour {
		return newErr("auth.max_token_ttl", c.Auth.MaxTokenTTL.String(), "must be <= 30d")
	}
	if c.Auth.DefaultTokenTTL > c.Auth.MaxTokenTTL {
		return newErr("auth.default_token_ttl", c.Auth.DefaultTokenTTL.String(), "must be <= auth.max_token_ttl")
	}
	if c.Auth.RevocationCacheTTL > time.Minute {
		return newErr("auth.revocation_cache_ttl", c.Auth.RevocationCacheTTL.String(), "must be <= 60s")
	}
	return nil
}

func (c *Config) validateAPI() error {
	if c.API.MaxPageSize < 1 || c.API.MaxPageSize > 1000 {
		return newErr("api.max_page_size", strconv.Itoa(c.API.MaxPageSize), "must be in [1, 1000]")
	}
	if c.API.DefaultPageSize > c.API.MaxPageSize {
		return newErr("api.default_page_size", strconv.Itoa(c.API.DefaultPageSize), "must be <= api.max_page_size")
	}
	if c.API.Listen != "" {
		if _, _, err := net.SplitHostPort(c.API.Listen); err != nil {
			return newErr("api.listen", strconv.Quote(c.API.Listen), "must be host:port")
		}
	}
	return nil
}

func (c *Config) validateCache() error {
	if c.Cache.MaxTTL < c.Cache.MinTTL {
		return newErr("cache.max_ttl", c.Cache.MaxTTL.String(), "must be >= cache.min_ttl")
	}
	if c.Cache.NegativeTTL <= 0 {
		return newErr("cache.negative_ttl", c.Cache.NegativeTTL.String(), "must be > 0")
	}
	return nil
}

func (c *Config) validateLog() error {
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return newErr("log.level", strconv.Quote(c.Log.Level), "must be one of debug, info, warn, error")
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		return newErr("log.format", strconv.Quote(c.Log.Format), "must be one of json, text")
	}
	return nil
}

// shutdownTotal is the documented drain+flush budget the install guide's
// TimeoutStopSec must exceed (rule 12: 5s + 2s + 1s + 2s).
const shutdownTotal = 10 * time.Second

// validateShutdownBudget reports a raised budget instead of letting systemd SIGKILL
// the process mid-drain.
func (c *Config) validateShutdownBudget() error {
	// The documented total is drain 5s + 2s + 1s + 2s = 10s; the query-log flush is
	// part of the 2s event/flush budget, not an additional term.
	total := c.Limits.DrainTimeout + 2*time.Second + time.Second + 2*time.Second
	if total > shutdownTotal {
		return newErr("limits.drain_timeout", total.String(), "shutdown total must stay under the documented 10s TimeoutStopSec")
	}
	return nil
}

// within reports lo <= v <= hi.
func within(v, lo, hi time.Duration) bool { return v >= lo && v <= hi }

// parsePrefix accepts a CIDR prefix or a bare address.
func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Decode is Load over an io.Reader, for tests and for the management plane.
func Decode(r io.Reader) (Config, error) {
	cfg, err := decodeFile(r)
	if err != nil {
		return Config{}, err
	}
	// Documented order: defaults -> file -> env overrides -> Validate. An override
	// that breaks a rule is rejected by Validate, never clamped or dropped.
	if err := applyEnvOverrides(&cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// decodeFile is the file half of Decode: defaults, the schema walk and the typed decode, with
// no environment consulted and no validation yet — the caller owns the documented order, and
// Validate must run after the overrides it is meant to see. It exists for the process that must derive an
// answer from THIS FILE rather than from this process's overrides — aegisd reads the
// resolver's configuration for its clients[] bindings, and those bindings have no
// SECTION_FIELD environment address at all (env.go), so applying overrides could only fail on
// an unrelated variable that happens to be set here and not there.
func decodeFile(r io.Reader) (Config, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return Config{}, newErr("file", `""`, "cannot be read")
	}
	var tree map[string]any
	if err := json.Unmarshal(raw, &tree); err != nil {
		return Config{}, newErr("document", `""`, "is not valid JSON")
	}
	if err := normaliseDurations(tree, ""); err != nil {
		return Config{}, err
	}
	// D17(b): the schema walk reports an unknown key with its parent path and a type
	// mismatch with the field carrying it, so no caller ever meets an encoding/json
	// sentence it would have to string-match.
	cfg := Default()
	if err := walkValue(reflect.ValueOf(&cfg).Elem(), tree, ""); err != nil {
		return Config{}, err
	}
	normalised, err := json.Marshal(tree)
	if err != nil {
		return Config{}, newErr("document", `""`, "cannot be re-encoded")
	}
	dec := json.NewDecoder(bytes.NewReader(normalised))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, newErr("document", `""`, "cannot be decoded")
	}
	applyZeroDefaults(&cfg)
	return cfg, nil
}
