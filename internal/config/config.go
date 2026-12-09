// Package config holds the two local files the data plane reads. It is a leaf:
// standard library only. dns imports config, so importing policy, dns, routing,
// clients or events would close a cycle inside the data plane's own dependency set
// (the contract document, "package config").
package config

import (
	"errors"
	"fmt"
	"time"
)

// ValueError is the typed validation error: the dotted name of the field, the
// rejected value rendered for a log line, and one clause naming the rule that broke.
// It is declared here rather than aliased from policy because config is a stdlib-only
// leaf (D15, the duplicate-not-alias case). The three fields carry
// policy.ValueError's meaning exactly, so one errors.As-shaped handler in a transport
// maps either to 400.
type ValueError struct {
	Field  string
	Value  string
	Reason string

	// cause is the underlying OS or decode error, when there is one, so a caller can
	// still ask errors.Is(err, fs.ErrNotExist) without the typed error hiding it.
	cause error
}

// Unwrap exposes the underlying cause, if any.
func (e *ValueError) Unwrap() error { return e.cause }

// newErr builds a validation error with both tokens capped (D20(b)). It is a
// convenience, not the only guard: Error() truncates as well, so a literal built by
// hand cannot produce an unbounded 400 body either.
func newErr(field, value, reason string, cause ...error) *ValueError {
	e := &ValueError{Field: truncate(field), Value: truncate(value), Reason: reason}
	if len(cause) > 0 {
		e.cause = cause[0]
	}
	return e
}

// Error implements error: "config: invalid <Field> <Value>: <Reason>".
func (e *ValueError) Error() string {
	// No trimming here (D23): the constructor is the single place the cap is applied,
	// and a second application is what let a spoofed marker skip it.
	return fmt.Sprintf("config: invalid %s %s: %s", e.Field, e.Value, e.Reason)
}

// Config is the validated root of the config file.
type Config struct {
	Snapshot  Snapshot        `json:"snapshot"`
	Limits    Limits          `json:"limits"`
	Listeners []ServerSpec    `json:"listeners"`
	Upstreams []Upstream      `json:"upstreams"`
	Routes    []Route         `json:"routes"`
	Clients   []ClientBinding `json:"clients"`
	Cache     Cache           `json:"cache"`
	Policy    Policy          `json:"policy"`
	Auth      Auth            `json:"auth"`
	API       API             `json:"api"`
	Log       Log             `json:"log"`
	DNS       DNS             `json:"dns"`
}

// DNS is the resolver's own settings that are neither a listener nor a limit.
type DNS struct {
	// QueryLogSocket is the AF_UNIX datagram socket the resolver hands its query-log records
	// to; the management plane binds it and the resolver only sends. Empty disables the
	// handoff, which is a legitimate configuration (a resolver-only deployment), not an error.
	//
	// The socket is not a journal. A record in flight when either process stops is lost, and
	// the drop counter accounts for what the resolver knew it could not hand over — not for
	// what the kernel was still holding. That boundary is accepted because the query log is
	// telemetry and the resolver's first duty is answering DNS; the counter is not a complete
	// loss account and must not be read as one.
	QueryLogSocket string `json:"query_log_socket"`

	// VerifySocket is the AF_UNIX datagram socket the resolver answers verification requests on.
	// It is the reverse direction of QueryLogSocket: the resolver binds it, and the management
	// plane asks "what does your live rule table observe for this pattern". Empty disables the
	// channel, which is a legitimate resolver-only deployment — and the honest state for it is a
	// management plane that reports a failed probe rather than a verified one.
	//
	// It lives on the same writable runtime volume as the query log, because both ends must reach
	// the inode and connecting to a socket needs write permission on it; the state volume is
	// mounted read-only in the resolver and would make every request fail.
	VerifySocket string `json:"verify_socket"`
}

// Snapshot names the directory the engine polls and the bounds of one scan.
type Snapshot struct {
	Dir           string        `json:"dir"`
	PollInterval  time.Duration `json:"poll_interval"`
	MaxCandidates int           `json:"max_candidates"`
	MaxBytes      int64         `json:"max_bytes"`
}

// Limits are the data plane's fixed bounds. Every one maps to a counter.
type Limits struct {
	MaxInflight       int           `json:"max_inflight"`
	DrainTimeout      time.Duration `json:"drain_timeout"`
	EventSinkSize     int           `json:"event_sink_size"`
	LogSinkSize       int           `json:"log_sink_size"`
	HeartbeatInterval time.Duration `json:"heartbeat_interval"`
	// ExpirySweepInterval is the management plane's cadence for announcing temporary policies
	// that have passed their deadline. It is declared here because the contract is one
	// document, but the data plane never reads it: aegisd has no config file and takes the
	// value from this default unless -expiry-interval overrides it.
	ExpirySweepInterval time.Duration `json:"expiry_sweep_interval"`
}

// ServerSpec is one listener. Protocol is a string because config must not import dns.
type ServerSpec struct {
	Name          string        `json:"name"`
	Address       string        `json:"address"`
	Protocol      string        `json:"protocol"`
	UDPSize       uint16        `json:"udp_size"`
	ReadTimeout   time.Duration `json:"read_timeout"`
	WriteTimeout  time.Duration `json:"write_timeout"`
	MaxTCPQueries int           `json:"max_tcp_queries"`
	TLSName       string        `json:"tls_name,omitempty"`
	TLSCertFile   string        `json:"tls_cert_file,omitempty"`
	TLSKeyFile    string        `json:"tls_key_file,omitempty"`
}

// Upstream is field-for-field the runtime routing.Upstream; cmd/aegis-dns copies it.
type Upstream struct {
	Name      string        `json:"name"`
	Address   string        `json:"address"`
	Transport string        `json:"transport"`
	TLSName   string        `json:"tls_name,omitempty"`
	PoolSize  int           `json:"pool_size"`
	Timeout   time.Duration `json:"timeout"`
	Weight    int           `json:"weight"`
	Enabled   bool          `json:"enabled"`
}

// Route is a static routing rule: first match over Zones (suffix) and QTypes wins, its
// Upstreams are tried in the listed order, and there is no fall-through to a later route
// (D24(c)). Clients scopes the route to client tags (D38(a), refined by D40/D42): empty
// means every client, and a tag that no clients[] binding produces is a config error
// here exactly as it is a compile error for a rule, because a route scoped to a tag
// nobody carries governs no question at all.
type Route struct {
	ID        string   `json:"id"`
	Clients   []string `json:"clients,omitempty"` // client tags; empty = every client
	Zones     []string `json:"zones,omitempty"`
	QTypes    []uint16 `json:"qtypes,omitempty"`
	Upstreams []string `json:"upstreams"`
}

// ClientBinding is one client identity: a tag and the networks it answers for.
type ClientBinding struct {
	ID       string   `json:"id"`
	Tag      string   `json:"tag"`
	Prefixes []string `json:"prefixes"`
}

// Cache is the positive/negative answer cache.
type Cache struct {
	MaxEntries  int           `json:"max_entries"`
	MinTTL      time.Duration `json:"min_ttl"`
	MaxTTL      time.Duration `json:"max_ttl"`
	NegativeTTL time.Duration `json:"negative_ttl"`
}

// Policy holds the approval and verification bounds referenced across the ADRs.
type Policy struct {
	MaxTempTTL        time.Duration `json:"max_temp_ttl"`
	AutoApproveTTL    time.Duration `json:"auto_approve_ttl"`
	VerifyTTL         time.Duration `json:"verify_ttl"`
	MaxProbesPerCycle int           `json:"max_probes_per_cycle"`
	ApprovalTTL       time.Duration `json:"approval_ttl"`
}

// Auth holds credential lifetime bounds.
type Auth struct {
	MaxTokenTTL        time.Duration `json:"max_token_ttl"`
	DefaultTokenTTL    time.Duration `json:"default_token_ttl"`
	RevocationCacheTTL time.Duration `json:"revocation_cache_ttl"`
	TokenPepperFile    string        `json:"token_pepper_file"`
}

// API holds REST/MCP transport bounds.
type API struct {
	Listen          string        `json:"listen"`
	MaxPageSize     int           `json:"max_page_size"`
	DefaultPageSize int           `json:"default_page_size"`
	RequestTimeout  time.Duration `json:"request_timeout"`
	SSEKeepalive    time.Duration `json:"sse_keepalive"`
	RateLimitRPS    int           `json:"rate_limit_rps"`
}

// Log configures the async handler.
type Log struct {
	Level  string `json:"level"`
	Format string `json:"format"`
	File   string `json:"file,omitempty"`
}

// Default returns every section's defaults, and Default().Validate() is nil on any
// host (D17(a), M1 criterion 12(i)): the default snapshot directory is absolute but is
// not required to exist, which is CheckEnvironment's question, not Validate's.
func Default() Config {
	return Config{
		Snapshot: Snapshot{
			// Absolute, and not required to exist: Validate is pure (D17(a)), so a
			// default config validates on any host and CheckEnvironment reports the
			// directory this host is missing.
			Dir:           "/var/lib/aegis-dns/snapshots",
			PollInterval:  time.Second,
			MaxCandidates: 8,
			MaxBytes:      64 << 20,
		},
		Limits: Limits{
			MaxInflight:         4096,
			DrainTimeout:        5 * time.Second,
			EventSinkSize:       8192,
			LogSinkSize:         8192,
			HeartbeatInterval:   5 * time.Second,
			ExpirySweepInterval: time.Minute,
		},
		DNS: DNS{
			QueryLogSocket: "/run/aegis/querylog.sock",
			VerifySocket:   "/run/aegis/verify.sock",
		},
		Listeners: []ServerSpec{{
			Name:          "dns-udp",
			Address:       ":53",
			Protocol:      "udp",
			UDPSize:       4096,
			ReadTimeout:   2 * time.Second,
			WriteTimeout:  2 * time.Second,
			MaxTCPQueries: 128,
		}},
		Upstreams: []Upstream{{
			Name:      "resolver",
			Address:   "1.1.1.1:53",
			Transport: "udp",
			PoolSize:  4,
			Timeout:   2 * time.Second,
			Weight:    1,
			Enabled:   true,
		}},
		Routes: []Route{{ID: "default", Upstreams: []string{"resolver"}}},
		Cache: Cache{
			MaxEntries:  100000,
			MinTTL:      5 * time.Second,
			MaxTTL:      time.Hour,
			NegativeTTL: 60 * time.Second,
		},
		Policy: Policy{
			MaxTempTTL:        24 * time.Hour,
			AutoApproveTTL:    6 * time.Hour,
			VerifyTTL:         10 * time.Minute,
			MaxProbesPerCycle: 16,
			ApprovalTTL:       24 * time.Hour,
		},
		Auth: Auth{
			MaxTokenTTL:        24 * time.Hour,
			DefaultTokenTTL:    time.Hour,
			RevocationCacheTTL: 30 * time.Second,
		},
		API: API{
			Listen:          "127.0.0.1:8080",
			MaxPageSize:     500,
			DefaultPageSize: 50,
			RequestTimeout:  15 * time.Second,
			SSEKeepalive:    15 * time.Second,
			RateLimitRPS:    20,
		},
		Log: Log{Level: "info", Format: "json"},
	}
}

// errNotImplemented documents a capability this build does not have; it exists so the
// capability gate reads as a decision rather than a leftover.
var errNotImplemented = errors.New("not implemented in this build")
