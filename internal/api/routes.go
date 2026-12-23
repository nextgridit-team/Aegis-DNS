package api

import (
	"net/http"
	"strings"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// route is one declared endpoint. It is data, not a registration side effect: the scope
// matrix test, the OpenAPI contract test and the capability manifest all read this table,
// so a handler cannot exist without appearing in the documented surface and vice versa.
type route struct {
	Method  string
	Pattern string // ServeMux pattern below /api/v1/, e.g. "/feeds/{id}"
	Scope   app.Scope
	// ScopeByShape names the scope each body shape needs when they differ from Scope. It is
	// used by the one route whose rule is shape-dependent: a permanent policy needs admin, a
	// temporary one (ttl + incident_id) needs respond. Scope stays the stricter value so a
	// reader that only looks at it is never told a credential is enough when it is not; this
	// field tells the whole rule rather than hiding the weaker path.
	ScopeByShape []scopeCase
	// Public routes are reachable without a credential: the liveness/readiness probes, the
	// capability manifest an agent plans against before it has a token, and the one-time
	// bootstrap issue. They still authenticate a credential when one is sent.
	Public bool
	// Destructive marks a route whose call changes persistent state (M3.5 criterion 3). It
	// is declared per route, not inferred from the method: POST /policies/preview is a
	// mutation-shaped read and must not be presented to an agent as destructive.
	Destructive bool
	// Idempotent marks a mutation that honours an Idempotency-Key header: a retry with the
	// same key returns the first result instead of performing the operation twice.
	Idempotent bool
	Summary    string
	Handler    http.HandlerFunc
}

// scopeCase is one body shape and the scope that shape requires.
type scopeCase struct {
	When  string
	Scope app.Scope
}

// ContractVersion is the baseline of the contract document that this surface implements. The
// capability manifest reports it and the OpenAPI contract test asserts the document carries
// the same value, so a stale spec fails the gate instead of misleading an agent.
const ContractVersion = "1.0.92"

// routes is the surface every face calls. M4 adds no route here: it maps these service
// methods onto MCP tools, and the capability manifest lists both sides.
func routes(s *Server) []route {
	return []route{
		// Health. Liveness and readiness are different questions (D68(d)).
		{Method: "GET", Pattern: "/healthz", Public: true,
			Summary: "Liveness: the process is serving", Handler: s.handleHealthz},
		{Method: "GET", Pattern: "/readyz", Public: true,
			Summary: "Readiness: store migrated, token issuable, generation loadable", Handler: s.handleReadyz},
		{Method: "GET", Pattern: "/api/v1/health/live", Public: true,
			Summary: "Alias of /healthz", Handler: s.handleHealthz},
		{Method: "GET", Pattern: "/api/v1/health/ready", Public: true,
			Summary: "Alias of /readyz", Handler: s.handleReadyz},

		// The machine-readable surface (M3.5 criterion 3). Public: an agent that has never
		// seen this deployment needs it before it can hold a token.
		{Method: "GET", Pattern: "/api/v1/capabilities", Public: true,
			Summary: "Capability manifest: routes, scopes, destructive flags and contract version", Handler: s.handleCapabilities},

		// Credentials.
		{Method: "POST", Pattern: "/api/v1/auth/tokens", Scope: app.ScopeAdmin, Public: true, Destructive: true,
			Summary: "Issue a token; the only unauthenticated path, and only while no token exists", Handler: s.handleIssueToken},
		{Method: "GET", Pattern: "/api/v1/auth/tokens", Scope: app.ScopeAdmin,
			Summary: "List token metadata", Handler: s.handleListTokens},
		{Method: "DELETE", Pattern: "/api/v1/auth/tokens/{id}", Scope: app.ScopeAdmin, Destructive: true,
			Summary: "Revoke a token", Handler: s.handleRevokeToken},

		// Feeds.
		{Method: "GET", Pattern: "/api/v1/feeds", Scope: app.ScopeRead,
			Summary: "List registered feeds with freshness", Handler: s.handleListFeeds},
		{Method: "POST", Pattern: "/api/v1/feeds", Scope: app.ScopeAdmin, Destructive: true, Idempotent: true,
			Summary: "Register a feed", Handler: s.handleCreateFeed},
		{Method: "POST", Pattern: "/api/v1/feeds/sync", Scope: app.ScopeAdmin, Destructive: true, Idempotent: true,
			Summary: "Sync every enabled feed", Handler: s.handleSyncAll},
		{Method: "GET", Pattern: "/api/v1/feeds/{id}", Scope: app.ScopeRead,
			Summary: "Get one feed", Handler: s.handleGetFeed},
		{Method: "DELETE", Pattern: "/api/v1/feeds/{id}", Scope: app.ScopeAdmin, Destructive: true,
			Summary: "Unregister a feed", Handler: s.handleDeleteFeed},
		{Method: "POST", Pattern: "/api/v1/feeds/{id}/sync", Scope: app.ScopeAdmin, Destructive: true, Idempotent: true,
			Summary: "Sync one feed now", Handler: s.handleSyncFeed},

		// Publication.
		{Method: "POST", Pattern: "/api/v1/publish", Scope: app.ScopeAdmin, Destructive: true, Idempotent: true,
			Summary: "Compile stored rules and publish a generation", Handler: s.handlePublish},
		{Method: "GET", Pattern: "/api/v1/publish", Scope: app.ScopeRead,
			Summary: "Report the current generation", Handler: s.handlePublishStatus},
		{Method: "POST", Pattern: "/api/v1/publish/revert", Scope: app.ScopeAdmin, Destructive: true, Idempotent: true,
			Summary: "Restore the compiled set to a prior generation", Handler: s.handleRevertRuleset},

		// Policies.
		{Method: "GET", Pattern: "/api/v1/policies", Scope: app.ScopeRead,
			Summary: "List policies", Handler: s.handleListPolicies},
		{Method: "POST", Pattern: "/api/v1/policies", Scope: app.ScopeAdmin, Idempotent: true,
			ScopeByShape: []scopeCase{
				{When: "permanent policy (no ttl)", Scope: app.ScopeAdmin},
				{When: "temporary policy (ttl with incident_id)", Scope: app.ScopeRespond},
			},
			Summary: "Create a policy; a ttl makes it temporary (respond), otherwise it is permanent (admin)", Handler: s.handleCreatePolicy},
		{Method: "POST", Pattern: "/api/v1/policies/preview", Scope: app.ScopeRead,
			Summary: "Preview a candidate policy's impact, without side effects", Handler: s.handlePreviewPolicy},
		{Method: "GET", Pattern: "/api/v1/policies/{id}", Scope: app.ScopeRead,
			Summary: "Get one policy", Handler: s.handleGetPolicy},
		{Method: "PUT", Pattern: "/api/v1/policies/{id}", Scope: app.ScopeAdmin, Destructive: true,
			Summary: "Replace a policy, producing a new version", Handler: s.handleUpdatePolicy},
		{Method: "DELETE", Pattern: "/api/v1/policies/{id}", Scope: app.ScopeAdmin, Destructive: true,
			Summary: "Revoke a policy", Handler: s.handleDeletePolicy},
		{Method: "POST", Pattern: "/api/v1/policies/{id}/revert", Scope: app.ScopeAdmin, Destructive: true, Idempotent: true,
			Summary: "Restore a prior policy version as a new version", Handler: s.handleRevertPolicy},
		// TestPolicy is [observe] [scope: read] by declaration: it probes the live rule table
		// and returns what it observed. Destructive is false: a probe writes no policy
		// content, and a failed observation is reported without changing stored enforcement.
		{Method: "POST", Pattern: "/api/v1/policies/{id}/test", Scope: app.ScopeRead,
			Summary: "Probe the live rule table for this policy and report the observed answer", Handler: s.handleTestPolicy},

		// Approvals: the human gate for wider changes (M5). List is read; deciding is admin.
		{Method: "GET", Pattern: "/api/v1/approvals", Scope: app.ScopeRead,
			Summary: "List pending and decided approvals", Handler: s.handleListApprovals},
		{Method: "POST", Pattern: "/api/v1/approvals/{id}/decide", Scope: app.ScopeAdmin, Destructive: true,
			Summary: "Approve or reject a pending policy change", Handler: s.handleDecideApproval},

		// Query log.
		{Method: "GET", Pattern: "/api/v1/queries", Scope: app.ScopeRead,
			Summary: "List recorded queries", Handler: s.handleListQueries},
		{Method: "GET", Pattern: "/api/v1/queries/{id}", Scope: app.ScopeRead,
			Summary: "Get one recorded query", Handler: s.handleGetQuery},

		// Findings: the detection pass's record of the query log. Reads are read scope like
		// the log's. The status change is the first route whose static scope is respond —
		// acknowledging or closing a finding is incident response on evidence, weaker than
		// the temporary blocking a respond credential can already do.
		{Method: "GET", Pattern: "/api/v1/findings", Scope: app.ScopeRead,
			Summary: "Page findings newest behaviour first", Handler: s.handleListFindings},
		{Method: "GET", Pattern: "/api/v1/findings/{id}", Scope: app.ScopeRead,
			Summary: "Get one finding", Handler: s.handleGetFinding},
		{Method: "POST", Pattern: "/api/v1/findings/{id}/status", Scope: app.ScopeRespond,
			Destructive: true, Idempotent: true,
			Summary: "Acknowledge or close a finding", Handler: s.handleSetFindingStatus},
		// Setting a mark is admin because it hides behaviour for weeks. Removing one only
		// brings behaviour back into view, so respond is enough.
		{Method: "POST", Pattern: "/api/v1/findings/{id}/expected", Scope: app.ScopeAdmin,
			Destructive: true, Idempotent: true,
			Summary: "Mark a finding as expected, so its repeats open no new finding", Handler: s.handleMarkFindingExpected},
		{Method: "GET", Pattern: "/api/v1/expected-findings", Scope: app.ScopeRead,
			Summary: "Page the marks on expected findings, newest first", Handler: s.handleListExpectedFindings},
		{Method: "DELETE", Pattern: "/api/v1/expected-findings/{id}", Scope: app.ScopeRespond, Destructive: true,
			Summary: "Remove a mark on an expected finding", Handler: s.handleRemoveExpectedFinding},

		// Audit.
		{Method: "GET", Pattern: "/api/v1/audit", Scope: app.ScopeRead,
			Summary: "List audit entries", Handler: s.handleListAudit},
		{Method: "GET", Pattern: "/api/v1/audit/verify", Scope: app.ScopeRead,
			Summary: "Verify audit hash-chain continuity", Handler: s.handleVerifyChain},
		{Method: "GET", Pattern: "/api/v1/audit/{id}", Scope: app.ScopeRead,
			Summary: "Get one audit entry", Handler: s.handleGetAudit},

		// Composite status for an agent that wants one read.
		{Method: "GET", Pattern: "/api/v1/status", Scope: app.ScopeRead,
			Summary: "Engine, generation and feed staleness in one payload", Handler: s.handleStatus},
		// Stats is the aggregate a dashboard or an agent summary reads (contract 1.0.63):
		// one window, stated in the answer, with the blocked names that carry it.
		{Method: "GET", Pattern: "/api/v1/stats", Scope: app.ScopeRead,
			Summary: "Aggregate query traffic over a window: totals, blocked, top blocked names, dropped", Handler: s.handleStats},
		// Domain clients answers the incident question Stats cannot (contract 1.0.76):
		// not "how much" but "who" — the clients that contacted one domain, and how much
		// of their traffic to it was allowed versus blocked.
		{Method: "GET", Pattern: "/api/v1/domains/{domain}/clients", Scope: app.ScopeRead,
			Summary: "List the clients that contacted a domain in a window, newest activity first", Handler: s.handleDomainClients},

		// Events. The stream is a read: the backlog is app.Events.ListEvents and the live
		// tail is app.Events.Subscribe, both scope-checked in the service layer (D70).
		{Method: "GET", Pattern: "/api/v1/events", Scope: app.ScopeRead,
			Summary: "Stream events (SSE); resume with Last-Event-ID or ?since", Handler: s.handleEvents},

		// Webhooks. The whole surface is admin: an endpoint URL names infrastructure,
		// and the delivery records carry payloads this deployment chose to emit. Create is
		// not marked idempotent — the response body is the one place the signing secret
		// crosses the wire, and the replay cache must not become a second one.
		{Method: "GET", Pattern: "/api/v1/webhooks", Scope: app.ScopeAdmin,
			Summary: "List event-delivery subscriptions", Handler: s.handleListWebhooks},
		{Method: "POST", Pattern: "/api/v1/webhooks", Scope: app.ScopeAdmin, Destructive: true,
			Summary: "Register an event-delivery subscription; the response carries the signing secret exactly once", Handler: s.handleCreateWebhook},
		{Method: "GET", Pattern: "/api/v1/webhooks/{id}", Scope: app.ScopeAdmin,
			Summary: "Read one subscription", Handler: s.handleGetWebhook},
		{Method: "DELETE", Pattern: "/api/v1/webhooks/{id}", Scope: app.ScopeAdmin, Destructive: true,
			Summary: "Delete a subscription and its deliveries", Handler: s.handleDeleteWebhook},
		{Method: "GET", Pattern: "/api/v1/webhooks/{id}/deliveries", Scope: app.ScopeAdmin,
			Summary: "List a subscription's delivery attempts, optionally filtered by state", Handler: s.handleListWebhookDeliveries},

		// Evidence. The intake is the only route whose scope sits outside the authority
		// ladder: it implies nothing - not even read - because a submitter of events must
		// be able to feed without learning what anyone queried. Admin implies it, because
		// admin is every mutating surface; a feeder credential holds evidence alone.
		// Destructive because a stored record is persistent state, even though nothing of
		// this product's own is changed; not idempotent, because the intake key - not a
		// header - is what makes a resend safe, and the verdict it earns is "duplicate",
		// not a replay of the first response.
		{Method: "POST", Pattern: "/api/v1/evidence", Scope: app.ScopeEvidence, Destructive: true,
			Summary: "Submit a batch of external records; one verdict per record in one response", Handler: s.handleSubmitEvidence},
	}
}

// pathMatch groups the methods declared for one path template.
type pathMatch struct {
	pattern string
	routes  []route
}

func (m *pathMatch) allows(method string) bool {
	for _, r := range m.routes {
		if r.Method == method {
			return true
		}
	}
	return false
}

func (m *pathMatch) methods() []string {
	out := make([]string, 0, len(m.routes))
	for _, r := range m.routes {
		out = append(out, r.Method)
	}
	return out
}

// match finds the declared path template for a request path, preferring an exact literal
// segment over a wildcard so /api/v1/audit/verify is not read as audit/{id}.
func (s *Server) match(path string) *pathMatch {
	segs := splitPath(path)
	bestPattern := ""
	bestScore := -1
	for _, r := range s.table {
		psegs := splitPath(r.Pattern)
		if !matchSegments(psegs, segs) {
			continue
		}
		if score := literalScore(psegs); score > bestScore {
			bestPattern, bestScore = r.Pattern, score
		}
	}
	if bestPattern == "" {
		return nil
	}
	m := &pathMatch{pattern: bestPattern}
	for _, r := range s.table {
		if r.Pattern == bestPattern {
			m.routes = append(m.routes, r)
		}
	}
	return m
}

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func matchSegments(pattern, path []string) bool {
	if len(pattern) != len(path) {
		return false
	}
	for i, p := range pattern {
		if strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}") {
			if path[i] == "" {
				return false
			}
			continue
		}
		if p != path[i] {
			return false
		}
	}
	return true
}

func literalScore(pattern []string) int {
	n := 0
	for _, p := range pattern {
		if !strings.HasPrefix(p, "{") {
			n++
		}
	}
	return n
}

// RouteInfo is the public view of one declared endpoint, for the OpenAPI contract test,
// the scope matrix and the capability manifest. It carries no handler: a test that needs
// to call a route does so over HTTP, the same as an agent.
type RouteInfo struct {
	Method      string
	Pattern     string
	Scope       string
	Public      bool
	Destructive bool
	Idempotent  bool
	Summary     string
}

// Routes returns the declared surface.
func (s *Server) Routes() []RouteInfo {
	out := make([]RouteInfo, 0, len(s.table))
	for _, r := range s.table {
		out = append(out, RouteInfo{Method: r.Method, Pattern: r.Pattern,
			Scope: string(r.Scope), Public: r.Public, Destructive: r.Destructive,
			Idempotent: r.Idempotent, Summary: r.Summary})
	}
	return out
}
