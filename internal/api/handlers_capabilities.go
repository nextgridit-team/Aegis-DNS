package api

import (
	"net/http"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/toolinfo"
)

// capabilityManifest is the machine-readable description of this server's surface
// (M3.5 criterion 3). It is derived from the route table, never hand-maintained: a route
// that is registered is in the manifest, and one that is not cannot appear here.
type capabilityManifest struct {
	Service         string              `json:"service"`
	ContractVersion string              `json:"contract_version"`
	APIPrefix       string              `json:"api_prefix"`
	Scopes          []string            `json:"scopes"`
	ScopeLattice    map[string][]string `json:"scope_lattice"`
	Routes          []capabilityRoute   `json:"routes"`
	MCPTools        []toolinfo.Tool     `json:"mcp_tools"`
}

// capabilityRoute is one operation an agent can call over REST.
type capabilityRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	// Scope is the declared minimum scope. It is empty for a route that requires none.
	// Public is separate: the bootstrap issue requires admin once a token exists, so
	// flattening it to "public" would misstate the route an agent calls first.
	Scope string `json:"scope"`
	// ScopeByShape is present when the required scope depends on the request body. The Scope
	// field remains the strictest one; this field names every accepted path so a responder is
	// not told it cannot do the temporary create it can.
	ScopeByShape []capabilityScopeCase `json:"scope_by_shape,omitempty"`
	Public       bool                  `json:"public"`
	Destructive  bool                  `json:"destructive"`
	Idempotent   bool                  `json:"idempotent"`
	Summary      string                `json:"summary"`
}

// capabilityScopeCase is one body shape and the scope that shape requires.
type capabilityScopeCase struct {
	When  string `json:"when"`
	Scope string `json:"scope"`
}

// handleCapabilities serves the manifest. It is public: planning a call must not require
// the credential the plan is about.
func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.capabilities())
}

// capabilities builds the manifest from the same table the router uses. Routes are in
// declaration order so two reads of one build are byte-identical.
func (s *Server) capabilities() capabilityManifest {
	routes := make([]capabilityRoute, 0, len(s.table))
	for _, r := range s.table {
		var byShape []capabilityScopeCase
		for _, c := range r.ScopeByShape {
			byShape = append(byShape, capabilityScopeCase{When: c.When, Scope: string(c.Scope)})
		}
		routes = append(routes, capabilityRoute{
			Method: r.Method,
			Path:   r.Pattern,
			// The declared minimum scope, never flattened to "public": the bootstrap
			// issue is reachable without a credential only while none exists, and
			// Appendix R calls that admin-known-or-bootstrap. Public is its own member.
			Scope:        string(r.Scope),
			ScopeByShape: byShape,
			Public:       r.Public,
			Destructive:  r.Destructive,
			Idempotent:   r.Idempotent,
			Summary:      r.Summary,
		})
	}
	return capabilityManifest{
		Service:         "aegisd",
		ContractVersion: ContractVersion,
		APIPrefix:       "/api/v1",
		// The authority ladder is read ⊂ respond ⊂ admin. Evidence is deliberately not
		// a rung on it: a submitter of events must be able to feed without learning what
		// anyone queried, so evidence implies nothing - not even read - and only admin
		// implies it, because admin is every mutating surface. The admin row shows the
		// evidence scope because that is what an admin credential can call; the evidence
		// row shows nothing else because that is the point of the scope.
		Scopes: []string{string(app.ScopeRead), string(app.ScopeRespond), string(app.ScopeAdmin), string(app.ScopeEvidence)},
		ScopeLattice: map[string][]string{
			string(app.ScopeRead):     {string(app.ScopeRead)},
			string(app.ScopeRespond):  {string(app.ScopeRead), string(app.ScopeRespond)},
			string(app.ScopeAdmin):    {string(app.ScopeRead), string(app.ScopeRespond), string(app.ScopeAdmin), string(app.ScopeEvidence)},
			string(app.ScopeEvidence): {string(app.ScopeEvidence)},
		},
		Routes:   routes,
		MCPTools: s.mcpToolCatalog(),
	}
}

// mcpToolCatalog returns the tools the MCP server registers. The composition root supplies
// the function from the MCP catalogue (mcp.ToolInfos), so this endpoint and the protocol
// face read one registry; a nil source is an empty list, never a hand-written one.
func (s *Server) mcpToolCatalog() []toolinfo.Tool {
	if s.MCPTools == nil {
		return []toolinfo.Tool{}
	}
	return s.MCPTools()
}
