package mcp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// The containment tools sit in their own file like the findings tools do: the seam is
// the object the tools act on (a finding), and the catalog's order carries the
// grouping. One function per tool, the same shape the neighboring surfaces use.

// containmentTools declares the containment surface: a preview, the create, and the
// both-way link's listing — the same three the REST routes carry, over the same
// service methods.
func containmentTools() []*tool {
	return []*tool{
		containmentProposeTool(),
		containmentCreateTool(),
		containmentListTool(),
	}
}

func containmentProposeTool() *tool {
	return &tool{
		Name:        "findings.propose_containment",
		Title:       "Preview a finding's containment",
		Description: "Derive the containment a create would make for a finding and preview its impact, without writing anything. The default scope is the finding's client; scope \"all\" previews the widened containment instead. The preview reports the client coverage the compiled scope actually governs — the finding's client and its tag-mates — so widening is judged on its own blast radius. The REST route POST /api/v1/findings/{id}/containment/preview takes the same fields.",
		Scope:       app.ScopeRead,
		Service:     "Policies.ProposeContainment",
		Schema: object(map[string]any{
			"id":    str("Finding id from findings.list."),
			"scope": enumOf("Who the containment governs. client is the finding's client (the default); all is every client, an explicit widening.", "client", "all"),
		}, "id"),
		Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
			var in struct {
				ID    string `json:"id"`
				Scope string `json:"scope"`
			}
			if err := args(raw, &in); err != nil {
				return nil, err
			}
			if in.ID == "" {
				return nil, app.Invalid("id", "a finding id is required")
			}
			return s.Policies.ProposeContainment(ctx, in.ID, in.Scope)
		},
	}
}

func containmentCreateTool() *tool {
	return &tool{
		Name:        "findings.contain",
		Title:       "Contain a finding",
		Description: "Create the finding's containment: a temporary policy that blocks the finding's domain and its subdomains for the finding's client, expires on its own, and is linked back to the finding. A ttl and a reason are required, exactly as on the temporary-policy path. The default scope is the finding's client; scope \"all\" widens to every client and must be spelled. Idempotent on the finding: while a containment is active, a repeat returns the policy already holding it with created false, never a second policy. The REST route POST /api/v1/findings/{id}/containment takes the same fields.",
		Scope:       app.ScopeRespond,
		Mutating:    true,
		Service:     "Policies.ContainFinding",
		Schema: object(map[string]any{
			"id":     str("Finding id from findings.list."),
			"ttl":    str("How long the containment lasts, as a Go duration string such as \"30m\" or \"24h\". Clamped to the configured maximum."),
			"reason": str("Why. Required: the audit entry that records the containment must say why."),
			"scope":  enumOf("Who the containment governs. client is the finding's client (the default); all is every client, an explicit widening.", "client", "all"),
		}, "id", "ttl", "reason"),
		Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
			var in struct {
				ID     string `json:"id"`
				TTL    string `json:"ttl"`
				Reason string `json:"reason"`
				Scope  string `json:"scope"`
			}
			if err := args(raw, &in); err != nil {
				return nil, err
			}
			if in.ID == "" {
				return nil, app.Invalid("id", "a finding id is required")
			}
			ttl, err := time.ParseDuration(in.TTL)
			if err != nil {
				return nil, app.Invalid("ttl", "must be a Go duration string such as \"30m\" or \"24h\"")
			}
			return s.Policies.ContainFinding(ctx, in.ID, app.ContainmentCreate{
				TTL: ttl, Reason: in.Reason, Scope: in.Scope,
			})
		},
	}
}

func containmentListTool() *tool {
	return &tool{
		Name:        "findings.containment",
		Title:       "List a finding's containments",
		Description: "Every policy linked to a finding, active or expired or revoked, newest first: the finding's half of the both-way link, answering \"what has been done about this\". A policy created as a containment names the finding back with finding_id. The REST route GET /api/v1/findings/{id}/containment returns the same list.",
		Scope:       app.ScopeRead,
		Service:     "Policies.FindingContainments",
		Schema: object(map[string]any{
			"id": str("Finding id from findings.list."),
		}, "id"),
		Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
			var in struct {
				ID string `json:"id"`
			}
			if err := args(raw, &in); err != nil {
				return nil, err
			}
			if in.ID == "" {
				return nil, app.Invalid("id", "a finding id is required")
			}
			return s.Policies.FindingContainments(ctx, in.ID)
		},
	}
}
