// Package mcp is the agent-facing face of the platform: a Model Context Protocol server
// whose tools are one-to-one adapters over app.Services.
//
// The rules this package obeys, and the tests that hold it to them:
//
//   - One tool per agent-callable service method, and no tool without one. tools_test.go
//     reflects over *app.Services and fails when the two sets disagree, so a method added
//     for REST and forgotten here is a red build rather than a gap an agent discovers in
//     production.
//   - No business logic. A handler decodes arguments, calls exactly one service method and
//     encodes the result. Authorization, freshness, dedupe and audit all happen in the
//     service layer (ADR-0003); a tool that decided something itself would be a second
//     implementation of a rule.
//   - Every tool declares a minimum scope, and the declaration is not the enforcement: the
//     service method checks the principal again. The declaration exists so that the
//     catalogue a caller sees is the catalogue it can use, and so that a refusal is a
//     structured error rather than a call that quietly did nothing.
//
// A refused call is an MCP tool error: the result carries isError:true and a structured
// body of {"error":{"code":...}} whose code is the *app.Error code, never a rewrite of it.
// The mapping is in resultForError, and server_test.go pins it.
package mcp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// tool is one MCP tool bound to one service method.
type tool struct {
	// Name is the MCP tool name, dotted so it reads like the operation: "feeds.create".
	Name string
	// Title is the human-facing label a client shows in an approval dialog.
	Title string
	// Description says what the call does and what it changes. It is written for an agent
	// deciding whether to call it, not for a developer reading code.
	Description string
	// Scope is the minimum scope the caller's credential must carry. Empty means the tool
	// has no scope requirement of its own: only auth.issue_token (whose service method
	// decides between the bootstrap path and admin) and the two health reads.
	Scope app.Scope
	// AlternateScope, when set, is a second scope that also reaches this tool. It exists for
	// the one operation whose required scope depends on the body: creating a policy needs
	// admin for a permanent one and respond for a temporary one (ttl + incident_id), and the
	// service layer enforces exactly that. Flattening the tool to admin alone would withhold
	// from a responder an operation it can perform.
	AlternateScope app.Scope
	// Mutating marks a tool that changes state. The service layer writes the audit entry;
	// this flag is what the test uses to prove that, for every one of them, a refused call
	// still lands in the chain.
	Mutating bool
	// Service is the Services method this tool calls, as "Service.Method". The reflection
	// test compares this string against the real method set, so it cannot rot silently.
	Service string
	// Schema is the JSON Schema of the arguments object.
	Schema map[string]any
	// Call invokes the service. Arguments are the raw JSON object; Call decodes them with
	// unknown-field rejection, so a misspelled argument is an error rather than a silently
	// defaulted field.
	Call func(ctx context.Context, s *app.Services, args json.RawMessage) (any, error)
}

// Catalog is every tool, in a stable order: reads first, then mutations, grouped by the
// object they act on. A client that shows tools in order shows them in the order an agent
// would use them.
func Catalog() []*tool {
	return []*tool{
		// --- health ---------------------------------------------------------------
		{
			Name: "health.healthz", Title: "Liveness",
			Description: "Report that the process is serving. It reads nothing, so a failing dependency does not fail this call.",
			Service:     "Health.Healthz",
			Schema:      object(nil),
			Call: func(ctx context.Context, s *app.Services, _ json.RawMessage) (any, error) {
				return s.Health.Healthz(ctx), nil
			},
		},
		{
			Name: "health.readyz", Title: "Readiness",
			Description: "Report whether this process can do its job: the store is migrated, a token can be issued, a generation is loadable. Call this before a workflow that needs more than liveness.",
			Service:     "Health.Readyz",
			Schema:      object(nil),
			Call: func(ctx context.Context, s *app.Services, _ json.RawMessage) (any, error) {
				return s.Health.Readyz(ctx)
			},
		},

		// --- credentials ----------------------------------------------------------
		{
			Name: "auth.issue_token", Title: "Issue a credential",
			Description: "Mint a credential for an agent. With no credential in the system this is the bootstrap call: it is accepted only from loopback and only while the token table is empty. After that it requires admin. A fresh token carries read unless more is requested.",
			Service:     "Auth.IssueToken",
			Schema: object(map[string]any{
				"agent_id":    str("Who the credential is for. Recorded in every audit entry the token makes."),
				"scopes":      enumArray("Scopes to grant. read is always included; respond and admin are not implied."),
				"ttl":         dur("How long the credential lives. Omit for the default; the value is capped by the service."),
				"description": str("Why this credential exists. Shown in token listings."),
				"approval_id": str("Optional approval reference recorded with the issue."),
			}, "agent_id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					AgentID     string   `json:"agent_id"`
					Scopes      []string `json:"scopes"`
					TTL         duration `json:"ttl"`
					Description string   `json:"description"`
					ApprovalID  string   `json:"approval_id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				scopes, err := parseScopes(in.Scopes)
				if err != nil {
					return nil, err
				}
				return s.Auth.IssueToken(ctx, app.TokenRequest{
					AgentID: in.AgentID, Scopes: scopes, TTL: in.TTL.D,
					Description: in.Description, ApprovalID: in.ApprovalID,
				})
			},
		},
		{
			Name: "auth.revoke_token", Title: "Revoke a credential",
			Description: "Invalidate a credential immediately. A token may revoke itself; revoking another requires admin.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Auth.RevokeToken",
			Schema: object(map[string]any{
				"token_id": str("The token id (not the secret) to revoke."),
			}, "token_id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					TokenID string `json:"token_id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.TokenID == "" {
					return nil, app.Invalid("token_id", "a token id is required")
				}
				if err := s.Auth.RevokeToken(ctx, in.TokenID); err != nil {
					return nil, err
				}
				return map[string]any{"token_id": in.TokenID, "revoked": true}, nil
			},
		},
		{
			Name: "auth.list_tokens", Title: "List credentials",
			Description: "Page credential metadata: ids, agents, scopes, expiry and revocation. Secrets are never returned.",
			Scope:       app.ScopeAdmin,
			Service:     "Auth.ListTokens",
			Schema: object(map[string]any{
				"agent_id": str("Keep only credentials issued to this agent."),
				"cursor":   str("Opaque page cursor from a previous call."),
				"limit":    intProp("Page size. The service clamps it."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in app.TokenFilter
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				return s.Auth.ListTokens(ctx, in)
			},
		},

		// --- feeds ----------------------------------------------------------------
		{
			Name: "feeds.list", Title: "List feeds",
			Description: "Page registered feeds with their freshness. Freshness is derived from Aegis's own last successful sync, never from anything the publisher sent.",
			Scope:       app.ScopeRead,
			Service:     "Intelligence.ListFeeds",
			Schema: object(map[string]any{
				"enabled":  boolProp("Keep only enabled (true) or disabled (false) feeds."),
				"category": str("Keep only this category."),
				"cursor":   str("Opaque page cursor from a previous call."),
				"limit":    intProp("Page size. The service clamps it."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in app.FeedFilter
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				return s.Intelligence.ListFeeds(ctx, in)
			},
		},
		{
			Name: "feeds.get", Title: "Get a feed",
			Description: "One feed, including its freshness state and the timestamp of its last successful sync.",
			Scope:       app.ScopeRead,
			Service:     "Intelligence.GetFeed",
			Schema: object(map[string]any{
				"id": str("Feed id from feeds.list."),
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID == "" {
					return nil, app.Invalid("id", "a feed id is required")
				}
				return s.Intelligence.GetFeed(ctx, in.ID)
			},
		},
		{
			Name: "feeds.create", Title: "Register a feed",
			Description: "Register a threat-intelligence feed Aegis will fetch on its refresh interval. Registers the feed only; it does not fetch it. Call feeds.sync and then rules.publish to make its rules live.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Intelligence.CreateFeed",
			Schema: object(map[string]any{
				"name":          str("Stable feed name, used as provenance in every compiled rule."),
				"url":           str("Source URL Aegis fetches."),
				"dialect":       enumOf("Source format: the parser the fetched bytes are read with. Omit to use hosts.", intelligence.Dialects...),
				"category":      str("Category recorded with the feed's rules."),
				"enabled":       boolProp("A registered feed always syncs on its refresh interval; a feed cannot be paused. Omit this or send true. Sending false is refused with 422 - delete the feed to stop it syncing."),
				"refresh_every": dur("How often the feed should refresh; twice this is the stale threshold."),
				"license":       str("License the source is distributed under."),
				"terms_url":     str("Where the source's terms are published."),
				"ack_by":        str("Who acknowledged the source's terms, for the audit trail."),
				"ack_at":        str("When the terms were acknowledged, RFC 3339."),
			}, "name", "url", "dialect", "category", "refresh_every", "license", "ack_by"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					Name         string   `json:"name"`
					URL          string   `json:"url"`
					Dialect      string   `json:"dialect"`
					Category     string   `json:"category"`
					Enabled      *bool    `json:"enabled"`
					RefreshEvery duration `json:"refresh_every"`
					License      string   `json:"license"`
					TermsURL     string   `json:"terms_url"`
					AckBy        string   `json:"ack_by"`
					AckAt        string   `json:"ack_at"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				ackAt, err := parseTimeOpt("ack_at", in.AckAt)
				if err != nil {
					return nil, err
				}
				return s.Intelligence.CreateFeed(ctx, app.FeedSpec{
					Name: in.Name, URL: in.URL, Dialect: in.Dialect, Category: in.Category,
					Enabled: in.Enabled, RefreshEvery: in.RefreshEvery.D, License: in.License,
					TermsURL: in.TermsURL, AckBy: in.AckBy, AckAt: ackAt,
				})
			},
		},
		{
			Name: "feeds.delete", Title: "Unregister a feed",
			Description: "Remove a feed and its normalized entries. Rules already published stay until the next rules.publish, which is when the generation drops them.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Intelligence.DeleteFeed",
			Schema: object(map[string]any{
				"id": str("Feed id from feeds.list."),
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID == "" {
					return nil, app.Invalid("id", "a feed id is required")
				}
				if err := s.Intelligence.DeleteFeed(ctx, in.ID); err != nil {
					return nil, err
				}
				return map[string]any{"id": in.ID, "deleted": true}, nil
			},
		},
		{
			Name: "feeds.sync", Title: "Sync one feed",
			Description: "Fetch, normalize and record one feed now. The report says how many entries were written and deleted; a failed fetch is reported as an outcome rather than a crash.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Intelligence.SyncFeed",
			Schema: object(map[string]any{
				"id": str("Feed id from feeds.list."),
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID == "" {
					return nil, app.Invalid("id", "a feed id is required")
				}
				return s.Intelligence.SyncFeed(ctx, in.ID)
			},
		},
		{
			Name: "feeds.sync_all", Title: "Sync every feed",
			Description: "Sync every enabled feed and report each outcome separately. One failing source does not stop the others.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Intelligence.SyncAll",
			Schema:  object(nil),
			Call: func(ctx context.Context, s *app.Services, _ json.RawMessage) (any, error) {
				return s.Intelligence.SyncAll(ctx)
			},
		},
		{
			Name: "rules.publish", Title: "Publish a generation",
			Description: "Compile the stored rules and publish a new generation for resolvers to load. Publishing the same content twice is reported as unchanged, not as a new generation.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Intelligence.Publish",
			Schema:  object(nil),
			Call: func(ctx context.Context, s *app.Services, _ json.RawMessage) (any, error) {
				return s.Intelligence.Publish(ctx)
			},
		},
		{
			Name: "rules.publish_status", Title: "Publish status",
			Description: "The generation on disk, what the management loader can see, and which feeds are stale in it. This is the read to use before deciding whether a publish is needed.",
			Scope:       app.ScopeRead,
			Service:     "Intelligence.PublishStatus",
			Schema:      object(nil),
			Call: func(ctx context.Context, s *app.Services, _ json.RawMessage) (any, error) {
				return s.Intelligence.PublishStatus(ctx)
			},
		},
		{
			Name: "rules.revert", Title: "Revert the ruleset",
			Description: "Restore the compiled set to a prior generation. It reports which rules were removed and restored; the policy objects themselves are untouched. A stored generation published while monitor policies still compiled carries their rules: restoring it verbatim would put monitor rules back on the wire, so the revert drops them and names each dropped policy in monitor_dropped instead. A revert is a data-plane rollback only: the guard asks what the next publish would compile, so it refuses only when an active source (a policy, or a feed's stored entries) would re-assert a rule the target generation lacks — a source shadowed by another active source, or one whose rule the target already carries, does not block. On refusal it returns code revert_blocked_by_policy and names each blocking source by kind, id and name, with every field of every rule it would re-assert (pattern, match, action, category, clients, priority, not_before, not_after — zero values included). Fix the named sources — revoke the policies (DELETE /api/v1/policies/{id}), or correct the feeds' documents and sync them (POST /api/v1/feeds/{id}/sync) or unregister the feeds — then call rules.revert again.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Policies.RevertRuleset",
			Schema: object(map[string]any{
				"generation": map[string]any{"type": "integer", "minimum": 1,
					"description": "Generation number to restore, from rules.publish_status history."},
			}, "generation"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					Generation uint64 `json:"generation"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.Generation == 0 {
					return nil, app.Invalid("generation", "a generation number is required")
				}
				return s.Policies.RevertRuleset(ctx, in.Generation)
			},
		},

		// --- policies -------------------------------------------------------------
		{
			Name: "policies.list", Title: "List policies",
			Description: "Page authored policies with their state and enforcement status.",
			Scope:       app.ScopeRead,
			Service:     "Policies.ListPolicies",
			Schema: object(map[string]any{
				"state":       enumOf("Policy lifecycle state.", "draft", "pending_approval", "active", "expired", "revoked"),
				"source":      enumOf("Where the policy came from.", "manual", "feed", "temporary"),
				"client_id":   str("Keep only policies scoped to this client."),
				"enforcement": enumOf("Enforcement state.", "unknown", "accepted", "loaded_by_engine", "verified_blocking", "failed"),
				"cursor":      str("Opaque page cursor."),
				"limit":       intProp("Page size. The service clamps it."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in app.PolicyFilter
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				return s.Policies.ListPolicies(ctx, in)
			},
		},
		{
			Name: "policies.get", Title: "Get a policy",
			Description: "One policy with its current version and enforcement status.",
			Scope:       app.ScopeRead,
			Service:     "Policies.GetPolicy",
			Schema: object(map[string]any{
				"id": str("Policy id from policies.list."),
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID == "" {
					return nil, app.Invalid("id", "a policy id is required")
				}
				return s.Policies.GetPolicy(ctx, in.ID)
			},
		},
		{
			Name: "policies.preview", Title: "Preview a policy",
			Description: "Answer \"what would this change do\" without changing anything. With a candidate policy it reports impact on recorded query history; with delete_policy_id it returns the diff deleting that policy would apply; with revert_generation it returns the diff reverting to that generation would apply. All three are read scope: an agent plans a destructive change without the authority to make it. matched_queries counts every matching recorded query — a name queried many times counts that many times, not once — and history_truncated is true when the replayed window was cut short, which makes every count a lower bound rather than a total. The REST route POST /api/v1/policies/preview takes the same fields.",
			Scope:       app.ScopeRead,
			Service:     "Policies.PreviewPolicy",
			Schema: object(map[string]any{
				"name":             str("Candidate name (required when no dry-run switch is given)."),
				"description":      str("Candidate description."),
				"mode":             enumOf("Candidate mode. A monitor candidate never reaches the live rule set: its preview reports what the rules would match, and its diff is empty unless it replaces an enforce policy, whose rules the change removes.", "monitor", "enforce"),
				"priority":         map[string]any{"type": "integer", "description": "Tie-break priority; higher wins at equal specificity."},
				"client_ids":       strArray("Client ids the candidate is scoped to. Empty means every client."),
				"rules":            ruleSchema(),
				"delete_policy_id": str("Return the diff deleting this policy would apply, instead of previewing a candidate."),
				"revert_generation": map[string]any{"type": "integer",
					"description": "Return the diff reverting the ruleset to this generation would apply, instead of previewing a candidate."},
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				a, err := decodePreviewArgs(raw)
				if err != nil {
					return nil, err
				}
				// The shaped answer mirrors the REST handler's: the dry runs answer
				// {"diff": …} and the candidate preview answers the impact preview, so a
				// client switching faces reads the same body.
				if a.deleteID != "" {
					diff, err := s.Policies.PreviewDelete(ctx, a.deleteID)
					if err != nil {
						return nil, err
					}
					return map[string]any{"diff": diff}, nil
				}
				if a.revertGen != 0 {
					diff, err := s.Policies.PreviewRevert(ctx, a.revertGen)
					if err != nil {
						return nil, err
					}
					return map[string]any{"diff": diff}, nil
				}
				return s.Policies.PreviewPolicy(ctx, a.spec)
			},
		},
		{
			Name: "policies.create", Title: "Create a policy",
			Description:    "Create a policy. A permanent monitor policy becomes active immediately. A permanent enforce policy needs an admin credential and is stored pending_approval until an admin decides it; once approved it is compiled and published. A temporary policy (supply ttl and incident_id) needs only a respond credential, is capped by the deployment's maximum temporary TTL, becomes active immediately, and expires on its own. This call compiles and publishes the policy table when it changes: creating a policy is itself a publish, not a draft awaiting a later rules.publish. The REST route POST /api/v1/policies takes the same fields and makes the same choice, so an agent and a UI create the same object.",
			Scope:          app.ScopeAdmin,
			AlternateScope: app.ScopeRespond,
			Mutating:       true,
			Service:        "Policies.CreatePolicy",
			Schema: object(map[string]any{
				"name":        str("Policy name, unique among active policies."),
				"description": str("Why this policy exists."),
				"mode":        enumOf("monitor stores the policy for observation: its rules never reach the live rule set, and policies.preview reports what they would match; enforce blocks.", "monitor", "enforce"),
				"priority":    map[string]any{"type": "integer", "description": "Tie-break priority; higher wins at equal specificity."},
				"client_ids":  strArray("Client ids this policy is scoped to. Empty means every client."),
				"rules":       ruleSchema(),
				"ttl":         dur("How long the policy lives. Supplying it makes the policy temporary and it expires at that point; omit it for a permanent policy. Capped by the deployment's max temporary TTL."),
				"incident_id": str("The incident this temporary policy answers. Refused without a ttl."),
				"reason":      str("Why the policy exists, recorded with the temporary policy."),
			}, "name", "mode", "rules"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				a, err := decodePolicyArgs(raw)
				if err != nil {
					return nil, err
				}
				if a.deleteID != "" || a.revertGen != 0 {
					return nil, app.Invalid("delete_policy_id", "a dry run belongs to policies.preview, not policies.create")
				}
				// The same dispatch the REST handler makes, in the same order, so the two
				// faces cannot create different objects from the same body.
				if a.ttl > 0 {
					return s.Policies.CreateTemporary(ctx, policy.TempPolicySpec{
						PolicySpec: a.spec, TTL: a.ttl,
						IncidentID: a.incidentID, Reason: a.reason,
					})
				}
				if a.incidentID != "" {
					return nil, app.Invalid("ttl", "a permanent policy cannot carry incident_id; supply a ttl to create a temporary policy")
				}
				return s.Policies.CreatePolicy(ctx, a.spec)
			},
		},
		{
			Name: "policies.update", Title: "Update a policy",
			Description: "Supersede a policy with a new version, producing a new policy version rather than editing the old one in place.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Policies.UpdatePolicy",
			Schema: object(map[string]any{
				"id":          str("Policy id from policies.list."),
				"name":        str("Policy name."),
				"description": str("Why this version exists."),
				"mode":        enumOf("monitor or enforce.", "monitor", "enforce"),
				"priority":    map[string]any{"type": "integer", "description": "Tie-break priority."},
				"client_ids":  strArray("Client ids this version is scoped to."),
				"rules":       ruleSchema(),
			}, "id", "name", "mode", "rules"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				// The id is read leniently and the rest of the object strictly: the spec
				// decoder below is the one that rejects an unknown field.
				var envelope struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(raw, &envelope); err != nil {
					return nil, app.Invalid("", "invalid arguments: "+err.Error())
				}
				if envelope.ID == "" {
					return nil, app.Invalid("id", "a policy id is required")
				}
				spec, err := decodePolicySpec(raw)
				if err != nil {
					return nil, err
				}
				return s.Policies.UpdatePolicy(ctx, envelope.ID, spec)
			},
		},
		{
			Name: "policies.revert", Title: "Revert a policy",
			Description: "Restore a prior version of a policy as a new version. Nothing is deleted: the revert is itself a version, so the history stays complete.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Policies.RevertPolicy",
			Schema: object(map[string]any{
				"policy_id": str("Policy id from policies.list."),
				"version":   map[string]any{"type": "integer", "minimum": 1, "description": "Version number to restore."},
			}, "policy_id", "version"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in policy.PolicyVersionRef
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.PolicyID == "" || in.Version == 0 {
					return nil, app.Invalid("policy_id", "policy_id and a non-zero version are required")
				}
				return s.Policies.RevertPolicy(ctx, in)
			},
		},
		{
			Name: "policies.test", Title: "Probe a policy's enforcement",
			Description: "Ask the engine to probe the live rule table for this policy's patterns and return the observed answer. On a blocking observation the policy is recorded as verified_blocking (this is the only writer of that state); a probe that observes an allow, sees two generations, or cannot reach the rule table reports the observation and leaves stored enforcement unchanged. The result names the client tag probed. It changes no policy content.",
			Scope:       app.ScopeRead,
			Service:     "Policies.TestPolicy",
			Schema: object(map[string]any{
				"id":         str("Policy id."),
				"client_tag": str("Optional client tag to probe as. Omit to probe every tag the policy's client_ids resolve to, then each tag a rule declares for itself; the unscoped question is asked only when neither names a tag."),
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID        string `json:"id"`
					ClientTag string `json:"client_tag"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				return s.Policies.TestPolicy(ctx, in.ID, in.ClientTag)
			},
		},
		{
			Name: "policies.delete", Title: "Revoke a policy",
			Description: "Revoke a policy. Its rows are retained and still auditable; the rules it contributed leave the compiled set at the next rules.publish.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Policies.DeletePolicy",
			Schema: object(map[string]any{
				"id": str("Policy id from policies.list."),
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID == "" {
					return nil, app.Invalid("id", "a policy id is required")
				}
				if err := s.Policies.DeletePolicy(ctx, in.ID); err != nil {
					return nil, err
				}
				return map[string]any{"id": in.ID, "revoked": true}, nil
			},
		},

		// --- approvals (M5) ------------------------------------------------------
		{
			Name: "approvals.list", Title: "List approvals",
			Description: "Page pending and decided human decisions. Expiry is applied on this read: an undecided approval past its deadline is expired and the policy it guards is revoked.",
			Scope:       app.ScopeRead,
			Service:     "Approvals.ListApprovals",
			Schema: object(map[string]any{
				"state":  enumOf("Approval state.", "pending", "approved", "rejected", "expired"),
				"cursor": str("Opaque page cursor."),
				"limit":  intProp("Page size. The service clamps it."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in app.ApprovalFilter
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				return s.Approvals.ListApprovals(ctx, in)
			},
		},
		{
			Name: "approvals.decide", Title: "Decide an approval",
			Description: "Approve or reject a pending policy change. The decider must be a principal other than the requester; approval activates the policy through the same name rule as every other activation.",
			Scope:       app.ScopeAdmin, Mutating: true,
			Service: "Approvals.DecideApproval",
			Schema: object(map[string]any{
				"id":      str("Approval id from approvals.list."),
				"approve": boolProp("True approves; false rejects."),
				"reason":  str("Required when rejecting."),
			}, "id", "approve"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID      string `json:"id"`
					Approve bool   `json:"approve"`
					Reason  string `json:"reason"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				return s.Approvals.DecideApproval(ctx, in.ID, app.ApprovalDecision{Approve: in.Approve, Reason: in.Reason})
			},
		},

		// --- query history --------------------------------------------------------
		{
			Name: "queries.list", Title: "List recorded queries",
			Description: "Page the query log newest-first: what was asked, what action was taken, which generation answered. This is the read that answers \"was this name blocked, and by what\".",
			Scope:       app.ScopeRead,
			Service:     "Queries.ListQueries",
			Schema: object(map[string]any{
				"since":     str("Start of the window, RFC 3339."),
				"until":     str("End of the window, RFC 3339."),
				"client_id": str("Keep only queries from this client."),
				"name":      str("Keep only queries for this name."),
				"action":    str("Keep only queries where this action was taken."),
				"rcode":     map[string]any{"type": "integer", "description": "Keep only queries with this DNS response code."},
				"cursor":    str("Opaque page cursor."),
				"limit":     intProp("Page size. The service clamps it."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					Since    string `json:"since"`
					Until    string `json:"until"`
					ClientID string `json:"client_id"`
					Name     string `json:"name"`
					Action   string `json:"action"`
					Rcode    *int   `json:"rcode"`
					Cursor   string `json:"cursor"`
					Limit    int    `json:"limit"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				since, err := parseTimeOpt("since", in.Since)
				if err != nil {
					return nil, err
				}
				until, err := parseTimeOpt("until", in.Until)
				if err != nil {
					return nil, err
				}
				return s.Queries.ListQueries(ctx, app.QueryFilter{
					Since: since, Until: until, ClientID: in.ClientID, Name: in.Name,
					Action: in.Action, Rcode: in.Rcode, Cursor: in.Cursor, Limit: in.Limit,
				})
			},
		},
		{
			Name: "queries.stats", Title: "Aggregate query traffic",
			Description: "Counts over a window: total, blocked, cache-hit share, the names being blocked, and how many records the ingest path dropped. The window defaults to 15m and is clamped to [1m, 24h]; an explicit from/to span wider than 24h is served as its last 24h; the answer states the window it used. The aggregation happens in app.QueryService.Stats, so this and GET /api/v1/stats cannot disagree. Unknown arguments are refused here and ignored on REST: this face takes a declared document, the query string is a bag of hints, so a caller who sends `until` is corrected on this face and silently served the default window on the other. `to` is the field on both.",
			Scope:       app.ScopeRead,
			Service:     "Queries.Stats",
			Schema: object(map[string]any{
				"window":    str("Window shorthand such as 15m or 1h. Defaults to 15m, clamped to [1m, 24h]."),
				"from":      str("Start of an explicit window, RFC 3339. Wins together with to."),
				"to":        str("End of an explicit window, RFC 3339. Same field name as the query string."),
				"client_id": str("Keep only queries from this client, applied inside the same window as every other count. An unknown client answers zeros rather than every client's traffic."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				// The field is `to`, not `until`: the same filter has one name on every face,
				// and the query string already said `to`. `until` is not an
				// accepted alias — args is strict, so a caller who sends it is told so rather
				// than silently getting an unbounded end. The REST route is deliberately the
				// other way round (it ignores every unknown parameter, `until` included);
				// see handleStats for why the two differ.
				var in struct {
					Window   string `json:"window"`
					From     string `json:"from"`
					To       string `json:"to"`
					ClientID string `json:"client_id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				f := app.StatsFilter{ClientID: in.ClientID}
				if in.Window != "" {
					d, err := time.ParseDuration(in.Window)
					if err != nil {
						return nil, app.Invalid("window", "must be a Go duration such as 15m or 1h")
					}
					f.Window = d
				}
				from, err := parseTimeOpt("from", in.From)
				if err != nil {
					return nil, err
				}
				to, err := parseTimeOpt("to", in.To)
				if err != nil {
					return nil, err
				}
				f.From, f.To = from, to
				return s.Queries.Stats(ctx, f)
			},
		},
		{
			Name: "queries.domain_clients", Title: "Clients that contacted a domain",
			Description: "Which clients contacted one domain inside a window: who asked, when they first and last asked, and how much of their traffic to it was allowed versus blocked — the per-client answer to an incident Stats can only total. The domain matches exactly by default; subdomains=true also counts names one or more labels under it, at label boundaries only (a.example.test counts for example.test, notexample.test does not). The domain is lowercased and a trailing dot is dropped. The window defaults to 15m and is clamped to [1m, 24h]; the answer states the window it used. At most 200 clients are returned, newest activity first, with `truncated` true when the cap cut the list. A client's `client_tag` is the tag on its most recent query in the window, not a greatest-of aggregation. Queries from sources no binding matched all carry the empty `client_id`, so they answer as one client under that empty id. The aggregation happens in app.QueryService.DomainClients, so this and GET /api/v1/domains/{domain}/clients cannot disagree.",
			Scope:       app.ScopeRead,
			Service:     "Queries.DomainClients",
			Schema: object(map[string]any{
				"domain":     str("The domain to answer for, e.g. example.test. Lowercase without a trailing dot; uppercase and one trailing dot are accepted and normalized."),
				"subdomains": boolProp("Also count names one or more labels under the domain, at label boundaries only. The bare domain always counts."),
				"window":     dur("Window shorthand such as 15m or 1h. Defaults to 15m, clamped to [1m, 24h]."),
			}, "domain"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					Domain     string `json:"domain"`
					Subdomains bool   `json:"subdomains"`
					Window     string `json:"window"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				f := app.DomainClientsFilter{Domain: in.Domain, Subdomains: in.Subdomains}
				if in.Window != "" {
					d, err := time.ParseDuration(in.Window)
					if err != nil {
						return nil, app.Invalid("window", "must be a Go duration such as 15m or 1h")
					}
					f.Window = d
				}
				return s.Queries.DomainClients(ctx, f)
			},
		},
		{
			Name: "queries.get", Title: "Get a recorded query",
			Description: "One query-log entry by id.",
			Scope:       app.ScopeRead,
			Service:     "Queries.GetQuery",
			Schema: object(map[string]any{
				"id": map[string]any{"type": "integer", "description": "Query id from queries.list."},
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID int64 `json:"id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID <= 0 {
					return nil, app.Invalid("id", "a positive query id is required")
				}
				return s.Queries.GetQuery(ctx, in.ID)
			},
		},

		// --- findings --------------------------------------------------------------
		{
			Name: "findings.list", Title: "List findings",
			Description: "Page the detection pass's findings newest behaviour first: what behaviour was seen, for which client, how confident the detector was. The filters the query log set the precedent for are all here, domain and severity included. since and until bound the behaviour window by last_seen — triage over what is happening now, not when a finding was opened.",
			Scope:       app.ScopeRead,
			Service:     "Findings.ListFindings",
			Schema: object(map[string]any{
				"detector":  str("Keep only findings from this detector."),
				"client_id": str("Keep only findings about this client."),
				"status":    enumOf("Keep only findings in this state.", "open", "acknowledged", "closed"),
				"domain":    str("Keep only findings about this domain."),
				"severity":  str("Keep only findings at this severity."),
				"since":     str("Keep only findings whose behaviour reached this far, RFC 3339."),
				"until":     str("Keep only findings whose behaviour ended before this, RFC 3339."),
				"cursor":    str("Opaque page cursor."),
				"limit":     intProp("Page size. The service clamps it."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					Detector string `json:"detector"`
					ClientID string `json:"client_id"`
					Status   string `json:"status"`
					Domain   string `json:"domain"`
					Severity string `json:"severity"`
					Since    string `json:"since"`
					Until    string `json:"until"`
					Cursor   string `json:"cursor"`
					Limit    int    `json:"limit"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				since, err := parseTimeOpt("since", in.Since)
				if err != nil {
					return nil, err
				}
				until, err := parseTimeOpt("until", in.Until)
				if err != nil {
					return nil, err
				}
				return s.Findings.ListFindings(ctx, app.FindingFilter{
					Detector: in.Detector, ClientID: in.ClientID, Status: in.Status,
					Domain: in.Domain, Severity: in.Severity,
					Since: since, Until: until, Cursor: in.Cursor, Limit: in.Limit,
				})
			},
		},
		{
			Name: "findings.get", Title: "Get a finding",
			Description: "One finding by id, including evidence_rows_retained — whether the query log still holds the rows its window summarises. A finding whose evidence rows are gone keeps its measured values and says so.",
			Scope:       app.ScopeRead,
			Service:     "Findings.GetFinding",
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
				return s.Findings.GetFinding(ctx, in.ID)
			},
		},
		{
			Name: "findings.set_status", Title: "Acknowledge or close a finding",
			Description: "Acknowledge a finding (\"seen\") or close it with the reason it ended. A close must carry a note. Closing is terminal: a closed finding is immutable history and a second call is refused. This is the first tool whose scope is respond — acknowledging or closing a finding is incident response on evidence, weaker than the temporary blocking a respond credential can already do. The REST route POST /api/v1/findings/{id}/status takes the same fields.",
			Scope:       app.ScopeRespond,
			Mutating:    true,
			Service:     "Findings.SetFindingStatus",
			Schema: object(map[string]any{
				"id":     str("Finding id from findings.list."),
				"status": enumOf("acknowledged marks the finding seen; closed ends it.", "acknowledged", "closed"),
				"note":   str("Why. Required when closing; recorded with the audit entry either way."),
			}, "id", "status"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID     string `json:"id"`
					Status string `json:"status"`
					Note   string `json:"note"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID == "" {
					return nil, app.Invalid("id", "a finding id is required")
				}
				return s.Findings.SetFindingStatus(ctx, in.ID, app.FindingStatusChange{
					Status: in.Status, Note: in.Note,
				})
			},
		},

		// --- audit ----------------------------------------------------------------
		{
			Name: "audit.list", Title: "List audit entries",
			Description: "Page the append-only audit chain newest-first. Every mutating call, and every refused one, is an entry naming the actor and the transport it arrived on.",
			Scope:       app.ScopeRead,
			Service:     "Audit.ListAudit",
			Schema: object(map[string]any{
				"actor_id":    str("Keep only entries by this actor."),
				"action":      str("Keep only this action, e.g. policy.create."),
				"object_type": str("Keep only entries about this object type."),
				"object_id":   str("Keep only entries about this object."),
				"outcome":     str("Keep only this outcome, e.g. allowed or denied."),
				"from":        str("Start of the window, RFC 3339."),
				"to":          str("End of the window, RFC 3339."),
				"cursor":      str("Opaque page cursor."),
				"limit":       intProp("Page size. The service clamps it."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ActorID    string `json:"actor_id"`
					Action     string `json:"action"`
					ObjectType string `json:"object_type"`
					ObjectID   string `json:"object_id"`
					Outcome    string `json:"outcome"`
					From       string `json:"from"`
					To         string `json:"to"`
					Cursor     string `json:"cursor"`
					Limit      int    `json:"limit"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				from, err := parseTimeOpt("from", in.From)
				if err != nil {
					return nil, err
				}
				to, err := parseTimeOpt("to", in.To)
				if err != nil {
					return nil, err
				}
				return s.Audit.ListAudit(ctx, audit.Filter{
					ActorID: in.ActorID, Action: in.Action, ObjectType: in.ObjectType,
					ObjectID: in.ObjectID, Outcome: in.Outcome, From: from, To: to,
					Cursor: in.Cursor, Limit: in.Limit,
				})
			},
		},
		{
			Name: "audit.get", Title: "Get an audit entry",
			Description: "One audit entry, with its chain link.",
			Scope:       app.ScopeRead,
			Service:     "Audit.GetAudit",
			Schema: object(map[string]any{
				"id": str("Audit entry id from audit.list."),
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID == "" {
					return nil, app.Invalid("id", "an audit id is required")
				}
				return s.Audit.GetAudit(ctx, in.ID)
			},
		},
		{
			Name: "audit.verify", Title: "Verify the audit chain",
			Description: "Verify hash continuity over a range of audit entries and report the first broken link. An agent should call this before trusting a log it is about to report from.",
			Scope:       app.ScopeRead,
			Service:     "Audit.VerifyChain",
			Schema: object(map[string]any{
				"from": str("First entry id in the range. Empty means the oldest retained."),
				"to":   str("Last entry id in the range. Empty means the newest."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					From string `json:"from"`
					To   string `json:"to"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				return s.Audit.VerifyChain(ctx, in.From, in.To)
			},
		},

		// --- events ---------------------------------------------------------------
		{
			Name: "events.list", Title: "List recent events",
			Description: "Read retained platform events after a sequence cursor. feed.stale is the one this milestone delivers: it says a feed's stored last sync is older than twice its refresh interval. Resuming from a sequence the ring has evicted sets truncated:true rather than silently starting later. For live events, subscribe to the aegis://events resource.",
			Scope:       app.ScopeRead,
			Service:     "Events.ListEvents",
			Schema: object(map[string]any{
				"since": map[string]any{"type": "integer", "minimum": 0,
					"description": "Last sequence you have seen. 0 means the retained window."},
				"type":  str("Keep only this event type, e.g. feed.stale."),
				"limit": intProp("Page size. The service clamps it."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in app.EventFilter
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				return s.Events.ListEvents(ctx, in)
			},
		},

		// --- webhooks --------------------------------------------------------------
		//
		// One tool per route, all admin: the tools exist so an operator can register and
		// inspect event delivery the same way they register feeds, not so any credential
		// can enumerate where this deployment reports to.
		{
			Name: "webhooks.list", Title: "List event-delivery subscriptions",
			Description: "Page webhook subscriptions: the endpoint URL, the event types each wants, and whether private addresses were allowed. The signing secret is never included; it is shown only by webhooks.create.",
			Scope:       app.ScopeAdmin,
			Service:     "Webhooks.ListWebhooks",
			Schema: object(map[string]any{
				"cursor": str("Opaque page cursor from a previous call."),
				"limit":  intProp("Page size. The service clamps it."),
			}),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in app.WebhookFilter
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				return s.Webhooks.ListWebhooks(ctx, in)
			},
		},
		{
			Name: "webhooks.create", Title: "Register an event-delivery subscription",
			Description: "Register an HTTPS endpoint to receive signed webhook deliveries for the named event types. The response carries the HMAC signing secret exactly once: an operator who loses it deletes the subscription and re-registers. The URL is refused at authoring time unless it is public (or private addresses were explicitly allowed), and every delivery dials with the same rule.",
			Scope:       app.ScopeAdmin,
			Mutating:    true,
			Service:     "Webhooks.CreateWebhook",
			Schema: object(map[string]any{
				"url":                     str("The endpoint to POST envelopes to. http or https, no userinfo, no fragment."),
				"event_types":             strArray("Which events to deliver. There is no catch-all, so a new type is never silently delivered."),
				"include_client_data":     boolProp("Carry query-client context in the envelope. Off by default: client identities are the data plane's business, not a receiver's."),
				"allow_private_addresses": boolProp("Allow delivery to private, loopback, link-local and CGNAT ranges. Off by default; this is an explicit exception, and it is recorded with the subscription."),
			}, "url", "event_types"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in app.WebhookSpec
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				return s.Webhooks.CreateWebhook(ctx, in)
			},
		},
		{
			Name: "webhooks.get", Title: "Read one event-delivery subscription",
			Description: "Read one subscription: endpoint, event types, flags. The signing secret is not included in any read.",
			Scope:       app.ScopeAdmin,
			Service:     "Webhooks.GetWebhook",
			Schema: object(map[string]any{
				"id": str("The subscription id."),
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID == "" {
					return nil, app.Invalid("id", "a subscription id is required")
				}
				return s.Webhooks.GetWebhook(ctx, in.ID)
			},
		},
		{
			Name: "webhooks.delete", Title: "Delete an event-delivery subscription",
			Description: "Remove a subscription. Its deliveries go with it: an endpoint an operator removed is not a backlog the platform owes.",
			Scope:       app.ScopeAdmin,
			Mutating:    true,
			Service:     "Webhooks.DeleteWebhook",
			Schema: object(map[string]any{
				"id": str("The subscription id."),
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID == "" {
					return nil, app.Invalid("id", "a subscription id is required")
				}
				if err := s.Webhooks.DeleteWebhook(ctx, in.ID); err != nil {
					return nil, err
				}
				return map[string]any{"id": in.ID, "deleted": true}, nil
			},
		},
		{
			Name: "webhooks.deliveries", Title: "List a subscription's delivery attempts",
			Description: "Page one subscription's delivery records, newest first: state (pending, delivered, failed), attempts, the last HTTP status or error, and the next attempt time. This is the surface for \"is my endpoint receiving anything\".",
			Scope:       app.ScopeAdmin,
			Service:     "Webhooks.ListWebhookDeliveries",
			Schema: object(map[string]any{
				"id":     str("The subscription id."),
				"state":  str("Keep only this state: pending, delivered or failed."),
				"cursor": str("Opaque page cursor from a previous call."),
				"limit":  intProp("Page size. The service clamps it."),
			}, "id"),
			Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
				var in struct {
					ID     string `json:"id"`
					State  string `json:"state"`
					Cursor string `json:"cursor"`
					Limit  int    `json:"limit"`
				}
				if err := args(raw, &in); err != nil {
					return nil, err
				}
				if in.ID == "" {
					return nil, app.Invalid("id", "a subscription id is required")
				}
				return s.Webhooks.ListWebhookDeliveries(ctx, in.ID, app.WebhookDeliveryFilter{
					State: in.State, Cursor: in.Cursor, Limit: in.Limit,
				})
			},
		},
	}
}
