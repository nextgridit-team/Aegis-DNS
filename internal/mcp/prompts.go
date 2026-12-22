package mcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// ResponseTTLDefault is the product's default lifetime for a temporary incident block.
//
// It is a prompt default, not a service clamp: the service accepts any ttl up to the
// deployment's maximum, and nothing in app defaults one, because an expiry that the
// platform chose for the operator would be a policy nobody asked for. The default lives
// here because it is the responder workflow's number — the template states it, the
// operator may override it with the prompt's ttl argument, and a test pins the value so
// "thirty minutes" cannot drift into "an hour" without a red build.
const ResponseTTLDefault = 30 * time.Minute

// Prompt names. They are dotted like the tools, so a client listing both reads one
// namespace.
const (
	PromptIncidentOpen  = "incident.open"
	PromptIncidentClose = "incident.close"
)

// Prompts is every prompt this server ships. It is a table rather than a registration
// call per prompt, for the same reason Catalog is: a prompt is reviewed as data, and a
// test can assert the set without running the server.
//
// A prompt is guidance, not authority. It is readable by any credential because it
// performs nothing; what it names is the scope the *tools* it calls need, so an agent
// that follows it uses a respond credential for the responder path and stops where an
// admin credential would be required. There is no prompt-scope filter because there is
// nothing to filter: the service layer checks every call the prompt leads to.
type Prompt struct {
	Name        string
	Title       string
	Description string
	Arguments   []*sdk.PromptArgument
	Render      func(args map[string]string) (string, error)
}

// PromptCatalog is every prompt, in the order an incident uses them.
func PromptCatalog() []*Prompt {
	return []*Prompt{
		{
			Name:  PromptIncidentOpen,
			Title: "Open an incident from a stats anomaly",
			Description: "Detect a spike with queries.stats, preview the collateral impact, and block the " +
				"name with a temporary policy that expires. Needs a respond credential; a permanent policy, " +
				"an approval decision or a ruleset revert is refused to respond and is an owner decision.",
			Arguments: []*sdk.PromptArgument{
				{Name: "window", Title: "Stats window", Description: "How far back to look, e.g. 15m or 1h. Default 15m."},
				{Name: "threshold", Title: "Query threshold", Description: "How many queries for one name make it a spike. Default 100."},
				{Name: "target", Title: "Name to block", Description: "Optional. Omit to take the busiest name from the stats answer."},
				{Name: "ttl", Title: "Block lifetime", Description: "Temporary block lifetime. Default " + ResponseTTLDefault.String() + "."},
				{Name: "incident_id", Title: "Incident id", Description: "Identifier the audit entries and the policy carry. Required when the policy has a ttl: a temporary policy must name the incident it responds to."},
			},
			Render: renderIncidentOpen,
		},
		{
			Name:  PromptIncidentClose,
			Title: "Close an incident after verification",
			Description: "Verify a temporary block ended — by TTL expiry or an admin revert — and close the " +
				"incident with the evidence. Needs read plus whatever the reversal itself needs; a respond " +
				"credential cannot revert a ruleset.",
			Arguments: []*sdk.PromptArgument{
				{Name: "policy_id", Title: "Policy id", Description: "The temporary policy this incident created."},
				{Name: "name", Title: "Blocked name", Description: "The name the policy blocked, for the live-query check."},
				{Name: "incident_id", Title: "Incident id", Description: "Identifier the open step used, if it had one."},
			},
			Render: renderIncidentClose,
		},
	}
}

// registerPrompts adds every prompt in PromptCatalog to the SDK server.
func (s *Server) registerPrompts() {
	for _, p := range PromptCatalog() {
		p := p
		s.sdk.AddPrompt(&sdk.Prompt{
			Name: p.Name, Title: p.Title, Description: p.Description, Arguments: p.Arguments,
		}, func(_ context.Context, req *sdk.GetPromptRequest) (*sdk.GetPromptResult, error) {
			var args map[string]string
			if req.Params != nil {
				args = req.Params.Arguments
			}
			body, err := p.Render(args)
			if err != nil {
				return nil, err
			}
			return &sdk.GetPromptResult{
				Description: p.Description,
				Messages: []*sdk.PromptMessage{{
					Role:    "user",
					Content: &sdk.TextContent{Text: body},
				}},
			}, nil
		})
	}
}

// Prompts returns the catalogue, for the contract test and `aegisctl mcp prompts`.
func (s *Server) Prompts() []*Prompt { return PromptCatalog() }

// argOr returns the caller's value for key, or def when it is absent or blank.
func argOr(args map[string]string, key, def string) string {
	if v := strings.TrimSpace(args[key]); v != "" {
		return v
	}
	return def
}

// renderIncidentOpen is the open template. It is written as an ordered procedure with
// the expected answer at each step, because an agent following it has to be able to tell
// "it worked" from "it looked like it worked": every step names the field that decides.
func renderIncidentOpen(args map[string]string) (string, error) {
	window := argOr(args, "window", "15m")
	threshold := argOr(args, "threshold", "100")
	target := argOr(args, "target", "")
	ttl := argOr(args, "ttl", ResponseTTLDefault.String())
	incident := argOr(args, "incident_id", "")
	if _, err := time.ParseDuration(ttl); err != nil {
		return "", fmt.Errorf("ttl %q is not a duration such as 30m: %w", ttl, err)
	}

	var b strings.Builder
	b.WriteString("Open a DNS filtering incident. Scope: a credential with read and respond. ")
	b.WriteString("A permanent policy, an approval decision and a ruleset revert all need admin and are refused to respond; ")
	b.WriteString("do not attempt them — stop and report instead.\n\n")

	b.WriteString("1. Detect. Call queries.stats with window=\"" + window + "\".")
	if target != "" {
		b.WriteString(" The candidate name is \"" + target + "\": confirm its count in top_blocked, or in the window totals if it is not blocked yet.")
	} else {
		b.WriteString(" Take the busiest name from top_blocked, or from queries.list name=<suspected name> if the spike is traffic rather than blocks.")
	}
	b.WriteString(" Expected: an answer that states window_seconds, total, blocked and top_blocked. ")
	b.WriteString("A spike is at least " + threshold + " queries for one name inside that window; below that, report \"no incident\" and stop.\n\n")

	b.WriteString("2. Preview the collateral. Call policies.preview with the candidate: name=\"incident-<id>\", mode=\"enforce\", ")
	b.WriteString("priority 100, one rule {pattern: <the name>, match: \"subdomains\", action: \"nxdomain\"}. ")
	b.WriteString("Expected: an impact preview whose matched_queries is the traffic this would have blocked, counted per query. ")
	b.WriteString("If history_truncated is true the window was cut short and every count in the preview is a lower bound: say so in the report. ")
	b.WriteString("If collateral_risk is true an allow rule already matches that name, so the block would break something: ")
	b.WriteString("stop and report it — do not block a name the rule table is deliberately allowing.\n\n")

	b.WriteString("3. Block, temporarily. Call policies.create with ttl=\"" + ttl + "\", mode=\"enforce\", ")
	if incident != "" {
		b.WriteString("incident_id=\"" + incident + "\", ")
	} else {
		b.WriteString("incident_id=\"inc-<timestamp>\", ")
	}
	b.WriteString("reason explaining the spike, and the same rule you previewed. ")
	b.WriteString("Expected: a policy whose expires_at is now plus the ttl. The service compiles and publishes it; ")
	b.WriteString("there is no separate publish call in this flow, and there is no permanent policy in it.\n\n")

	b.WriteString("4. Verify. Call policies.test with the policy id. ")
	b.WriteString("Expected: the probe's own state becomes verified_blocking with observed.rcode 3 (NXDOMAIN). ")
	b.WriteString("A probe that lands before the new rules reach the engine observes the old allow and leaves the stored ")
	b.WriteString("state alone, so repeat it after a second or two rather than reading that observation as a failed block. ")
	b.WriteString("verified_blocking is written by this probe and nothing else, so a block you did not probe is not verified.\n\n")

	b.WriteString("5. Record. Call events.list (bounded backlog) and audit.list filtered to your actor, and ")
	b.WriteString("report: the name, the policy id, expires_at, the observed rcode, and the audit entries with ")
	b.WriteString("actor_id, token_id, transport and reason. Call audit.verify over the window and quote intact.\n\n")

	b.WriteString("Reversal. The block is temporary: at expires_at the policy stops being served, the sweep emits ")
	b.WriteString("policy.expired once, and the name resolves upstream again. Nothing has to be undone by hand, and ")
	b.WriteString("nothing may be: an immediate revert is a ruleset or policy revert, which is admin-only, so a ")
	b.WriteString("respond credential must leave the block to its TTL. To close the incident, run the ")
	b.WriteString(PromptIncidentClose + " prompt with the policy id.\n")
	return b.String(), nil
}

// renderIncidentClose is the close template. It is deliberately the open procedure
// read backwards: the block's end is verified the same way its start was, with the same
// probe and the same chain check, and the reversal is named rather than performed.
func renderIncidentClose(args map[string]string) (string, error) {
	policyID := argOr(args, "policy_id", "")
	if policyID == "" {
		return "", fmt.Errorf("policy_id is required: the close step verifies one incident's policy")
	}
	name := argOr(args, "name", "")
	incident := argOr(args, "incident_id", "")

	var b strings.Builder
	b.WriteString("Close the incident behind policy " + policyID)
	if incident != "" {
		b.WriteString(" (incident " + incident + ")")
	}
	b.WriteString(". Scope: read for every step below; whatever the reversal needed was already ")
	b.WriteString("either the policy's own expiry or an admin action, never a respond one.\n\n")

	b.WriteString("1. Read the policy. Call policies.get with id=\"" + policyID + "\". ")
	b.WriteString("Expected: the row, with expires_at naming when the block ended and state reading expired — ")
	b.WriteString("expiry is applied when the policy is read, and the stored row is not rewritten when it lapses.\n\n")

	b.WriteString("2. Confirm it stopped being served. Call policies.test with the same id. ")
	b.WriteString("Expected: the test's own state is no longer verified_blocking — an expired policy reports state ")
	b.WriteString("failed with the engine's detail — and observed.rcode ")
	b.WriteString("no longer 3. A probe that still observes NXDOMAIN means the expiry has not reached the data plane: ")
	b.WriteString("report that as an open incident, do not close it.\n\n")

	if name != "" {
		b.WriteString("3. Confirm resolution. Resolve \"" + name + "\" against the resolver and expect the upstream answer, ")
		b.WriteString("not NXDOMAIN. That is the client-visible fact the incident was about.\n\n")
	} else {
		b.WriteString("3. Confirm resolution for the blocked name against the resolver: it must return the upstream answer, ")
		b.WriteString("not NXDOMAIN.\n\n")
	}

	b.WriteString("4. Read the announcement. Call events.list and count policy.expired entries whose payload ")
	b.WriteString("policy_id is \"" + policyID + "\". Expected: exactly one. Zero means the expiry was never announced; ")
	b.WriteString("more than one means something re-armed it.\n\n")

	b.WriteString("5. Verify the record. Call audit.list filtered to the actors involved and audit.verify over the ")
	b.WriteString("incident window; quote intact and the four provenance fields (actor_id, token_id, transport, reason).\n\n")

	b.WriteString("Reversal. If the block is still enforcing and has not expired, the only correct way to end it early ")
	b.WriteString("is an admin revert — of the policy (policies.revert / policies.delete) or of the ruleset ")
	b.WriteString("(rules.revert) — which a respond credential is refused (403, need admin) and which must not be ")
	b.WriteString("attempted from this prompt. Wait for expires_at, or hand the revert to an admin as an owner ")
	b.WriteString("decision, and record which of the two happened.\n")
	return b.String(), nil
}
