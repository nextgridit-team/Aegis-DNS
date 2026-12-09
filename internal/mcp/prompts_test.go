package mcp

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// The shipped prompts are part of the product surface, so they are asserted over the
// protocol rather than against the catalogue: a prompt the SDK never registered is a
// prompt no client can list, and that is the failure this file exists to catch.

func TestPromptCatalogIsPinned(t *testing.T) {
	got := map[string]bool{}
	for _, p := range PromptCatalog() {
		if p.Name == "" || p.Title == "" || p.Description == "" || p.Render == nil {
			t.Fatalf("prompt %q is incomplete: %+v", p.Name, p)
		}
		if p.Name != strings.ToLower(p.Name) {
			t.Fatalf("prompt %q is not lowercase", p.Name)
		}
		got[p.Name] = true
	}
	for _, want := range []string{PromptIncidentOpen, PromptIncidentClose} {
		if !got[want] {
			t.Fatalf("prompt %q is missing from the catalogue", want)
		}
	}
	if len(got) != 2 {
		t.Fatalf("catalogue has %d prompts, want 2: %v", len(got), got)
	}
}

// TestResponseTTLDefaultIsThirtyMinutes is the one place the product's default incident
// block lifetime is pinned. The drill substitutes its own ttl for runtime reasons and
// asserts the default from the rendered prompt, so this test and the drill fail together
// if the number moves.
func TestResponseTTLDefaultIsThirtyMinutes(t *testing.T) {
	if ResponseTTLDefault != 30*time.Minute {
		t.Fatalf("ResponseTTLDefault = %v, want 30m", ResponseTTLDefault)
	}
	body, err := renderIncidentOpen(nil)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(body, `ttl="30m0s"`) && !strings.Contains(body, `ttl="30m"`) {
		t.Fatalf("open prompt does not state the default ttl:\n%s", body)
	}
}

func TestPromptsAreListableAndRender(t *testing.T) {
	f := newFixture(t)
	sess := connectStdio(t, f.server, nil)
	ctx := context.Background()

	res, err := sess.ListPrompts(ctx, nil)
	if err != nil {
		t.Fatalf("list prompts: %v", err)
	}
	names := map[string]*sdk.Prompt{}
	for _, p := range res.Prompts {
		names[p.Name] = p
	}
	for _, want := range []string{PromptIncidentOpen, PromptIncidentClose} {
		p, ok := names[want]
		if !ok {
			t.Fatalf("prompt %q not listed; got %v", want, names)
		}
		if p.Description == "" && want == PromptIncidentOpen {
			t.Fatalf("prompt %q has no description", want)
		}
		if len(p.Arguments) == 0 {
			t.Fatalf("prompt %q declares no arguments", want)
		}
	}

	open, err := sess.GetPrompt(ctx, &sdk.GetPromptParams{
		Name:      PromptIncidentOpen,
		Arguments: map[string]string{"window": "5m", "target": "flare.example.com", "ttl": "90s"},
	})
	if err != nil {
		t.Fatalf("get open prompt: %v", err)
	}
	openBody := promptText(t, open)
	for _, want := range []string{
		"queries.stats", "policies.preview", "collateral_risk", `ttl="90s"`,
		"policies.test", "verified_blocking", "policy.expired", "admin", "respond",
		PromptIncidentClose,
	} {
		if !strings.Contains(openBody, want) {
			t.Fatalf("open prompt does not mention %q:\n%s", want, openBody)
		}
	}
	if strings.Contains(openBody, "ttl=\"30m\"") {
		t.Fatalf("open prompt ignored the caller's ttl:\n%s", openBody)
	}

	closeRes, err := sess.GetPrompt(ctx, &sdk.GetPromptParams{
		Name:      PromptIncidentClose,
		Arguments: map[string]string{"policy_id": "pol_abc", "name": "flare.example.com"},
	})
	if err != nil {
		t.Fatalf("get close prompt: %v", err)
	}
	closeBody := promptText(t, closeRes)
	for _, want := range []string{"pol_abc", "policy.expired", "audit.verify", "revert", "403"} {
		if !strings.Contains(closeBody, want) {
			t.Fatalf("close prompt does not mention %q:\n%s", want, closeBody)
		}
	}

	// A close without a policy id is the caller's mistake, and it must be an error rather
	// than a prompt that silently closes nothing.
	if _, err := sess.GetPrompt(ctx, &sdk.GetPromptParams{Name: PromptIncidentClose}); err == nil {
		t.Fatal("close prompt accepted an empty policy_id")
	}
}

func promptText(t *testing.T, res *sdk.GetPromptResult) string {
	t.Helper()
	if len(res.Messages) == 0 {
		t.Fatal("prompt returned no messages")
	}
	var b strings.Builder
	for _, m := range res.Messages {
		tc, ok := m.Content.(*sdk.TextContent)
		if !ok {
			t.Fatalf("prompt message content is %T, want text", m.Content)
		}
		b.WriteString(tc.Text)
	}
	return b.String()
}

// TestIncidentPromptsMatchWhatTheRoutesReturn pins the sentences the prompts use to tell an agent
// what to expect against what the routes return. An expired temporary policy reads "expired" — the
// derivation is applied when the policy is served, not when it is written — and policies.test
// reports its verdict in its own "state" field, not in an "enforcement" object. A temporary policy
// without an incident id is refused, so the argument that carries it cannot promise a default.
// A prompt that names a field nobody returns, or a state the read never produces, sends an agent
// looking for evidence that is not there.
func TestIncidentPromptsMatchWhatTheRoutesReturn(t *testing.T) {
	open, err := renderIncidentOpen(nil)
	if err != nil {
		t.Fatalf("render open: %v", err)
	}
	close_, err := renderIncidentClose(map[string]string{"policy_id": "pol_test"})
	if err != nil {
		t.Fatalf("render close: %v", err)
	}
	if strings.Contains(close_, "reading active") {
		t.Fatalf("close prompt tells the agent an expired policy reads active:\n%s", close_)
	}
	if !strings.Contains(close_, "state reading expired") {
		t.Fatalf("close prompt does not state the state an expired policy reads:\n%s", close_)
	}
	if strings.Contains(close_, "enforcement.state no longer") {
		t.Fatalf("close prompt names a field policies.test does not return:\n%s", close_)
	}
	if !strings.Contains(close_, "the test's own state") {
		t.Fatalf("close prompt does not name the field policies.test answers in:\n%s", close_)
	}
	var incidentArg string
	for _, p := range PromptCatalog() {
		if p.Name != PromptIncidentOpen {
			continue
		}
		for _, a := range p.Arguments {
			if a.Name == "incident_id" {
				incidentArg = a.Description
			}
		}
	}
	if !strings.Contains(incidentArg, "Required") {
		t.Fatalf("incident_id argument does not say it is required for a ttl: %q (open prompt:\n%s)", incidentArg, open)
	}

	// Both bodies are the guidance an agent follows while the incident is open, so they are
	// checked the same way: no field the test route does not answer, and no call the server
	// does not offer. A prompt that names either sends the agent somewhere with nothing behind
	// it, and the agent reads the empty result as an answer.
	known := make(map[string]bool, len(Catalog()))
	for _, tl := range Catalog() {
		known[tl.Name] = true
	}
	// Dotted names that are not tools, and why each one is legitimate in a prompt body: a result
	// field the agent reads, an event kind it waits for, and the prompt it is told to call next.
	// Anything else in this shape has to be a tool, so a new citation forces this decision.
	notTools := map[string]string{
		"observed.rcode": "a field of the probe's result",
		"policy.expired": "an event kind",
		"incident.open":  "a prompt name",
		"incident.close": "a prompt name",
	}
	// The scan looks at the bodies as written, not only at backticked spans: the incident prompts
	// cite tools in running prose, so a guard that only reads backticks can never fire on them.
	token := regexp.MustCompile(`[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*`)
	citedTools := 0
	for name, body := range map[string]string{"open": open, "close": close_} {
		if strings.Contains(body, "enforcement.") {
			t.Fatalf("%s prompt names enforcement.*, but the test route answers a top-level state:\n%s", name, body)
		}
		for _, tok := range token.FindAllString(body, -1) {
			if known[tok] {
				citedTools++
				continue
			}
			if _, ok := notTools[tok]; ok {
				continue
			}
			t.Fatalf("%s prompt names %q, which is neither a tool the server offers nor a known result field, event kind or prompt name:\n%s", name, tok, body)
		}
	}
	if citedTools < 6 {
		t.Fatalf("the scan found only %d tool citations across both bodies, so it is not reading them", citedTools)
	}
	for _, want := range []string{"observed.rcode", "verified_blocking"} {
		if !strings.Contains(open, want) {
			t.Fatalf("open prompt does not name %q as the verification's result:\n%s", want, open)
		}
	}
	if !regexp.MustCompile(`(?i)repeat`).MatchString(open) {
		t.Fatalf("open prompt does not tell the agent to repeat a probe taken before the block reached the engine:\n%s", open)
	}
}
