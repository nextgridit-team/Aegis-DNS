package mcp

import (
	"context"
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
