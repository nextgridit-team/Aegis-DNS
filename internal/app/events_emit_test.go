package app_test

import (
	"encoding/json"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// TestEnforcementEventsFireOnceWithGeneration is the operator-visibility guard: applying,
// reverting and removing a policy each put the fact on the event stream exactly once, and the
// event names the generation it is about. Removing the publishEvent calls leaves the stream
// silent while enforcement moves, which is the defect this test exists to catch.
func TestEnforcementEventsFireOnceWithGeneration(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/policies")

	// Apply: approving the policy compiles a generation, and that generation is announced once.
	before := h.bus.Latest()
	pol := h.activePolicy(t, policy.PolicySpec{
		Name: "visible", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{Pattern: "visible.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	})
	evs := since(t, h, before)
	if len(evs) != 1 || evs[0].Type != events.TypePolicyPublished {
		t.Fatalf("apply events = %+v, want one policy.published", evs)
	}
	var published struct {
		Generation uint64 `json:"generation"`
		Cause      string `json:"cause"`
	}
	if err := json.Unmarshal(evs[0].Payload, &published); err != nil {
		t.Fatalf("decode published payload: %v", err)
	}
	if published.Generation == 0 || published.Cause != "apply" {
		t.Fatalf("policy.published = %+v, want a generation and cause apply", published)
	}
	appliedGeneration := published.Generation

	// A publish with nothing new to say is not an event: the stream announces changes, not calls.
	before = h.bus.Latest()
	if _, err := h.services.Intelligence.Publish(ctx); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if evs = since(t, h, before); len(evs) != 0 {
		t.Fatalf("unchanged publish emitted %+v, want nothing", evs)
	}

	// Remove: a publication that lands and a policy.deleted, both naming the new generation.
	before = h.bus.Latest()
	if err := h.services.Policies.DeletePolicy(ctx, pol.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	evs = since(t, h, before)
	if len(evs) != 2 {
		t.Fatalf("delete events = %+v, want one publication and one deletion", evs)
	}
	if evs[0].Type != events.TypePolicyPublished || evs[1].Type != events.TypePolicyDeleted {
		t.Fatalf("delete events = %s, %s; want %s, %s", evs[0].Type, evs[1].Type,
			events.TypePolicyPublished, events.TypePolicyDeleted)
	}
	var deleted struct {
		PolicyID   string `json:"policy_id"`
		Generation uint64 `json:"generation"`
		Cause      string `json:"cause"`
	}
	if err := json.Unmarshal(evs[1].Payload, &deleted); err != nil {
		t.Fatalf("decode deleted payload: %v", err)
	}
	if deleted.PolicyID != pol.ID || deleted.Cause != "delete" {
		t.Fatalf("policy.deleted = %+v, want %q and cause delete", deleted, pol.ID)
	}
	var deletePub struct {
		Generation uint64 `json:"generation"`
		Cause      string `json:"cause"`
	}
	if err := json.Unmarshal(evs[0].Payload, &deletePub); err != nil {
		t.Fatalf("decode delete publication: %v", err)
	}
	if deletePub.Cause != "delete" || deletePub.Generation != deleted.Generation {
		t.Fatalf("delete publication = %+v, deletion names generation %d", deletePub, deleted.Generation)
	}

	// Revert: one policy.reverted naming both generations.
	before = h.bus.Latest()
	report, err := h.services.Policies.RevertRuleset(ctx, appliedGeneration)
	if err != nil {
		t.Fatalf("revert: %v", err)
	}
	evs = since(t, h, before)
	if len(evs) != 1 || evs[0].Type != events.TypePolicyReverted {
		t.Fatalf("revert events = %+v, want one policy.reverted", evs)
	}
	var reverted struct {
		From  uint64 `json:"from_generation"`
		To    uint64 `json:"to_generation"`
		Cause string `json:"cause"`
	}
	if err := json.Unmarshal(evs[0].Payload, &reverted); err != nil {
		t.Fatalf("decode reverted payload: %v", err)
	}
	if reverted.From != report.FromGeneration || reverted.To != report.ToGeneration {
		t.Fatalf("policy.reverted = %+v, want %d -> %d", reverted, report.FromGeneration, report.ToGeneration)
	}
	if reverted.Cause != "revert" {
		t.Fatalf("policy.reverted cause = %q, want revert", reverted.Cause)
	}
}

func since(t *testing.T, h *harness, after uint64) []events.Event {
	t.Helper()
	evs, _ := h.bus.Since(after)
	return evs
}
