package mcp

import (
	"context"
	"encoding/json"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// The evidence tool sits in its own file because the registry is at its size ceiling again;
// the seam is the object the tool acts on, the same grouping the catalog's order uses. The
// entry is unchanged in shape and copy from the registry it was split out of.

// evidenceTools declares the evidence intake surface: one mutation, the same one the REST
// route carries, in the satellite scope that implies nothing.
func evidenceTools() []*tool {
	return []*tool{
		evidenceSubmitTool(),
	}
}

func evidenceSubmitTool() *tool {
	return &tool{
		Name: "evidence.submit", Title: "Submit external evidence",
		Description: "Submit a batch of records from an external system - an EDR, a firewall, a WAF - for the finding-side correlation. Each record names what it saw, when its own clock says it saw it, and the typed values it names (a client, a domain, a host, an address, a URL). The response carries one verdict per record: accepted, duplicate (the pair of source and source_event_id is already held) or refused with the field that failed. A record that is refused does not sink the batch; a resend of a held pair stores nothing.",
		Scope:       app.ScopeEvidence,
		Mutating:    true,
		Service:     "Evidence.SubmitEvidence",
		Schema: object(map[string]any{
			"records": map[string]any{
				"type":        "array",
				"minItems":    1,
				"description": "The batch, one record per event. The service bounds its size.",
				"items": object(map[string]any{
					"source":          enumOf("The system class the record came from.", "edr", "firewall", "waf"),
					"source_event_id": str("The record's id in the source system. The pair (source, source_event_id) is the intake key: a resend of a held pair answers duplicate."),
					"time":            str("The source's RFC 3339 timestamp for the event. Kept as the record says, not corrected to the receiving clock."),
					"type":            enumOf("What the source did.", "alert", "block", "observe"),
					"severity":        enumOf("The source's own severity.", "low", "medium", "high"),
					"entities": map[string]any{
						"type":        "array",
						"minItems":    1,
						"description": "The typed values the record names. Each is stored in canonical form, so the same endpoint always stores the same value.",
						"items": object(map[string]any{
							"type":  enumOf("What the value names. A client is resolved against this deployment's bindings at intake and stamped, never recomputed at read.", "client", "domain", "host", "address", "url"),
							"value": str("The value itself: an address or binding id for client, a name for domain or host, an IP for address, an absolute http or https URL for url."),
						}, "type", "value"),
					},
				}, "source", "source_event_id", "time", "type", "severity", "entities"),
			},
		}, "records"),
		Call: func(ctx context.Context, s *app.Services, raw json.RawMessage) (any, error) {
			var in struct {
				Records []app.EvidenceRecord `json:"records"`
			}
			if err := args(raw, &in); err != nil {
				return nil, err
			}
			return s.Evidence.SubmitEvidence(ctx, in.Records)
		},
	}
}
