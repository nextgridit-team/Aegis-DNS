package app

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// AuditService exposes the append-only log. There is deliberately no Append method on the
// interface: only the service layer writes entries, as a side effect of the operation being
// audited.
type AuditService interface {
	// ListAudit [read] [scope: read] pages entries newest-first.
	ListAudit(ctx context.Context, f audit.Filter) (audit.Page, error)
	// GetAudit [read] [scope: read] returns one entry.
	GetAudit(ctx context.Context, id string) (audit.Entry, error)
	// VerifyChain [read] [scope: read] verifies hash continuity over a range and reports
	// the first broken link.
	VerifyChain(ctx context.Context, from, to string) (audit.ChainCheck, error)
}

type auditService struct{ base }

// op describes one audited operation. It is what makes a denial self-describing: the entry
// names the action that was refused and the object it would have touched.
type op struct {
	action     string
	objectType string
	objectID   string
	need       Scope
}

// authorize resolves the caller and checks the required scope. A denial is written to the
// audit chain before it is returned, because "the agent tried and was refused" is exactly
// the fact an operator needs after an incident.
func (b base) authorize(ctx context.Context, o op) (Principal, error) {
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return Principal{}, Unauthenticated("no authenticated principal on the request")
	}
	if !p.HasScope(o.need) {
		_, _ = b.record(ctx, p, o, audit.OutcomeDenied, "credential lacks the required scope")
		return p, Forbidden(string(o.need))
	}
	return p, nil
}

// record appends one audit entry for a state-changing call.
func (b base) record(ctx context.Context, p Principal, o op, outcome, reason string) (audit.Entry, error) {
	call := CallFrom(ctx)
	transport := p.Transport
	if transport == "" {
		transport = "system"
	}
	kind := "agent"
	if p.TokenID == "" && p.AgentID == "" {
		kind = "system"
	}
	e := audit.Entry{
		ID:         b.id("aud"),
		At:         b.now(),
		ActorID:    p.AgentID,
		ActorKind:  kind,
		TokenID:    p.TokenID,
		RemoteAddr: auditRemoteAddr(p),
		Transport:  transport,
		Scope:      string(o.need),
		Route:      call.Route,
		Method:     call.Method,
		Action:     o.action,
		ObjectType: o.objectType,
		ObjectID:   o.objectID,
		Outcome:    outcome,
		Reason:     reason,
	}
	return b.deps.Audit.AppendAudit(ctx, e)
}

// auditRemoteAddr is what the audit entry may say about the peer. A valid address is the one
// the transport observed. A stdio session has no peer at all, so it carries the explicit label
// "stdio" rather than an address nobody saw. Everything else (system work with no request
// behind it) has nothing to record, and the field is omitted.
func auditRemoteAddr(p Principal) string {
	if p.RemoteIP.IsValid() {
		return p.RemoteIP.String()
	}
	if p.Transport == "mcp-stdio" {
		return "stdio"
	}
	return ""
}

// auditResult appends an entry after a mutating call. A failure to write the audit entry is
// returned to the caller: the operation happened, but its record did not, and a caller that
// is told "ok" while the log has a hole has been misled.
func (b base) auditResult(ctx context.Context, p Principal, o op, outcome, reason string) error {
	if _, err := b.record(ctx, p, o, outcome, reason); err != nil {
		return Internal("the operation completed but its audit entry could not be written: " + err.Error())
	}
	return nil
}

// ListAudit pages entries. Actor and outcome filters are applied to the fetched page; the
// cursor is the last seq returned, so an unfiltered listing pages exactly.
func (s *auditService) ListAudit(ctx context.Context, f audit.Filter) (audit.Page, error) {
	if _, err := s.authorize(ctx, op{action: "audit.list", objectType: "audit", need: ScopeRead}); err != nil {
		return audit.Page{}, err
	}
	limit := s.limit(f.Limit)
	raw, err := s.deps.Audit.ListAudit(ctx, f.Cursor, limit+1)
	if err != nil {
		return audit.Page{}, Internal(err.Error())
	}
	page := audit.Page{Entries: []audit.Entry{}}
	for _, e := range raw {
		if f.ActorID != "" && e.ActorID != f.ActorID {
			continue
		}
		if f.Outcome != "" && e.Outcome != f.Outcome {
			continue
		}
		if f.Action != "" && e.Action != f.Action {
			continue
		}
		page.Entries = append(page.Entries, e)
		if len(page.Entries) == limit {
			break
		}
	}
	if len(page.Entries) == limit {
		page.Next = strconv.FormatInt(page.Entries[len(page.Entries)-1].Seq, 10)
	}
	return page, nil
}

// GetAudit returns one entry.
func (s *auditService) GetAudit(ctx context.Context, id string) (audit.Entry, error) {
	if _, err := s.authorize(ctx, op{action: "audit.get", objectType: "audit", objectID: id, need: ScopeRead}); err != nil {
		return audit.Entry{}, err
	}
	e, err := s.deps.Audit.GetAudit(ctx, id)
	if errors.Is(err, storage.ErrNoAuditEntry) {
		return audit.Entry{}, NotFound("audit entry", id)
	}
	if err != nil {
		return audit.Entry{}, Internal(err.Error())
	}
	return e, nil
}

// VerifyChain walks the chain and reports the first broken link.
func (s *auditService) VerifyChain(ctx context.Context, from, to string) (audit.ChainCheck, error) {
	if _, err := s.authorize(ctx, op{action: "audit.verify", objectType: "audit", need: ScopeRead}); err != nil {
		return audit.ChainCheck{}, err
	}
	entries, err := s.deps.Audit.AuditRange(ctx, from, to)
	if err != nil {
		return audit.ChainCheck{}, Internal(err.Error())
	}
	broken, intact := audit.VerifyChain(entries)
	check := audit.ChainCheck{
		From:      from,
		To:        to,
		Entries:   len(entries),
		Intact:    intact,
		BrokenAt:  broken,
		CheckedAt: s.now().Format(time.RFC3339),
	}
	if from == "" && len(entries) > 0 {
		check.From = entries[0].ID
	}
	if to == "" && len(entries) > 0 {
		check.To = entries[len(entries)-1].ID
	}
	return check, nil
}
