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

// ListAudit pages entries with every filter the wire accepts applied where the rows are, so
// the cursor is the last seq returned and a filtered listing pages exactly like an
// unfiltered one.
func (s *auditService) ListAudit(ctx context.Context, f audit.Filter) (audit.Page, error) {
	if _, err := s.authorize(ctx, op{action: "audit.list", objectType: "audit", need: ScopeRead}); err != nil {
		return audit.Page{}, err
	}
	limit := s.limit(f.Limit)
	// The filter is the store's, not this layer's: the entries that come back already match
	// every field, so the page is filled from the first matching entries the cursor can
	// reach and one extra entry is the whole "is there a next page" probe.
	raw, err := s.deps.Audit.ListAudit(ctx, storage.AuditListFilter{
		ActorID:    f.ActorID,
		Action:     f.Action,
		ObjectType: f.ObjectType,
		ObjectID:   f.ObjectID,
		Outcome:    f.Outcome,
		From:       f.From,
		To:         f.To,
		Cursor:     f.Cursor,
	}, limit+1)
	if err != nil {
		return audit.Page{}, Internal(err.Error())
	}
	page := audit.Page{Entries: []audit.Entry{}}
	for _, e := range raw {
		if len(page.Entries) == limit {
			page.Next = strconv.FormatInt(page.Entries[len(page.Entries)-1].Seq, 10)
			break
		}
		page.Entries = append(page.Entries, e)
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

// VerifyChain walks the chain and reports the first broken link, and which chain start it
// verified from.
//
// A chain that was pruned begins at an anchor rather than at genesis. Checking it against the
// empty hash would report every pruned log as broken; taking the first retained row's own
// prev_hash as the start would report every pruned log as intact, including one whose rows
// were deleted with no anchor at all. So the check reads the anchors and requires the first
// retained entry to name the newest anchor's hash, after verifying the anchor chain itself.
// The answer carries the start it used, because "intact from genesis" and "intact from a
// prune" are different claims.
func (s *auditService) VerifyChain(ctx context.Context, from, to string) (audit.ChainCheck, error) {
	if _, err := s.authorize(ctx, op{action: "audit.verify", objectType: "audit", need: ScopeRead}); err != nil {
		return audit.ChainCheck{}, err
	}
	entries, err := s.deps.Audit.AuditRange(ctx, from, to)
	if err != nil {
		return audit.ChainCheck{}, Internal(err.Error())
	}
	check := audit.ChainCheck{
		From:      from,
		To:        to,
		Entries:   len(entries),
		CheckedAt: s.now().Format(time.RFC3339),
	}
	start, broken, intact := s.verifyChainFrom(ctx, entries, from)
	check.Start, check.BrokenAt, check.Intact = &start, broken, intact
	if from == "" && len(entries) > 0 {
		check.From = entries[0].ID
	}
	if to == "" && len(entries) > 0 {
		check.To = entries[len(entries)-1].ID
	}
	return check, nil
}

// verifyChainFrom chooses the claim the check can honestly make. A whole-chain check reads the
// anchors and verifies from the newest one; a bounded range can only say its rows agree with
// each other, because the rows before it were not read.
func (s *auditService) verifyChainFrom(ctx context.Context, entries []audit.Entry, from string) (audit.ChainStart, string, bool) {
	if from != "" {
		// The range's first row names a predecessor that is outside the range. Continuity
		// inside the range is checkable; the link into what came before is not, unless the
		// predecessor happens to be the pruned prefix's last row.
		anchors, err := s.deps.Audit.AuditAnchors(ctx)
		if err != nil {
			return audit.ChainStart{Kind: "range"}, "", false
		}
		if len(entries) == 0 {
			return audit.ChainStart{Kind: "range"}, "", true
		}
		if len(anchors) > 0 && entries[0].PrevHash != nil && *entries[0].PrevHash == anchors[len(anchors)-1].Hash {
			_, broken, intact := audit.VerifyChainFrom(entries, anchors)
			return audit.ChainStart{Kind: "range"}, broken, intact
		}
		var start audit.Hash
		if entries[0].PrevHash != nil {
			start = *entries[0].PrevHash
		}
		broken, intact := audit.VerifyChainFromEntries(start, entries)
		return audit.ChainStart{Kind: "range"}, broken, intact
	}
	anchors, err := s.deps.Audit.AuditAnchors(ctx)
	if err != nil {
		return audit.ChainStart{Kind: "genesis"}, "", false
	}
	return audit.VerifyChainFrom(entries, anchors)
}
