package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/detection"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// FindingStore is the findings repository: what a detection pass writes and triage reads.
// The write path a pass owns (creating and merging findings) is deliberately absent — the
// store is the seam the read and triage surfaces share, and the pass that produces findings
// holds the store directly, the way the retention sweep does.
type FindingStore interface {
	ListFindings(ctx context.Context, f storage.FindingFilter) ([]storage.FindingRow, error)
	GetFinding(ctx context.Context, id string) (storage.FindingRow, error)
	SetFindingStatus(ctx context.Context, id, status string, at time.Time) (storage.FindingRow, error)
	FindingMarkStore
}

// FindingService is the triage surface. Reads are read scope like every other listing;
// the status change is respond — acknowledging or closing a finding is incident response
// on evidence, weaker than the temporary blocking a respond credential can already do.
type FindingService interface {
	// ListFindings [read] [scope: read] pages findings newest behaviour first.
	ListFindings(ctx context.Context, f FindingFilter) (FindingPage, error)
	// GetFinding [read] [scope: read] returns one finding, including whether the query log
	// still holds the rows its window summarises.
	GetFinding(ctx context.Context, id string) (storage.FindingRow, error)
	// SetFindingStatus [mutate] [scope: respond] acknowledges or closes one finding. A
	// close must say why; a closed finding is refused, because it is immutable history.
	SetFindingStatus(ctx context.Context, id string, d FindingStatusChange) (storage.FindingRow, error)
	// MarkFindingExpected [mutate] [scope: admin] closes a finding and keeps its detector from
	// opening another about the same client and domain, up to its severity, until the mark
	// expires. It is admin because it hides behaviour for weeks: a responder's credential, or
	// an agent misled by the names it reads, must not be able to silence a detector.
	MarkFindingExpected(ctx context.Context, id string, e FindingExpectation) (storage.FindingMark, error)
	// ListExpectedFindings [read] [scope: read] pages the valid marks with what each one hid.
	ListExpectedFindings(ctx context.Context, f FindingMarkFilter) (FindingMarkPage, error)
	// RemoveExpectedFinding [mutate] [scope: respond] ends a mark early. It only brings
	// behaviour back into view, so it needs less than setting one.
	RemoveExpectedFinding(ctx context.Context, id string) error
}

// FindingFilter narrows a findings listing. The fields are the route table's filters with
// domain and severity added: reads the issue asked for and the query log set precedent for.
// Since and Until bound the behaviour window by last_seen, because a listing is triage over
// what is happening now, not over when a finding was first opened.
type FindingFilter struct {
	Detector string    `json:"detector,omitempty"`
	ClientID string    `json:"client_id,omitempty"`
	Status   string    `json:"status,omitempty"`
	Domain   string    `json:"domain,omitempty"`
	Severity string    `json:"severity,omitempty"`
	Since    time.Time `json:"since,omitempty"`
	Until    time.Time `json:"until,omitempty"`
	Cursor   string    `json:"cursor,omitempty"`
	Limit    int       `json:"limit,omitempty"`
}

// FindingStatusChange is one triage decision. Status is "acknowledged" or "closed"; a close
// must carry a note, because "an operator ended this finding" without a why is a row an
// operator reading the history cannot act on. An acknowledge carries its note when there is
// one and is silent otherwise — the transition's record is the audit entry, not a column.
type FindingStatusChange struct {
	Status string `json:"status"`
	Note   string `json:"note,omitempty"`
}

// FindingRow is one finding as the service layer hands it to a reader: the store's row, named
// here so a view can hold the type without reaching past the service layer into the store's
// own package.
type FindingRow = storage.FindingRow

// FindingPage is one page of findings. The row is the storage row: its wire shape is the
// finding itself, and a second copy here would only drift from it.
type FindingPage struct {
	Findings []FindingRow `json:"findings"`
	Next     string       `json:"next,omitempty"`
}

// FindingClosedEvent is the payload of finding.closed: which finding ended, why — quiet or
// operator — and when. It is the detection pass's own structure, aliased here so the
// operator's close and the quiet close a pass publishes are one payload, written once,
// instead of two copies that could drift on the wire.
type FindingClosedEvent = detection.FindingClosedEvent

type findingService struct{ base }

// findingsStore fails closed on a process wired without a findings store: the reads answer
// "not configured" rather than an empty page, because an empty findings page and an
// unbacked one are different facts.
func (s *findingService) findingsStore() (FindingStore, error) {
	if s.deps.Findings == nil {
		return nil, Internal("findings are not configured")
	}
	return s.deps.Findings, nil
}

func (s *findingService) ListFindings(ctx context.Context, f FindingFilter) (FindingPage, error) {
	if _, err := s.authorize(ctx, op{action: "finding.list", objectType: "finding", need: ScopeRead}); err != nil {
		return FindingPage{}, err
	}
	fstore, err := s.findingsStore()
	if err != nil {
		return FindingPage{}, err
	}
	limit := s.limit(f.Limit)
	rows, err := fstore.ListFindings(ctx, storage.FindingFilter{
		Detector: f.Detector, ClientID: f.ClientID, Status: f.Status, Domain: f.Domain,
		Severity: f.Severity, Since: f.Since, Until: f.Until,
		Cursor: f.Cursor, Limit: limit + 1,
	})
	if err != nil {
		return FindingPage{}, Internal(err.Error())
	}
	page := FindingPage{Findings: []storage.FindingRow{}}
	for _, row := range rows {
		if len(page.Findings) == limit {
			// One row past the page: it is only here to say the page continues.
			page.Next = storage.FindingCursor(page.Findings[limit-1])
			break
		}
		page.Findings = append(page.Findings, row)
	}
	return page, nil
}

func (s *findingService) GetFinding(ctx context.Context, id string) (storage.FindingRow, error) {
	if _, err := s.authorize(ctx, op{action: "finding.get", objectType: "finding", objectID: id, need: ScopeRead}); err != nil {
		return storage.FindingRow{}, err
	}
	fstore, err := s.findingsStore()
	if err != nil {
		return storage.FindingRow{}, err
	}
	row, err := fstore.GetFinding(ctx, id)
	if errors.Is(err, storage.ErrNoFinding) {
		return storage.FindingRow{}, NotFound("finding", id)
	}
	if err != nil {
		return storage.FindingRow{}, Internal(err.Error())
	}
	return row, nil
}

// validate checks a triage decision against the lifecycle. Acknowledging says "seen" and
// needs nothing else; a close must say why, because "an operator ended this finding"
// without a why is a row an operator reading the history cannot act on.
func (d FindingStatusChange) validate() error {
	switch d.Status {
	case storage.FindingAcknowledged:
		return nil
	case storage.FindingClosed:
		if strings.TrimSpace(d.Note) == "" {
			return Invalid("note", "closing a finding must say why")
		}
		return nil
	default:
		return Invalid("status", "a finding may be set to acknowledged or closed")
	}
}

func (s *findingService) SetFindingStatus(ctx context.Context, id string, d FindingStatusChange) (storage.FindingRow, error) {
	o := op{action: "finding.set_status", objectType: "finding", objectID: id, need: ScopeRespond}
	p, err := s.authorize(ctx, o)
	if err != nil {
		return storage.FindingRow{}, err
	}
	if err := d.validate(); err != nil {
		return storage.FindingRow{}, err
	}
	fstore, err := s.findingsStore()
	if err != nil {
		return storage.FindingRow{}, err
	}
	row, err := fstore.SetFindingStatus(ctx, id, d.Status, s.now())
	if err != nil {
		return storage.FindingRow{}, findingStatusProblem(id, err)
	}
	if err := s.recordStatusChange(ctx, p, o, d, row); err != nil {
		return storage.FindingRow{}, err
	}
	return row, nil
}

// findingStatusProblem maps the store's refusal to the problem the caller reads: a finding
// nobody stored, a finding the lifecycle has finished, or a store that could not answer.
func findingStatusProblem(id string, err error) *Error {
	switch {
	case errors.Is(err, storage.ErrNoFinding):
		return NotFound("finding", id)
	case errors.Is(err, storage.ErrFindingClosed):
		return Conflict("finding " + id + " is closed; a closed finding cannot change status")
	default:
		return Internal(err.Error())
	}
}

// recordStatusChange writes what the decision did. The audit entry is the record; a close
// also publishes finding.closed so a reader of the bus hears the triage.
func (s *findingService) recordStatusChange(ctx context.Context, p Principal, o op, d FindingStatusChange, row storage.FindingRow) error {
	reason := "acknowledged"
	if d.Status == storage.FindingClosed {
		reason = "closed: " + strings.TrimSpace(d.Note)
	}
	if err := s.auditResult(ctx, p, o, audit.OutcomeAllowed, reason); err != nil {
		return err
	}
	if d.Status != storage.FindingClosed {
		return nil
	}
	s.announceClose(row.ID)
	return nil
}
