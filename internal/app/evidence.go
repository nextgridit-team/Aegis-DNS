package app

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// EvidenceService is the external-evidence intake: the surface that accepts what other
// systems saw, stamps it against this deployment's bindings, and stores it for the
// finding-side correlation. It is deliberately small - one submit - because the design
// grants no listing, no update and no delete: the source of truth for a record stays with
// the system that produced it, and this product only ever reads what it holds back as
// context for its own findings.
type EvidenceService interface {
	// SubmitEvidence [mutate] [scope: evidence] accepts one batch of records from one
	// submitter. Every record gets its own verdict in one response: a record another
	// submitter mis-authored does not sink the rest of the batch, and a resend of a
	// stored pair answers duplicate rather than storing a second row.
	SubmitEvidence(ctx context.Context, records []EvidenceRecord) (EvidenceBatchResult, error)
}

// EvidenceRecord is one submitted record, as it arrives on the wire. Every field is
// bounded or enumerated at the boundary; there is no free text, so there is no place for
// opaque bytes to hide.
type EvidenceRecord struct {
	// Source names the system class the record came from: edr, firewall or waf. It is
	// validated, not trusted - the pair (source, source_event_id) is the intake key, so
	// the value decides what a resend deduplicates against.
	Source string `json:"source"`
	// EventID is the record's id in the source system. Empty is refused: without it a
	// resend becomes a second row and a delete never matches anything.
	EventID string `json:"source_event_id"`
	// Time is the source's RFC3339 timestamp for the event. It is kept as the record
	// says, not corrected to the receiving clock, so correlation can tell "the EDR saw
	// it at 09:00" from "we heard about it at 09:05".
	Time string `json:"time"`
	// Type is what the source did: alert, block or observe.
	Type string `json:"type"`
	// Severity is the source's own severity: low, medium or high.
	Severity string `json:"severity"`
	// Entities are the typed values the record names: a client, a domain, a host, an
	// address or a URL. Each one is parsed to its canonical form before it is stored, so
	// the same endpoint always stores the same value and a join never misses for form's
	// sake.
	Entities []EvidenceEntity `json:"entities"`
}

// EvidenceEntity is one typed value as submitted.
type EvidenceEntity struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// EvidenceRecordResult is one record's verdict. Refused records carry a code, the field
// that failed and a detail that says what to fix; accepted records carry the stored id
// so a submitter can cite the record later; duplicates carry the stored id they matched.
type EvidenceRecordResult struct {
	Index   int    `json:"index"`
	Verdict string `json:"verdict"`
	ID      string `json:"id,omitempty"`
	Code    string `json:"code,omitempty"`
	Field   string `json:"field,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// EvidenceBatchResult is the one-response answer for a whole batch.
type EvidenceBatchResult struct {
	Results    []EvidenceRecordResult `json:"results"`
	Accepted   int                    `json:"accepted"`
	Duplicates int                    `json:"duplicates"`
	Refused    int                    `json:"refused"`
}

// Wire limits. The event id and every entity value are bounded so a record is always a
// bounded number of bounded strings; the URL bound is wider because the value carries a
// path and query, and it is still a bound.
const (
	evidenceEventIDLimit = 255
	evidenceValueLimit   = 255
	evidenceURLLimit     = 512
)

// evidenceVerdicts, one per outcome, named once so the wire contract is a constant.
const (
	evidenceAccepted  = "accepted"
	evidenceDuplicate = "duplicate"
	evidenceRefused   = "refused"
)

// EvidencePolicy is the operator-set shape of the intake. The limits exist to keep the
// intake a bounded surface: a submitter cannot store an unbounded batch, widen a record
// with unbounded entities, or hold the endpoint with an unbounded stream.
type EvidencePolicy struct {
	// MaxBatch is the most records one request may carry.
	MaxBatch int
	// MaxEntities is the most typed values one record may name.
	MaxEntities int
	// RatePerMinute is the per-credential sustained intake rate, in records.
	RatePerMinute int
	// ClockSkew is how far ahead of the receiving clock a source timestamp may run
	// before the record is refused as not-yet-real.
	ClockSkew time.Duration
	// CorrelationTolerance is how far an evidence record may sit from a finding's
	// detection time and still count as context. The intake stamps it on every event it
	// publishes so subscribers apply one number, not their own.
	CorrelationTolerance time.Duration
}

// DefaultEvidencePolicy is what a deployment that configures nothing gets: the shipped
// bounds, named once so the flag defaults, the status read and the tests quote one
// constant.
func DefaultEvidencePolicy() EvidencePolicy {
	return EvidencePolicy{}.withDefaults()
}

// withDefaults fills the unset fields with the shipped values, so a process that wires no
// policy gets the documented one rather than a zero that refuses everything.
func (p EvidencePolicy) withDefaults() EvidencePolicy {
	if p.MaxBatch <= 0 {
		p.MaxBatch = 100
	}
	if p.MaxEntities <= 0 {
		p.MaxEntities = 8
	}
	if p.RatePerMinute <= 0 {
		p.RatePerMinute = 600
	}
	if p.ClockSkew <= 0 {
		p.ClockSkew = 5 * time.Minute
	}
	if p.CorrelationTolerance <= 0 {
		p.CorrelationTolerance = 15 * time.Minute
	}
	return p
}

// Validate reports whether a policy is self-consistent. The tolerance must not be narrower
// than the skew: a record accepted as on time must also be correlatable.
func (p EvidencePolicy) Validate() error {
	if p.MaxBatch < 1 {
		return fmt.Errorf("evidence max batch %d: at least one record per request", p.MaxBatch)
	}
	if p.MaxEntities < 1 {
		return fmt.Errorf("evidence max entities %d: a record names at least one value", p.MaxEntities)
	}
	if p.RatePerMinute < 1 {
		return fmt.Errorf("evidence rate %d: at least one record per minute", p.RatePerMinute)
	}
	if p.ClockSkew < 0 {
		return fmt.Errorf("evidence clock skew %s: negative", p.ClockSkew)
	}
	if p.CorrelationTolerance < p.ClockSkew {
		return fmt.Errorf("evidence correlation tolerance %s is narrower than the clock skew %s: "+
			"a record accepted as on time must also be correlatable", p.CorrelationTolerance, p.ClockSkew)
	}
	return nil
}

// EvidenceStore is the persistence seam. The intake key is (source, source_event_id) and
// it is enforced by the store, not hoped for by the caller. The lookup by that key exists
// so a duplicate verdict can name the row the pair already holds - the id a submitter
// cites later - rather than the id the refused insert never stored.
type EvidenceStore interface {
	InsertEvidence(ctx context.Context, row storage.EvidenceRow) (bool, error)
	LookupEvidence(ctx context.Context, source, eventID string) (storage.EvidenceRow, bool, error)
}

// ClientResolver resolves one address to the client binding that contains it: the
// most-specific-prefix rule the answer path applies. *dns.ClientIndex implements it, so
// the intake resolves through exactly the index the resolver applies, and a client
// entity stamps the same client the query log would stamp for the same address.
type ClientResolver interface {
	Resolve(addr netip.Addr) dns.ClientResolution
}

// evidenceService is the intake.
type evidenceService struct{ base }

// SubmitEvidence accepts one batch. The order of the checks is the contract:
//
//  1. The caller must hold the evidence scope; a denial is audited by authorize.
//  2. The batch's shape is checked whole: an empty or oversized batch is one refusal,
//     not one per record.
//  3. The rate is spent for the whole batch before any record is parsed, so a refused
//     batch costs the caller nothing and a malformed one cannot be retried for free
//     until the store fills.
//  4. Each record is validated, resolved and stored on its own, and gets its own
//     verdict. A record that fails validation changes nothing; a record that is a
//     duplicate changes nothing; a record that stores is announced on the bus.
func (s *evidenceService) SubmitEvidence(ctx context.Context, records []EvidenceRecord) (EvidenceBatchResult, error) {
	p, err := s.authorize(ctx, op{action: "evidence.submit", objectType: "evidence", need: ScopeEvidence})
	if err != nil {
		return EvidenceBatchResult{}, err
	}
	policy := s.deps.EvidencePolicy.withDefaults()
	if err := checkEvidenceBatch(policy, len(records)); err != nil {
		return EvidenceBatchResult{}, err
	}

	now := s.now()
	if !s.deps.EvidenceLimiter.allow(p, len(records), now) {
		return EvidenceBatchResult{}, s.refuseRate(ctx, p, policy, len(records))
	}

	out := EvidenceBatchResult{Results: make([]EvidenceRecordResult, 0, len(records))}
	for i, r := range records {
		res := s.submitOne(ctx, i, r, policy, now)
		out.Results = append(out.Results, res)
		out.count(res.Verdict)
	}
	if err := s.auditResult(ctx, p, op{action: "evidence.submit", objectType: "evidence"},
		"allowed", fmt.Sprintf("%d records: %d accepted, %d duplicates, %d refused",
			len(records), out.Accepted, out.Duplicates, out.Refused)); err != nil {
		return EvidenceBatchResult{}, err
	}
	return out, nil
}

// checkEvidenceBatch holds the two bounds that belong to the request rather than to any
// record: a batch must carry something, and not more than the cap.
func checkEvidenceBatch(policy EvidencePolicy, n int) error {
	if n == 0 {
		return Invalid("records", "at least one record is required")
	}
	if n > policy.MaxBatch {
		return Invalidf("records", "at most %d records per request; this request carries %d", policy.MaxBatch, n)
	}
	return nil
}

// refuseRate is the spent-rate refusal. It happens as a whole, before anything is parsed
// or stored. The refusal is a counted, audited fact - the status read shows the
// credential's refusals - so a submitter that floods is visible as a counter, never as
// unbounded rows.
func (s *evidenceService) refuseRate(ctx context.Context, p Principal, policy EvidencePolicy, n int) error {
	if err := s.auditResult(ctx, p, op{action: "evidence.submit", objectType: "evidence"},
		"denied", fmt.Sprintf("rate limited: %d records refused", n)); err != nil {
		return err
	}
	return RateLimited(fmt.Sprintf(
		"this credential has spent its evidence intake rate of %d records per minute; "+
			"the batch of %d records was refused without storing anything",
		policy.RatePerMinute, n))
}

// count folds one verdict into the batch totals the response reports.
func (out *EvidenceBatchResult) count(verdict string) {
	switch verdict {
	case evidenceAccepted:
		out.Accepted++
	case evidenceDuplicate:
		out.Duplicates++
	default:
		out.Refused++
	}
}

// submitOne validates, resolves and stores one record. The separation exists because the
// per-record refusal is data, not an error: it names the field and the fix, and the rest
// of the batch proceeds.
func (s *evidenceService) submitOne(ctx context.Context, i int, r EvidenceRecord, policy EvidencePolicy, now time.Time) EvidenceRecordResult {
	row, refusal := s.buildRow(i, r, policy, now)
	if refusal != nil {
		return *refusal
	}
	created, err := s.deps.Evidence.InsertEvidence(ctx, row)
	if err != nil {
		// The store refusing is not a verdict about the record; it is a failure the
		// caller cannot fix, reported as one refused result with the code that says so.
		return EvidenceRecordResult{Index: i, Verdict: evidenceRefused, Code: CodeUnavailable,
			Field:  fmt.Sprintf("records[%d]", i),
			Detail: "the evidence store refused the record: " + err.Error()}
	}
	if !created {
		// The pair is already held. Name the row it holds: the submitter cites this id
		// later, and the id the refused insert generated never existed.
		held, ok, lerr := s.deps.Evidence.LookupEvidence(ctx, row.Source, row.EventID)
		if lerr != nil || !ok {
			// The key is enforced by the table, so this is a store fault on a path that
			// just proved the row exists; report it as the refusal it is.
			return EvidenceRecordResult{Index: i, Verdict: evidenceRefused, Code: CodeUnavailable,
				Field:  fmt.Sprintf("records[%d].source_event_id", i),
				Detail: "the held record for this intake key could not be read back"}
		}
		return EvidenceRecordResult{Index: i, Verdict: evidenceDuplicate, ID: held.ID,
			Code: CodeConflict, Field: fmt.Sprintf("records[%d].source_event_id", i),
			Detail: fmt.Sprintf("a record with source %q and source_event_id %q is already held",
				row.Source, row.EventID)}
	}
	_ = s.publishEvent(events.TypeEvidenceReceived, EvidenceReceivedEvent{ //nolint:errcheck // the row is stored; the bus is a delivery surface, not the record - the audit entry beside it is that record
		ID: row.ID, Source: row.Source, Type: row.Type, Severity: row.Severity,
		Time: row.Time, ClientID: row.ClientID, ClientTag: row.ClientTag,
		CorrelationTolerance: policy.CorrelationTolerance,
		Entities:             entityViews(row.Entities),
	})
	return EvidenceRecordResult{Index: i, Verdict: evidenceAccepted, ID: row.ID}
}

// buildRow validates one submitted record and turns it into the stored row. The client
// resolution is stamped here, at intake, and never recomputed at read: bindings change,
// and re-resolving an old address at read time would silently re-attribute old evidence
// to whichever client holds the address now. An unknown client is a value, not an error
// - the record stores with no stamp.
func (s *evidenceService) buildRow(i int, r EvidenceRecord, policy EvidencePolicy, now time.Time) (storage.EvidenceRow, *EvidenceRecordResult) {
	var row storage.EvidenceRow
	var bad *EvidenceRecordResult
	if row.Source, bad = validateChoice(i, "source", r.Source, "edr", "firewall", "waf"); bad != nil {
		return row, bad
	}
	id, bad := validateEventID(i, r.EventID)
	if bad != nil {
		return row, bad
	}
	row.EventID = id
	at, bad := validateEventTime(i, r.Time, policy, now)
	if bad != nil {
		return row, bad
	}
	row.Time = at
	if row.Type, bad = validateChoice(i, "type", r.Type, "alert", "block", "observe"); bad != nil {
		return row, bad
	}
	if row.Severity, bad = validateChoice(i, "severity", r.Severity, "low", "medium", "high"); bad != nil {
		return row, bad
	}
	if n := len(r.Entities); n < 1 || n > policy.MaxEntities {
		return row, refuseRecord(i, "entities", "a record names at least one and at most %d entities; this one names %d",
			policy.MaxEntities, n)
	}
	row.Entities = make([]storage.EvidenceEntityRow, 0, len(r.Entities))
	for j, e := range r.Entities {
		ent, bad := s.buildEntity(i, j, e)
		if bad != nil {
			return row, bad
		}
		row.Entities = append(row.Entities, ent)
	}

	// The client stamp: the first client entity that resolves wins, because a record
	// that names the same endpoint twice says one client, and the resolution order is
	// the record's own order.
	row.ClientID, row.ClientTag = s.stampClient(r.Entities)
	row.ID = s.id("ev")
	row.StoredAt = now
	return row, nil
}

// validateChoice holds the enumerated fields' one rule: the value must be one of the
// named choices, stored exactly as given. The refusal says which field and which set.
func validateChoice(i int, name, value string, choices ...string) (string, *EvidenceRecordResult) {
	for _, c := range choices {
		if value == c {
			return value, nil
		}
	}
	return "", refuseRecord(i, name, "%s must be one of %s; %q is not", name, orList(choices), value)
}

// orList renders a choice set the way the refusals quote it: "edr, firewall or waf".
func orList(choices []string) string {
	switch len(choices) {
	case 0:
		return ""
	case 1:
		return choices[0]
	case 2:
		return choices[0] + " or " + choices[1]
	default:
		return strings.Join(choices[:len(choices)-1], ", ") + " or " + choices[len(choices)-1]
	}
}

// refuseRecord builds one per-record refusal: the verdict is data, not an error, and it
// names the field and the fix so the submitter can correct the record and resend.
func refuseRecord(i int, name, format string, args ...any) *EvidenceRecordResult {
	return &EvidenceRecordResult{Index: i, Verdict: evidenceRefused, Code: CodeInvalidArgument,
		Field:  fmt.Sprintf("records[%d].%s", i, name),
		Detail: fmt.Sprintf(format, args...)}
}

// validateEventID holds the intake key's own rules: present, bounded, visible. Without
// them a resend becomes a second row.
func validateEventID(i int, submitted string) (string, *EvidenceRecordResult) {
	id := strings.TrimSpace(submitted)
	if id == "" {
		return "", refuseRecord(i, "source_event_id", "a source_event_id is required: without it a resend becomes a second row")
	}
	if len(id) > evidenceEventIDLimit {
		return "", refuseRecord(i, "source_event_id", "at most %d bytes; this value carries %d",
			evidenceEventIDLimit, len(id))
	}
	if !utf8.ValidString(id) || strings.ContainsFunc(id, isControlOrSpace) {
		return "", refuseRecord(i, "source_event_id", "must be visible ASCII-or-UTF-8 with no spaces or control bytes")
	}
	return id, nil
}

// validateEventTime holds the two time rules: an RFC 3339 instant, and not further ahead
// of the receiving clock than the skew bound allows - a record from the future is refused
// until its time is real.
func validateEventTime(i int, submitted string, policy EvidencePolicy, now time.Time) (time.Time, *EvidenceRecordResult) {
	at, err := time.Parse(time.RFC3339, submitted)
	if err != nil {
		return time.Time{}, refuseRecord(i, "time", "must be an RFC 3339 timestamp, like 2026-12-22T09:00:00Z; %q is not", submitted)
	}
	if lead := at.Sub(now); lead > policy.ClockSkew {
		return time.Time{}, refuseRecord(i, "time", "is %s ahead of the receiving clock, beyond the %s skew bound; "+
			"a record from the future is refused until its time is real",
			lead.Round(time.Second), policy.ClockSkew)
	}
	return at.UTC(), nil
}

// stampClient resolves the record's client stamp from its own entity order: the first
// client entity that resolves wins. An unresolved record stamps nothing - an unknown
// client is a value, not an error.
func (s *evidenceService) stampClient(entities []EvidenceEntity) (string, string) {
	for _, e := range entities {
		if e.Type != "client" {
			continue
		}
		if id, tag, ok := s.resolveClient(e.Value); ok {
			return id, tag
		}
	}
	return "", ""
}

// buildEntity validates and canonicalises one typed value. Canonicalisation is the whole
// point of this step: the same endpoint always stores the same value, so a join never
// misses for form's sake - a 4-in-6 address folds to IPv4, a domain folds to lowercase,
// a URL re-encodes through its parsed form.
func (s *evidenceService) buildEntity(i, j int, e EvidenceEntity) (storage.EvidenceEntityRow, *EvidenceRecordResult) {
	refused := func(format string, args ...any) *EvidenceRecordResult {
		return &EvidenceRecordResult{Index: i, Verdict: evidenceRefused, Code: CodeInvalidArgument,
			Field:  fmt.Sprintf("records[%d].entities[%d]", i, j),
			Detail: fmt.Sprintf(format, args...)}
	}
	v := e.Value
	if v == "" {
		return storage.EvidenceEntityRow{}, refused("an entity value is required")
	}
	if !utf8.ValidString(v) || strings.ContainsFunc(v, isControlOrSpace) {
		return storage.EvidenceEntityRow{}, refused("must be visible UTF-8 with no spaces or control bytes")
	}
	switch e.Type {
	case "client":
		return buildClientEntity(refused, v)
	case "domain":
		return buildTextEntity(refused, "domain", v, strings.ToLower(strings.TrimSuffix(v, ".")))
	case "host":
		return buildTextEntity(refused, "host", v, strings.ToLower(v))
	case "address":
		return buildAddressEntity(refused, v)
	case "url":
		return buildURLEntity(refused, v)
	default:
		return storage.EvidenceEntityRow{}, refused("entity type must be one of client, domain, host, address or url; %q is not", e.Type)
	}
}

// buildClientEntity stores a client entity. The value is an address or a binding id: an
// address is canonicalised, and neither form is an error when nothing matches - a record
// naming a client this deployment does not know is exactly the fact worth seeing.
func buildClientEntity(refused func(string, ...any) *EvidenceRecordResult, v string) (storage.EvidenceEntityRow, *EvidenceRecordResult) {
	if addr, err := netip.ParseAddr(v); err == nil {
		canonical := addr.Unmap().WithZone("")
		return storage.EvidenceEntityRow{Type: "client", Value: canonical.String()}, nil
	}
	if len(v) > evidenceValueLimit {
		return storage.EvidenceEntityRow{}, refused("at most %d bytes; this value carries %d",
			evidenceValueLimit, len(v))
	}
	return storage.EvidenceEntityRow{Type: "client", Value: v}, nil
}

// buildTextEntity stores a name entity of the given type, already canonicalised by the
// caller: the case fold and the dot trim are the domain's rules, the host's is the fold.
func buildTextEntity(refused func(string, ...any) *EvidenceRecordResult, typ, v, canonical string) (storage.EvidenceEntityRow, *EvidenceRecordResult) {
	if len(v) > evidenceValueLimit {
		return storage.EvidenceEntityRow{}, refused("at most %d bytes; this value carries %d",
			evidenceValueLimit, len(v))
	}
	return storage.EvidenceEntityRow{Type: typ, Value: canonical}, nil
}

// buildAddressEntity stores an address entity. The 4-in-6 form folds and the zone drops,
// as the client index does, so the same endpoint stores the same value an address-scoped
// rule would match.
func buildAddressEntity(refused func(string, ...any) *EvidenceRecordResult, v string) (storage.EvidenceEntityRow, *EvidenceRecordResult) {
	addr, err := netip.ParseAddr(v)
	if err != nil {
		return storage.EvidenceEntityRow{}, refused("must be an IP address; %q is not", v)
	}
	return storage.EvidenceEntityRow{Type: "address", Value: addr.Unmap().WithZone("").String()}, nil
}

// buildURLEntity stores a URL entity, host folded the way the domain entity folds: DNS
// names are case-insensitive, so https://Example.COM/x and https://example.com/x are one
// endpoint and must store one value. The port, if any, is digits and survives the fold.
func buildURLEntity(refused func(string, ...any) *EvidenceRecordResult, v string) (storage.EvidenceEntityRow, *EvidenceRecordResult) {
	if len(v) > evidenceURLLimit {
		return storage.EvidenceEntityRow{}, refused("at most %d bytes; this value carries %d",
			evidenceURLLimit, len(v))
	}
	u, err := url.Parse(v)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return storage.EvidenceEntityRow{}, refused("must be an absolute http or https URL; %q is not", v)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return storage.EvidenceEntityRow{}, refused("must be an http or https URL; %q is not", v)
	}
	u.Host = strings.ToLower(u.Host)
	return storage.EvidenceEntityRow{Type: "url", Value: u.String()}, nil
}

// resolveClient maps one client entity value to the binding it names. An address goes
// through the index the answer path applies; an id goes through the known binding ids.
// Both directions say (id, tag, true) or ("", "", false) - an unknown client is a value,
// not an error.
func (s *evidenceService) resolveClient(value string) (string, string, bool) {
	if addr, err := netip.ParseAddr(value); err == nil {
		if s.deps.EvidenceClients == nil {
			return "", "", false
		}
		res := s.deps.EvidenceClients.Resolve(addr.Unmap().WithZone(""))
		if res.ID == "" {
			return "", "", false
		}
		return res.ID, res.Tag, true
	}
	if tag, ok := s.deps.Clients.TagForID(value); ok {
		return value, tag, true
	}
	return "", "", false
}

// EvidenceStatus is the intake's section of the composite status read: the policy in
// effect and the rate refusals this process has counted, per credential and in total. It
// is a field on the status payload for the same reason the retention section is: it
// answers "what state is this deployment in", and a submitter that floods should be
// visible as a counter in the one read an operator already uses.
type EvidenceStatus struct {
	Policy EvidencePolicy `json:"policy"`
	// RateRefusals is how many batches this process refused for rate, across every
	// credential. It is a counter since start, not a window: the limiter's state is the
	// process's, not the store's.
	RateRefusals int64 `json:"rate_refusals"`
	// RateRefusalsByCred names each credential the refusals belong to, so an operator can
	// tell one noisy submitter from a fleet-wide refusal.
	RateRefusalsByCred map[string]int64 `json:"rate_refusals_by_credential"`
}

// evidenceStatus reads the intake's counters. The limiter is never nil after New, so the
// section is always populated: an absent section would read as "no intake", and the
// intake is a required component.
func (b base) evidenceStatus() *EvidenceStatus {
	return &EvidenceStatus{
		Policy:             b.deps.EvidencePolicy,
		RateRefusals:       b.deps.EvidenceLimiter.refusalsTotal(),
		RateRefusalsByCred: b.deps.EvidenceLimiter.refusalCounts(),
	}
}

// isControlOrSpace reports whether r is a byte that makes a value unmatchable in a join
// or unsafe to render: a control character or a space. It is the whole free-text policy.
func isControlOrSpace(r rune) bool {
	return r == ' ' || r == '\t' || r < 0x20 || r == 0x7f
}

// EvidenceReceivedEvent is the bus fact for one stored record. CorrelationTolerance is
// stamped on the event because the tolerance is the intake's to know: a subscriber that
// wants to judge "near this finding" applies the one number the operator set, not its own.
type EvidenceReceivedEvent struct {
	ID                   string           `json:"id"`
	Source               string           `json:"source"`
	Type                 string           `json:"type"`
	Severity             string           `json:"severity"`
	Time                 time.Time        `json:"time"`
	ClientID             string           `json:"client_id,omitempty"`
	ClientTag            string           `json:"client_tag,omitempty"`
	CorrelationTolerance time.Duration    `json:"correlation_tolerance_ns"`
	Entities             []EvidenceEntity `json:"entities"`
}

// entityViews renders stored entities back to the wire shape.
func entityViews(rows []storage.EvidenceEntityRow) []EvidenceEntity {
	out := make([]EvidenceEntity, 0, len(rows))
	for _, r := range rows {
		out = append(out, EvidenceEntity{Type: r.Type, Value: r.Value})
	}
	return out
}
