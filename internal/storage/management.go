package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
)

// The management repositories: tokens, policies, the audit chain and recorded queries.
// They are SQL and nothing else — no authorization, no policy semantics, no HTTP. The
// service layer decides what may happen; this layer records what did.

// ErrNoSuchToken is returned for a token id that names no credential.
var ErrNoSuchToken = errors.New("storage: no such token")

// ErrNoSuchPolicy is returned for a policy id that names no policy.
var ErrNoSuchPolicy = errors.New("storage: no such policy")

// ErrNoSuchPolicyVersion is returned for a revert to a version that was never authored.
var ErrNoSuchPolicyVersion = errors.New("storage: no such policy version")

// Token is one credential row. SecretHash is the only representation of the secret the
// database ever holds.
type Token struct {
	ID          string
	AgentID     string
	Prefix      string
	SecretHash  string
	Scopes      []string
	Description string
	CreatedAt   time.Time
	ExpiresAt   *time.Time
	LastUsedAt  *time.Time
	RevokedAt   *time.Time
}

// Revoked reports whether the credential has been invalidated.
func (t Token) Revoked() bool { return t.RevokedAt != nil }

// Expired reports whether the credential's expiry has passed at now.
func (t Token) Expired(now time.Time) bool {
	return t.ExpiresAt != nil && !now.Before(*t.ExpiresAt)
}

// CreateToken stores a credential. The caller supplies the id, prefix and digest; storage
// never sees the secret.
func (s *Store) CreateToken(ctx context.Context, t Token) (Token, error) {
	if err := s.checkReady(); err != nil {
		return Token{}, err
	}
	if t.ID == "" || t.AgentID == "" || t.Prefix == "" || t.SecretHash == "" {
		return Token{}, errors.New("storage: token id, agent, prefix and secret hash are required")
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = s.nowUTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO tokens (id, agent_id, prefix, secret_hash, scopes, description,
		                    created_at, expires_at, last_used_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
		t.ID, t.AgentID, t.Prefix, t.SecretHash, strings.Join(t.Scopes, ","),
		t.Description, formatTime(t.CreatedAt), nullTime(t.ExpiresAt))
	if err != nil {
		return Token{}, fmt.Errorf("storage: create token: %w", err)
	}
	return t, nil
}

// TokenByPrefix looks a credential up by its identification prefix.
func (s *Store) TokenByPrefix(ctx context.Context, prefix string) (Token, error) {
	if err := s.checkReady(); err != nil {
		return Token{}, err
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, agent_id, prefix, secret_hash, scopes, description,
		       created_at, expires_at, last_used_at, revoked_at
		FROM tokens WHERE prefix = ?`, prefix)
	t, err := scanToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrNoSuchToken
	}
	return t, err
}

// TokenByID reads one credential by id.
func (s *Store) TokenByID(ctx context.Context, id string) (Token, error) {
	if err := s.checkReady(); err != nil {
		return Token{}, err
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, agent_id, prefix, secret_hash, scopes, description,
		       created_at, expires_at, last_used_at, revoked_at
		FROM tokens WHERE id = ?`, id)
	t, err := scanToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrNoSuchToken
	}
	return t, err
}

// ListTokens pages credential metadata newest-first. Cursor is the last id of the previous
// page, and the order is (created_at DESC, id DESC) so a page boundary is stable.
func (s *Store) ListTokens(ctx context.Context, agentID, cursor string, limit int) ([]Token, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	limit = clampLimit(limit)
	q := `SELECT id, agent_id, prefix, secret_hash, scopes, description,
	             created_at, expires_at, last_used_at, revoked_at
	      FROM tokens WHERE 1=1`
	args := []any{}
	if agentID != "" {
		q += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if cursor != "" {
		at, id, ok := splitCursor(cursor)
		if ok {
			q += ` AND (created_at < ? OR (created_at = ? AND id < ?))`
			args = append(args, at, at, id)
		}
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list tokens: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeToken invalidates a credential immediately. Revocation is idempotent.
func (s *Store) RevokeToken(ctx context.Context, id string, at time.Time) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`,
		formatTime(at), id)
	if err != nil {
		return fmt.Errorf("storage: revoke token: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNoSuchToken
	}
	return nil
}

// TouchToken records a credential's last use. It is best-effort at the caller: a failed
// touch must not refuse a credential that verified.
func (s *Store) TouchToken(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE tokens SET last_used_at = ? WHERE id = ?`, formatTime(at), id)
	return err
}

// CountTokens reports how many credentials exist, revoked or not. Zero is the bootstrap
// condition: an installation with no credentials has no admin to issue the first one.
func (s *Store) CountTokens(ctx context.Context) (int, error) {
	if err := s.checkReady(); err != nil {
		return 0, err
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tokens`).Scan(&n); err != nil {
		return 0, fmt.Errorf("storage: count tokens: %w", err)
	}
	return n, nil
}

func scanToken(sc scanner) (Token, error) {
	var (
		t        Token
		scopes   string
		created  string
		expires  sql.NullString
		lastUsed sql.NullString
		revoked  sql.NullString
	)
	if err := sc.Scan(&t.ID, &t.AgentID, &t.Prefix, &t.SecretHash, &scopes, &t.Description,
		&created, &expires, &lastUsed, &revoked); err != nil {
		return Token{}, err
	}
	if scopes != "" {
		t.Scopes = strings.Split(scopes, ",")
	}
	var err error
	if t.CreatedAt, err = parseTime(created); err != nil {
		return Token{}, err
	}
	if t.ExpiresAt, err = parseNullTime(expires); err != nil {
		return Token{}, err
	}
	if t.LastUsedAt, err = parseNullTime(lastUsed); err != nil {
		return Token{}, err
	}
	if t.RevokedAt, err = parseNullTime(revoked); err != nil {
		return Token{}, err
	}
	return t, nil
}

// PolicyRow is one stored policy: the authoring object in its primitive stored form. The
// service layer maps it to policy.Policy; storage does not import the rule model.
type PolicyRow struct {
	ID            string
	Name          string
	Description   string
	Mode          string
	Priority      int32
	ClientIDs     string
	Networks      string
	RulesJSON     string
	State         string
	Version       int64
	CreatedBy     string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	ExpiresAt     *time.Time
	IncidentID    string
	Reason        string
	Enforcement   string
	EnfGeneration uint64
	VerifiedAt    *time.Time
	EnfDetail     string
}

// PolicyVersionRow is one authored version, as stored.
type PolicyVersionRow struct {
	PolicyID    string
	Version     int64
	Name        string
	Description string
	Mode        string
	Priority    int32
	ClientIDs   string
	Networks    string
	RulesJSON   string
	State       string
	CreatedBy   string
	CreatedAt   time.Time
}

// CreatePolicy inserts a policy and its first version atomically. History is append-only
// from the first write: the head row and the version row are never edited independently.
func (s *Store) CreatePolicy(ctx context.Context, p PolicyRow) (PolicyRow, error) {
	if err := s.checkReady(); err != nil {
		return PolicyRow{}, err
	}
	if p.ID == "" || p.Name == "" || p.RulesJSON == "" || p.State == "" {
		return PolicyRow{}, errors.New("storage: policy id, name, rules and state are required")
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = s.nowUTC()
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = p.CreatedAt
	}
	if p.Version == 0 {
		p.Version = 1
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PolicyRow{}, fmt.Errorf("storage: create policy: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO policies (id, name, description, mode, priority, client_ids, networks, rules_json,
		                      state, version, created_by, created_at, updated_at, expires_at,
		                      incident_id, reason, enforcement, enforcement_generation,
		                      verified_at, enforcement_detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Name, p.Description, p.Mode, p.Priority, p.ClientIDs, p.Networks, p.RulesJSON,
		p.State, p.Version, p.CreatedBy, formatTime(p.CreatedAt), formatTime(p.UpdatedAt),
		nullTime(p.ExpiresAt), p.IncidentID, p.Reason, p.Enforcement, p.EnfGeneration,
		nullTime(p.VerifiedAt), p.EnfDetail); err != nil {
		return PolicyRow{}, fmt.Errorf("storage: create policy: %w", err)
	}
	if err := insertVersion(ctx, tx, p); err != nil {
		return PolicyRow{}, err
	}
	if err := tx.Commit(); err != nil {
		return PolicyRow{}, fmt.Errorf("storage: create policy: %w", err)
	}
	return p, nil
}

// GetPolicy reads one policy head.
func (s *Store) GetPolicy(ctx context.Context, id string) (PolicyRow, error) {
	if err := s.checkReady(); err != nil {
		return PolicyRow{}, err
	}
	row := s.db.QueryRowContext(ctx, policySelect+` WHERE id = ?`, id)
	p, err := scanPolicy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PolicyRow{}, ErrNoSuchPolicy
	}
	return p, err
}

// PolicyVersion reads one authored version.
func (s *Store) PolicyVersion(ctx context.Context, policyID string, version int64) (PolicyVersionRow, error) {
	if err := s.checkReady(); err != nil {
		return PolicyVersionRow{}, err
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT policy_id, version, name, description, mode, priority, client_ids, networks, rules_json,
		       state, created_by, created_at
		FROM policy_versions WHERE policy_id = ? AND version = ?`, policyID, version)
	var (
		v       PolicyVersionRow
		created string
	)
	if err := row.Scan(&v.PolicyID, &v.Version, &v.Name, &v.Description, &v.Mode, &v.Priority,
		&v.ClientIDs, &v.Networks, &v.RulesJSON, &v.State, &v.CreatedBy, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PolicyVersionRow{}, ErrNoSuchPolicyVersion
		}
		return PolicyVersionRow{}, err
	}
	t, err := parseTime(created)
	if err != nil {
		return PolicyVersionRow{}, err
	}
	v.CreatedAt = t
	return v, nil
}

// ListPolicies pages policies by (name, id). Cursor is the last id of the previous page.
func (s *Store) ListPolicies(ctx context.Context, state, cursor string, limit int) ([]PolicyRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	limit = clampLimit(limit)
	q := policySelect
	args := []any{}
	where := []string{}
	if state != "" {
		where = append(where, "state = ?")
		args = append(args, state)
	}
	if cursor != "" {
		// Cursor is the last id, ordered by name: encode name|id in the caller. Storage
		// exposes a stable (name, id) order and the service layer supplies both halves.
		name, id, ok := splitCursor(cursor)
		if ok {
			where = append(where, "(name > ? OR (name = ? AND id > ?))")
			args = append(args, name, name, id)
		}
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY name, id LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list policies: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []PolicyRow
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdatePolicy supersedes a policy: it appends a version and moves the head atomically.
//
// It is also the one place `expires_at` moves, so it is where a previous expiry's markers are
// cleared. The two markers describe one deadline: once the deadline changes, the announcement
// and the publication are facts about the old one and say nothing about the row's next expiry.
// Clearing both when `expires_at` moves makes the next deadline a new expiry — announced once,
// published once — rather than a second expiry the sweep enacts in silence. A mutation that
// leaves `expires_at` alone keeps both markers, so a rename does not re-announce an expiry that
// already happened.
//
// The comparison is against the stored row, in the same statement (SQLite evaluates the SET
// expressions against the pre-update row), so a concurrent mutation cannot slip an expiry in
// between a read and this write.
func (s *Store) UpdatePolicy(ctx context.Context, p PolicyRow) (PolicyRow, error) {
	if err := s.checkReady(); err != nil {
		return PolicyRow{}, err
	}
	p.UpdatedAt = s.nowUTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PolicyRow{}, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
		UPDATE policies SET name = ?, description = ?, mode = ?, priority = ?, client_ids = ?,
		       networks = ?, rules_json = ?, version = ?, updated_at = ?,
		       expired_announced_at = CASE WHEN expires_at IS ? THEN expired_announced_at ELSE NULL END,
		       expired_notified_at = CASE WHEN expires_at IS ? THEN expired_notified_at ELSE NULL END,
		       expires_at = ?,
		       incident_id = ?, reason = ?, enforcement = ?, enforcement_generation = ?,
		       verified_at = ?, enforcement_detail = ?
		WHERE id = ?`,
		p.Name, p.Description, p.Mode, p.Priority, p.ClientIDs, p.Networks, p.RulesJSON,
		p.Version, formatTime(p.UpdatedAt),
		nullTime(p.ExpiresAt), nullTime(p.ExpiresAt), nullTime(p.ExpiresAt),
		p.IncidentID, p.Reason,
		p.Enforcement, p.EnfGeneration, nullTime(p.VerifiedAt), p.EnfDetail, p.ID)
	if err != nil {
		return PolicyRow{}, fmt.Errorf("storage: update policy: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return PolicyRow{}, ErrNoSuchPolicy
	}
	if err := insertVersion(ctx, tx, p); err != nil {
		return PolicyRow{}, err
	}
	if err := tx.Commit(); err != nil {
		return PolicyRow{}, err
	}
	return p, nil
}

// SetEnforcement records a derived enforcement view without producing a new version: the
// authoring content did not change, only what the engine was observed doing with it.
func (s *Store) SetEnforcement(ctx context.Context, id, state string, generation uint64, at time.Time, detail string) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	var verified any
	if state == "verified_blocking" || state == "failed" {
		verified = formatTime(at)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE policies SET enforcement = ?, enforcement_generation = ?, verified_at = ?,
		       enforcement_detail = ?, updated_at = ?
		WHERE id = ?`, state, generation, verified, detail, formatTime(at), id)
	if err != nil {
		return fmt.Errorf("storage: set enforcement: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoSuchPolicy
	}
	return nil
}

// RevokePolicy marks a policy revoked, retaining it and its history.
func (s *Store) RevokePolicy(ctx context.Context, p PolicyRow) (PolicyRow, error) {
	p.State = "revoked"
	p.Version++
	// Content and history first (the version row records the revoked state), then the one
	// lifecycle write. UpdatePolicy no longer touches the head's state column, so
	// SetPolicyState stays the single transition writer.
	updated, err := s.UpdatePolicy(ctx, p)
	if err != nil {
		return PolicyRow{}, err
	}
	if err := s.SetPolicyState(ctx, p.ID, p.State); err != nil {
		return PolicyRow{}, err
	}
	return updated, nil
}

// ActivePolicies returns the policies a compile may turn into rules: active, not expired,
// not revoked. Expiry is enforced here, at the only read the compiler performs, so a
// temporary policy stops contributing at its deadline without a background timer.
func (s *Store) ActivePolicies(ctx context.Context) ([]PolicyRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, policySelect+
		` WHERE state = 'active' AND (expires_at IS NULL OR expires_at > ?) ORDER BY name, id`,
		formatTime(s.nowUTC()))
	if err != nil {
		return nil, fmt.Errorf("storage: active policies: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []PolicyRow
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

const policySelect = `SELECT id, name, description, mode, priority, client_ids, networks, rules_json,
	state, version, created_by, created_at, updated_at, expires_at, incident_id, reason,
	enforcement, enforcement_generation, verified_at, enforcement_detail FROM policies`

func insertVersion(ctx context.Context, tx *sql.Tx, p PolicyRow) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO policy_versions (policy_id, version, name, description, mode, priority,
		                             client_ids, networks, rules_json, state, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Version, p.Name, p.Description, p.Mode, p.Priority, p.ClientIDs,
		p.Networks, p.RulesJSON, p.State, p.CreatedBy, formatTime(p.CreatedAt))
	if err != nil {
		return fmt.Errorf("storage: append policy version: %w", err)
	}
	return nil
}

func scanPolicy(sc scanner) (PolicyRow, error) {
	var (
		p        PolicyRow
		created  string
		updated  string
		expires  sql.NullString
		verified sql.NullString
	)
	if err := sc.Scan(&p.ID, &p.Name, &p.Description, &p.Mode, &p.Priority, &p.ClientIDs,
		&p.Networks, &p.RulesJSON, &p.State, &p.Version, &p.CreatedBy, &created, &updated, &expires,
		&p.IncidentID, &p.Reason, &p.Enforcement, &p.EnfGeneration, &verified,
		&p.EnfDetail); err != nil {
		return PolicyRow{}, err
	}
	var err error
	if p.CreatedAt, err = parseTime(created); err != nil {
		return PolicyRow{}, err
	}
	if p.UpdatedAt, err = parseTime(updated); err != nil {
		return PolicyRow{}, err
	}
	if p.ExpiresAt, err = parseNullTime(expires); err != nil {
		return PolicyRow{}, err
	}
	if p.VerifiedAt, err = parseNullTime(verified); err != nil {
		return PolicyRow{}, err
	}
	return p, nil
}

// AppendAudit adds one entry to the hash chain. The previous hash is read inside the same
// transaction that writes the new row, under the store's single-writer connection, so two
// concurrent appends cannot both claim the same predecessor.
func (s *Store) AppendAudit(ctx context.Context, e audit.Entry) (audit.Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkReady(); err != nil {
		return audit.Entry{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return audit.Entry{}, fmt.Errorf("storage: append audit: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		prev     audit.Hash
		lastSeq  int64
		havePrev bool
	)
	row := tx.QueryRowContext(ctx, `SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`)
	var prevStr string
	if err := row.Scan(&lastSeq, &prevStr); err == nil {
		havePrev = true
		prev = audit.Hash(prevStr)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return audit.Entry{}, fmt.Errorf("storage: read audit head: %w", err)
	}
	if !havePrev {
		// The table can be empty because a prune removed every row. The chain does not start
		// over at seq 1 with no predecessor in that case: it continues from the anchor the
		// prune wrote, which is the row that used to be here. Without this an append after a
		// full prune would begin a chain the anchor does not describe.
		var anchorHash string
		var anchorSeq int64
		err := tx.QueryRowContext(ctx, `SELECT seq, audit_hash FROM audit_anchors ORDER BY seq DESC LIMIT 1`).
			Scan(&anchorSeq, &anchorHash)
		switch {
		case err == nil:
			lastSeq, prev, havePrev = anchorSeq, audit.Hash(anchorHash), true
		case errors.Is(err, sql.ErrNoRows):
		default:
			return audit.Entry{}, fmt.Errorf("storage: read audit anchor: %w", err)
		}
	}
	e.Seq = lastSeq + 1
	if !havePrev {
		e.PrevHash = nil
	} else {
		p := prev
		e.PrevHash = &p
	}
	e.Hash = audit.ComputeHash(prev, e)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log (seq, id, at, actor_id, actor_kind, token_id, remote_addr, scope,
		                       transport, route, method, action, object_type, object_id,
		                       outcome, detail, prev_hash, hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Seq, e.ID, formatTime(e.At), e.ActorID, e.ActorKind, e.TokenID, e.RemoteAddr,
		e.Scope, e.Transport, e.Route, e.Method, e.Action, e.ObjectType, e.ObjectID,
		e.Outcome, e.Reason, prev.String(), e.Hash.String()); err != nil {
		return audit.Entry{}, fmt.Errorf("storage: append audit: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return audit.Entry{}, fmt.Errorf("storage: append audit: %w", err)
	}
	return e, nil
}

// AuditListFilter is one page of audit.list: the row-matching half of the read, applied where
// the rows are. The zero value is the whole chain. Every field the service accepts is a field
// this filter carries, so a page holds only entries that match and the cursor pages between
// matches rather than between fetch windows.
type AuditListFilter struct {
	ActorID    string
	Action     string
	ObjectType string
	ObjectID   string
	Outcome    string
	From       time.Time
	To         time.Time
	// Cursor is the last seq of the previous page, exactly as the wire carries it.
	Cursor string
}

// A sqlPredicate is one optional WHERE clause: the literal SQL (with its ? placeholder) and the
// argument that fills it, applied when When holds. Keeping the pair together means the
// placeholder and its value can never drift apart, which a hand-built args list has to be
// re-read to believe.
type sqlPredicate struct {
	sql  string
	arg  any
	when bool
}

// predicates folds the table into a WHERE clause body and its arguments, in the order the
// placeholders appear. The clause is empty when nothing applies.
func predicates(preds []sqlPredicate) (string, []any) {
	where := []string{}
	args := []any{}
	for _, p := range preds {
		if p.when {
			where = append(where, p.sql)
			args = append(args, p.arg)
		}
	}
	return strings.Join(where, " AND "), args
}

// parseCursor64 reads a paging cursor as a row id. An unparseable cursor constrains nothing:
// the service only mints cursors from row ids, so a value that does not parse is not a cursor
// this store wrote, and paging on it anyway would turn garbage into an empty answer.
func parseCursor64(cursor string) (int64, bool) {
	id, err := strconv.ParseInt(cursor, 10, 64)
	return id, err == nil
}

// auditPredicates turns the filter into the predicates the chain read carries: each accepted
// field becomes one clause with a ? placeholder, and the value rides args, so a value never
// appears in the statement text. The zero value of a field means "no constraint"; the cursor
// leads because it is the paging bound, and the rest follow in the filter's own order.
func auditPredicates(f AuditListFilter) (string, []any) {
	seq, hasSeq := parseCursor64(f.Cursor)
	return predicates([]sqlPredicate{
		{sql: "seq < ?", arg: seq, when: hasSeq},
		{sql: "actor_id = ?", arg: f.ActorID, when: f.ActorID != ""},
		{sql: "action = ?", arg: f.Action, when: f.Action != ""},
		{sql: "object_type = ?", arg: f.ObjectType, when: f.ObjectType != ""},
		{sql: "object_id = ?", arg: f.ObjectID, when: f.ObjectID != ""},
		{sql: "outcome = ?", arg: f.Outcome, when: f.Outcome != ""},
		{sql: "at >= ?", arg: formatTime(f.From), when: !f.From.IsZero()},
		{sql: "at < ?", arg: formatTime(f.To), when: !f.To.IsZero()},
	})
}

// ListAudit pages the chain newest-first, narrowed by the filter's fields in the statement
// that reads them. Cursor is the last seq of the previous page. The filters do not touch the
// chain: links are read, never rewritten, and the window bounds compare the stored TEXT the
// same way QueryStats compares its window, so the two reads age a window identically.
func (s *Store) ListAudit(ctx context.Context, f AuditListFilter, limit int) ([]audit.Entry, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	limit = clampLimit(limit)
	q := `SELECT seq, id, at, actor_id, actor_kind, token_id, remote_addr, scope, transport,
	             route, method, action, object_type, object_id, outcome, detail, prev_hash, hash
	      FROM audit_log`
	pred, args := auditPredicates(f)
	if pred != "" {
		// #nosec G202 -- pred joins constant literals only; every value rides args as a ?
		q += " WHERE " + pred
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list audit: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []audit.Entry
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetAudit reads one entry by id.
func (s *Store) GetAudit(ctx context.Context, id string) (audit.Entry, error) {
	if err := s.checkReady(); err != nil {
		return audit.Entry{}, err
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT seq, id, at, actor_id, actor_kind, token_id, remote_addr, scope, transport,
		       route, method, action, object_type, object_id, outcome, detail, prev_hash, hash
		FROM audit_log WHERE id = ?`, id)
	e, err := scanAudit(row)
	if errors.Is(err, sql.ErrNoRows) {
		return audit.Entry{}, ErrNoAuditEntry
	}
	return e, err
}

// ErrNoAuditEntry is returned for an audit id that names no entry.
var ErrNoAuditEntry = errors.New("storage: no such audit entry")

// AuditRange returns entries in chain order between two ids (inclusive). An empty bound
// means "from the beginning" or "to the head".
func (s *Store) AuditRange(ctx context.Context, from, to string) ([]audit.Entry, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	var lo, hi int64
	if from != "" {
		if e, err := s.GetAudit(ctx, from); err == nil {
			lo = e.Seq
		} else {
			return nil, err
		}
	}
	if to != "" {
		if e, err := s.GetAudit(ctx, to); err == nil {
			hi = e.Seq
		} else {
			return nil, err
		}
	} else {
		_ = s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM audit_log`).Scan(&hi)
	}
	q := `SELECT seq, id, at, actor_id, actor_kind, token_id, remote_addr, scope, transport,
	             route, method, action, object_type, object_id, outcome, detail, prev_hash, hash
	      FROM audit_log WHERE seq >= ? AND seq <= ? ORDER BY seq`
	rows, err := s.db.QueryContext(ctx, q, lo, hi)
	if err != nil {
		return nil, fmt.Errorf("storage: audit range: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []audit.Entry
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditCount reports how many entries the chain holds.
func (s *Store) AuditCount(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log`).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func scanAudit(sc scanner) (audit.Entry, error) {
	var (
		e       audit.Entry
		at      string
		prevStr string
		hashStr string
	)
	if err := sc.Scan(&e.Seq, &e.ID, &at, &e.ActorID, &e.ActorKind, &e.TokenID, &e.RemoteAddr,
		&e.Scope, &e.Transport, &e.Route, &e.Method, &e.Action, &e.ObjectType, &e.ObjectID,
		&e.Outcome, &e.Reason, &prevStr, &hashStr); err != nil {
		return audit.Entry{}, err
	}
	t, err := parseTime(at)
	if err != nil {
		return audit.Entry{}, err
	}
	e.At = t
	if prevStr != "" {
		p := audit.Hash(prevStr)
		e.PrevHash = &p
	}
	e.Hash = audit.Hash(hashStr)
	return e, nil
}

// QueryRow is one recorded query. The data plane does not write this table; the management
// plane records what it is asked to record, and the preview replays it.
type QueryRow struct {
	ID         int64
	At         time.Time
	ClientID   string
	ClientTag  string
	Name       string
	QType      uint16
	Rcode      int
	Action     string
	RuleID     string
	Generation uint64
	Upstream   string
	ElapsedUS  int64
}

// RecordQuery inserts one recorded query.
func (s *Store) RecordQuery(ctx context.Context, q QueryRow) (QueryRow, error) {
	if err := s.checkReady(); err != nil {
		return QueryRow{}, err
	}
	if q.At.IsZero() {
		q.At = s.nowUTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO query_log (at, client_id, client_tag, name, qtype, rcode, action, rule_id,
		                       generation, upstream, elapsed_us)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		formatTime(q.At), q.ClientID, q.ClientTag, q.Name, q.QType, q.Rcode, q.Action,
		q.RuleID, q.Generation, q.Upstream, q.ElapsedUS)
	if err != nil {
		return QueryRow{}, fmt.Errorf("storage: record query: %w", err)
	}
	q.ID, _ = res.LastInsertId()
	return q, nil
}

// QueryListFilter is one page of queries.list: the row-matching half of the read, applied
// where the rows are. The zero value is the whole log. Every field the service accepts is a
// field this filter carries, so a page holds only rows that match and the cursor pages
// between matches rather than between fetch windows.
type QueryListFilter struct {
	Since    time.Time
	Until    time.Time
	ClientID string
	Name     string
	Action   string
	Rcode    *int
	// Cursor is the last id of the previous page, exactly as the wire carries it.
	Cursor string
}

// queryPredicates turns the filter into the predicates the log read carries: each accepted
// field becomes one clause with a ? placeholder, and the value rides args, so a value never
// appears in the statement text. The zero value of a field means "no constraint". Rcode is a
// pointer - the wire carries "no rcode" as an absent field - so its row is appended only when
// the pointer holds one, after the always-safe rows.
func queryPredicates(f QueryListFilter) (string, []any) {
	id, hasID := parseCursor64(f.Cursor)
	preds := []sqlPredicate{
		{sql: "id < ?", arg: id, when: hasID},
		{sql: "at >= ?", arg: formatTime(f.Since), when: !f.Since.IsZero()},
		{sql: "at < ?", arg: formatTime(f.Until), when: !f.Until.IsZero()},
		{sql: "client_id = ?", arg: f.ClientID, when: f.ClientID != ""},
		{sql: "lower(rtrim(name, '.')) = lower(rtrim(?, '.'))", arg: f.Name, when: f.Name != ""},
		{sql: "action = ?", arg: f.Action, when: f.Action != ""},
	}
	if f.Rcode != nil {
		preds = append(preds, sqlPredicate{sql: "rcode = ?", arg: *f.Rcode, when: true})
	}
	return predicates(preds)
}

// ListQueries pages recorded queries newest-first, narrowed by the filter's fields in the
// statement that reads them. Cursor is the last id.
//
// The window bounds compare the stored TEXT the same way QueryStats does - `at >= ?` on the
// formatted instant - so list and stats answer "what is in [since, until)?" with one
// definition rather than two that agree only to the second. The name match keeps the rule the
// service applied by hand: case-insensitive with a trailing dot on either side. Wire names
// are ASCII, so SQLite's lower() folds exactly what strings.EqualFold folded.
func (s *Store) ListQueries(ctx context.Context, f QueryListFilter, limit int) ([]QueryRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	limit = clampLimit(limit)
	q := `SELECT id, at, client_id, client_tag, name, qtype, rcode, action, rule_id,
             generation, upstream, elapsed_us FROM query_log`
	pred, args := queryPredicates(f)
	if pred != "" {
		// #nosec G202 -- pred joins constant literals only; every value rides args as a ?
		q += " WHERE " + pred
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list queries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []QueryRow
	for rows.Next() {
		r, err := scanQuery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetQuery reads one recorded query by id.
func (s *Store) GetQuery(ctx context.Context, id int64) (QueryRow, error) {
	if err := s.checkReady(); err != nil {
		return QueryRow{}, err
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, at, client_id, client_tag, name, qtype, rcode, action, rule_id,
		       generation, upstream, elapsed_us FROM query_log WHERE id = ?`, id)
	r, err := scanQuery(row)
	if errors.Is(err, sql.ErrNoRows) {
		return QueryRow{}, ErrNoQuery
	}
	return r, err
}

// ErrNoQuery is returned for a query id that names no row.
var ErrNoQuery = errors.New("storage: no such query")

// QueryStats is the aggregate a dashboard reads: how much traffic the window held, how much
// of it was not allowed, how much was answered without an upstream, and which names carried
// the blocks. CacheHitPct is derived from NoUpstream over Total at the service layer; storage
// reports counts and does not invent a percentage.
type QueryStats struct {
	Total      int64
	Blocked    int64
	NoUpstream int64
	TopBlocked []NameCount
}

// NameCount is one name's count inside a window.
type NameCount struct {
	Name  string
	Count int64
}

// QueryStatsFilter is one aggregation over query_log: the window, the client filters that
// narrow it, and the cap on names. The zero value is the whole log, newest last.
type QueryStatsFilter struct {
	Since     time.Time
	Until     time.Time
	ClientID  string
	ClientTag string
	Top       int
}

// QueryStats aggregates query_log over [since, until) in one pass for the totals and one for
// the blocked names. The bounds and the top-N cap are the caller's: storage does not decide
// what "the window" means (StatsFilter does, in the service layer), and it does not decide
// how many names are worth reporting.
//
// clientID narrows every count to one client, in the same statement that applies the window,
// so there is no second definition of "this client's traffic" to drift from ListQueries'. An
// empty clientID counts every client; a clientID that recorded nothing returns zeros, never
// the unfiltered answer. ClientTag narrows by the binding's tag instead of its id — the
// spelling an operator knows a client by — with the same empty-means-everyone rule; set
// together with clientID they intersect, because both name the same rows or none.
//
// "Blocked" is every action that is not allow, which is the same reading PreviewPolicy uses.
// "NoUpstream" counts rows answered without an upstream, which is the only cache-hit signal
// the recorded row carries.
func (s *Store) QueryStats(ctx context.Context, f QueryStatsFilter) (QueryStats, error) {
	since, until, clientID, clientTag, top := f.Since, f.Until, f.ClientID, f.ClientTag, f.Top
	if err := s.checkReady(); err != nil {
		return QueryStats{}, err
	}
	if until.IsZero() {
		until = s.nowUTC()
	}
	if top < 1 {
		top = 10
	}
	where := `at >= ? AND at < ?`
	args := []any{formatTime(since), formatTime(until)}
	if clientID != "" {
		where += ` AND client_id = ?`
		args = append(args, clientID)
	}
	if clientTag != "" {
		where += ` AND client_tag = ?`
		args = append(args, clientTag)
	}
	var out QueryStats
	// LIMIT is the caller's cap on names, so it is in the statement rather than applied to
	// the rows afterwards: a summary that counts every blocked name and then truncates has
	// already paid for the names it will not report.
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN action <> 'allow' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN upstream = '' THEN 1 ELSE 0 END), 0)
		FROM query_log WHERE `+where, args...).
		Scan(&out.Total, &out.Blocked, &out.NoUpstream); err != nil {
		return QueryStats{}, fmt.Errorf("storage: query stats totals: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, COUNT(*) AS n FROM query_log
		WHERE `+where+` AND action <> 'allow'
		GROUP BY name ORDER BY n DESC, name ASC LIMIT ?`,
		append(args, top)...)
	if err != nil {
		return QueryStats{}, fmt.Errorf("storage: query stats top blocked: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var nc NameCount
		if err := rows.Scan(&nc.Name, &nc.Count); err != nil {
			return QueryStats{}, fmt.Errorf("storage: query stats scan: %w", err)
		}
		out.TopBlocked = append(out.TopBlocked, nc)
	}
	return out, rows.Err()
}

func scanQuery(sc scanner) (QueryRow, error) {
	var (
		r   QueryRow
		at  string
		sum int64
	)
	if err := sc.Scan(&r.ID, &at, &r.ClientID, &r.ClientTag, &r.Name, &r.QType, &r.Rcode,
		&r.Action, &r.RuleID, &r.Generation, &r.Upstream, &sum); err != nil {
		return QueryRow{}, err
	}
	t, err := parseTime(at)
	if err != nil {
		return QueryRow{}, err
	}
	r.At = t
	r.ElapsedUS = sum
	return r, nil
}

// SchemaVersion reports the highest goose migration applied. It is what readyz compares
// against the embedded head: "migrated" is a number, not an assumption.
func (s *Store) SchemaVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version`).Scan(&v)
	if err != nil {
		return 0, fmt.Errorf("storage: schema version: %w", err)
	}
	return v, nil
}

// Ping reports whether the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Writable reports whether the database accepts a write, without keeping one: it writes and
// deletes a marker row in a transaction that is rolled back.
func (s *Store) Writable(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS aegis_write_probe (x INTEGER)`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO aegis_write_probe (x) VALUES (1)`); err != nil {
		return err
	}
	return tx.Rollback()
}

func clampLimit(n int) int {
	switch {
	case n <= 0:
		return 50
	case n > 500:
		return 500
	default:
		return n
	}
}

// cursor encodes a two-part keyset cursor as "first|second" without escaping: both halves
// are database-controlled identifiers or timestamps, neither of which contains '|'.
func Cursor(a, b string) string { return a + "|" + b }

func splitCursor(c string) (string, string, bool) {
	i := strings.LastIndex(c, "|")
	if i < 0 {
		return "", "", false
	}
	return c[:i], c[i+1:], true
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return formatTime(*t)
}

func parseNullTime(v sql.NullString) (*time.Time, error) {
	if !v.Valid || v.String == "" {
		return nil, nil
	}
	t, err := parseTime(v.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}
