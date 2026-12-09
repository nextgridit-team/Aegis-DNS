// Package expirysweep announces expired temporary policies exactly once each, without touching
// lifecycle state, and asks for the snapshot to be republished so the expiry reaches the data
// plane.
//
// Four rules shape this package, and each of them is a previous review's finding:
//
//   - `state` has exactly one writer, SetPolicyState. Expiry is a read filter, so an expired
//     row still reads `active`; the sweep's only write is the notification marker.
//   - Exactly-once survives a restart because the marker is durable. The count lives in the
//     database, not in memory, so a second tick after a restart finds nothing to announce.
//   - A crash between "publish" and "mark" may repeat one event. That is the documented
//     at-least-once boundary: a duplicate policy.expired is better than a silently missed
//     expiry, and the payload carries the policy id so a consumer can dedupe.
//   - An expiry is an enforcement change. The sweep does not compile and does not select
//     what is enforced; it asks the shared service layer to republish the snapshot, once per
//     tick, and stamps the marker only after that publication succeeded. A failed publication
//     leaves every row unstamped so the next tick retries the whole transition, and the policy
//     keeps enforcing in the meantime — blocking too long is an availability problem, stopping
//     because a background job errored is the security hole.
//
// It lives in its own package so internal/events stays standard-library only, and so the sweep
// can be tested without a bus, a clock, or a process.
package expirysweep

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// Store is the seam the sweep needs: candidates, and the durable marker. It has no method that
// can write a policy's state, which is how "the sweep never writes state" is enforced by the
// type rather than by a comment.
type Store interface {
	ExpiredPolicies(ctx context.Context, now time.Time) ([]storage.ExpiredPolicy, error)
	MarkExpiredAnnounced(ctx context.Context, id string, at time.Time) (bool, error)
	MarkExpiredNotified(ctx context.Context, id string, at time.Time) (bool, error)
}

// Publisher is the bus seam. *events.Bus satisfies it.
type Publisher interface {
	Publish(typ string, payload any) (events.Event, error)
}

// Republisher is the snapshot-publication seam: the shared publish path a policy mutation uses
// (app.Republisher holds it). The sweep asks for one publication and never compiles a rule set
// or selects a policy itself.
//
// A nil Republisher is not "publish nothing": it means this process has no publication path,
// so any stamp would be a claim nothing backs. Tick treats that as a failure and stamps
// nothing, making a wiring mistake loud rather than a silently unenforced expiry.
type Republisher interface {
	Republish(ctx context.Context) error
}

// Payload is one policy.expired body: the three fields that carry it, and no lifecycle state
// — an event that carried a state would be a second writer of it in the eyes of any consumer.
type Payload struct {
	PolicyID  string    `json:"policy_id"`
	Name      string    `json:"name"`
	ExpiresAt time.Time `json:"expires_at"`
	// Generation is the generation the policy's enforcement stamp last recorded: a publish
	// writes it to every active policy, a policy test to the one it exercised. It is not the
	// live rule table: a policy no stamp has reached reports 0 even when its rules landed and
	// are being applied, which is what an approved policy reports while it sits outside the
	// active set.
	Generation uint64 `json:"generation"`
	// IncidentID is the incident the temporary policy answered, when it named one.
	IncidentID string `json:"incident_id,omitempty"`
}

// DefaultInterval is how often the sweep ticks when nothing configures it (limits.
// expiry_sweep_interval defaults to one minute).
const DefaultInterval = time.Minute

// Sweeper announces expired policies on a clock.
type Sweeper struct {
	Store       Store
	Bus         Publisher
	Republisher Republisher
	Interval    time.Duration
	Now         func() time.Time
	Log         *slog.Logger
}

// Tick runs one sweep and returns the ids whose expiry it completed this tick (the rows it
// marked notified), so a caller can see what moved to its final state. The order is event, then
// one republication for the whole tick, then the marker — and that order is the contract:
//
//   - The event precedes its announcement marker, so a crash loses at most a duplicate, never an
//     expiry. A marker write that fails does not stop the tick: the republication is requested
//     anyway and the error is returned with it, because a bookkeeping column must not decide
//     whether an expired policy keeps blocking.
//   - The republication precedes every notified marker, because a stamp whose publication failed
//     would record an expiry the resolver never hears about. A failure returns before any
//     row is notified; no marker is rolled back, and the next tick sees the same rows and
//     retries the whole transition.
//   - One republication per tick however many rows expired: the snapshot is a function
//     of the whole policy table, so five expiries need one new generation, not five.
//   - The event is published only on the tick that first finds the row due. A row that has been
//     announced but not yet published is retried every tick and not announced again: the retry
//     is deliberately unbounded, its event is not, or a stuck publication would displace every
//     other event in the bus's ring.
func (s *Sweeper) Tick(ctx context.Context) ([]string, error) {
	if s.Store == nil {
		return nil, nil
	}
	now := time.Now().UTC
	if s.Now != nil {
		now = s.Now
	}
	at := now()
	due, err := s.Store.ExpiredPolicies(ctx, at)
	if err != nil {
		return nil, err
	}
	announced := make([]string, 0, len(due))
	if len(due) == 0 {
		return announced, nil
	}

	// One event per row, before anything is notified. A row whose notified marker is already set
	// is not in `due` at all, and a row that has been announced but is still waiting for its
	// publication is in `due` but skipped here: the announcement happens once, the retry does
	// not repeat it.
	var announceErr error
	for _, p := range due {
		if s.Bus == nil || p.Announced {
			continue
		}
		if _, err := s.Bus.Publish(events.TypePolicyExpired, Payload{
			PolicyID: p.ID, Name: p.Name, ExpiresAt: p.ExpiresAt.UTC(),
			Generation: p.Generation, IncidentID: p.IncidentID,
		}); err != nil {
			return announced, err
		}
		// Stamp the announcement before the publication is attempted: a crash now loses at most
		// one duplicate (the event went out, the stamp did not), never a second announcement on
		// every tick of a long retry.
		if _, err := s.Store.MarkExpiredAnnounced(ctx, p.ID, at); err != nil {
			// A marker write is bookkeeping; the republication below is the enforcement act. The
			// marker failing must not take the enforcement with it, so this is remembered and
			// reported at the end of the tick rather than returned here: a store that refuses
			// one column while the compile still works would otherwise leave the expired policy
			// blocking for as long as the write fails. The event is already on the bus, so the
			// worst case is a row that reads announced NULL / notified set once its publication
			// lands -- the stamp was lost, the announcement was not.
			announceErr = errors.Join(announceErr,
				fmt.Errorf("expirysweep: announcement marker for %s: %w", p.ID, err))
			continue
		}
	}

	// The enforcement half: one request, whatever the row count.
	if s.Republisher == nil {
		err := errors.New("no snapshot publisher is wired into this process")
		s.logFailure(due, err)
		return announced, errors.Join(announceErr,
			fmt.Errorf("expirysweep: %d expired policies left unenacted: %w", len(due), err))
	}
	if err := s.Republisher.Republish(ctx); err != nil {
		s.logFailure(due, err)
		return announced, errors.Join(announceErr,
			fmt.Errorf("expirysweep: republish after %d expired policies: %w", len(due), err))
	}

	// Only now is the transition final. A row another sweep stamped first is not counted as
	// ours; its event is the duplicate the at-least-once boundary allows.
	for _, p := range due {
		won, err := s.Store.MarkExpiredNotified(ctx, p.ID, at)
		if err != nil {
			return announced, errors.Join(announceErr, err)
		}
		if !won {
			continue
		}
		announced = append(announced, p.ID)
	}
	return announced, announceErr
}

// logFailure names the policies whose expiry this tick could not see through, one line per
// policy, so an operator has the id that needs attention rather than a count. The line repeats
// on every tick until a publication succeeds — that repetition is the retry made visible.
//
// What an operator sees when a publication never succeeds: one line here per expired policy per
// tick, carrying the compile's own reason in the error field (`ingest: publication refused:
// candidate has no rules and feed "never" has published no well-formed empty document ...`), plus
// the single `expiry sweep failed` line Run logs for the same tick. At the default one-minute
// interval a single expired policy under a permanent failure is two lines a minute, forever.
//
// Nothing bounds that retry, deliberately. There is no backoff, no attempt counter and no cap:
// the condition that makes the publication fail is the condition an operator has to change — a
// feed's first sync arriving, a snapshot directory becoming writable — and giving up after N
// attempts would mean the expiry never reaches the resolver, which is the hole the fail-safe rule
// exists to close. A permanently refused compile therefore blocks forever, loudly, one policy id
// per line;
// the exit from it is the operator's fix, not a rule this sweep invents.
func (s *Sweeper) logFailure(due []storage.ExpiredPolicy, err error) {
	if s.Log == nil {
		return
	}
	for _, p := range due {
		s.Log.Warn("expiry not enacted: snapshot republication failed",
			"policy_id", p.ID, "expires_at", p.ExpiresAt.UTC(), "error", err)
	}
}

// Run ticks until ctx is cancelled, then stops. Nothing is drained: a missed tick is not an
// expiry, and the next tick still sees every unmarked row.
func (s *Sweeper) Run(ctx context.Context) {
	interval := s.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			announced, err := s.Tick(ctx)
			if err != nil && s.Log != nil {
				s.Log.Warn("expiry sweep failed", "error", err)
				continue
			}
			if len(announced) > 0 && s.Log != nil {
				s.Log.Info("expired policies announced", "count", len(announced))
			}
		}
	}
}
