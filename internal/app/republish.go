package app

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
)

// Republisher is the expiry sweep's handle on the shared publication path: an expiry is an
// enforcement change, and the only thing that makes one real is a generation without the rule.
//
// An expiry is an enforcement change, but the sweep is a background tick with no principal to
// authorize and no business compiling a rule set: it needs exactly one thing, "make the data
// plane see the policy table as it is now". Republisher is that sentence, in the service layer
// where every other publisher lives, so the sweep and Publish cannot drift into two different
// notions of publishing.
//
// It is deliberately narrower than IntelligenceService.Publish, and the narrowness is about
// enforcement state rather than about being invisible. Publish authorizes an admin principal and
// rewrites every policy's enforcement columns from the compile result. Neither is an expiry's
// business: the sweep has no principal to authorize, and it must not restate verification. A
// policy's EnforcementStatus.Generation is documented as the generation that state refers to —
// the one it was loaded or verified at — so loaded_by_engine at the previous generation stays
// true after a republish; writing the new generation would claim an engine load nobody asked the
// engine for, and writing any other state would restate a probe the sweep never ran. The field's
// contract is what makes those stale-looking rows honest, and the sweep leaves them alone.
//
// What the sweep must not do is leave no trace at all: a publication that lands is audited here
// under a system principal, because "who removed this block" is a question the audit log has to
// answer for an expiry exactly as it does for a revocation.
type Republisher struct {
	base
}

// NewRepublisher returns the Sweeper's publication seam. A nil Publisher makes every call fail
// with a reason, so a process wired without a compiler reports the misconfiguration instead of
// claiming expiries it never enacted.
func NewRepublisher(deps Deps) *Republisher {
	// The defaults New applies, because this seam is built from the same Deps record and cannot
	// depend on being constructed after New filled them in.
	if deps.Now == nil {
		deps.Now = func() time.Time { return time.Now().UTC() }
	}
	if deps.NewID == nil {
		deps.NewID = randomID
	}
	return &Republisher{base: base{deps: deps}}
}

// Republish compiles and publishes one generation from the current policy table. It returns nil
// only when the data plane will see the expiry: a generation was written, or an identical one
// was already current, which are the two states in which the resolver's next poll is the policy
// table as it now stands.
//
// A refusal is neither of those, and it is the outcome this seam exists to tell apart from
// success: Compile builds the candidate and declines to publish it when the candidate has no
// rules and a feed has never stated emptiness, so nothing was written and the resolver keeps
// serving the previous generation. Reported as nil, that refusal would be worse than a plain
// error -- the sweep would stamp expired_notified_at for an expiry the resolver never heard
// about, stop retrying, and the expired rule would block until some unrelated publication
// happened to replace it. So a refusal is returned as the publication failure it is, which puts
// the sweep on its fail-safe path: the row stays unstamped, the policy keeps enforcing, and the
// next tick retries. The refusal is not overridden here: the compiler's decision stands, and
// what clears it is a feed publishing a well-formed empty document, not a second attempt.
func (r *Republisher) Republish(ctx context.Context) error {
	if r.deps.Publisher == nil {
		return errors.New("no publisher is wired into this process")
	}
	res, err := r.deps.Publisher.Compile(ctx)
	if err != nil {
		if errors.Is(err, ingest.ErrPublishBusy) {
			return errors.New("another publication is in progress")
		}
		return err
	}
	if err := res.Refusal(); err != nil {
		return err
	}
	r.auditExpiryPublication(ctx, res.Generation)
	if !res.Unchanged {
		_ = r.publishEvent(events.TypePolicyPublished, PolicyPublishedEvent{
			Generation: res.Generation, Rules: res.Rules, ContentHash: string(res.ContentHash), Cause: "expiry",
		})
	}
	return nil
}

// auditExpiryPublication records the publication an expiry produced: one entry per publication
// that landed, under a system principal, naming the generation. Only success is recorded, and
// deliberately so: a failed tick is already one log line per expired policy per interval, and an
// append-only chain that grew an entry a minute for a condition the operator has not fixed yet
// would bury the entries it exists to preserve. The chain answers "what changed"; the log answers
// "what is failing".
//
// A nil audit store is a narrow test process, not a production shape: the publication happened,
// and reporting it as a failure would leave the sweep's rows unstamped forever, so the entry is
// skipped rather than the publication refused.
func (r *Republisher) auditExpiryPublication(ctx context.Context, generation uint64) {
	if r.deps.Audit == nil {
		return
	}
	_, _ = r.record(ctx, Principal{}, op{
		action:     "generation.publish",
		objectType: "generation",
		objectID:   strconv.FormatUint(generation, 10),
		need:       ScopeAdmin,
	}, audit.OutcomeAllowed, "expiry sweep: a temporary policy expired and the snapshot was republished")
}
