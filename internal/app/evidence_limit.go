package app

import (
	"sync"
	"time"
)

// EvidenceLimiter is the per-credential intake rate. It is a token bucket with the
// bucket named by the credential, because the rate is a property of who submits, not of
// what they submit: a compromise that mints a second credential gets a second bucket, and
// an operator who needs one submitter faster changes its rate, not the fleet's.
//
// The limiter is a stateful object owned by the process, not the store: the rate is a
// bound on the intake surface, and its refusals are a counter the status read shows, not
// rows anything joins against.
type EvidenceLimiter struct {
	mu       sync.Mutex
	rate     float64 // tokens per second, sustained
	burst    float64 // bucket capacity
	buckets  map[string]*evidenceBucket
	refusals map[string]int64
}

// evidenceBucket is one credential's tokens and the instant they were last refilled.
// The refill is computed from elapsed time at check time, so a credential that goes
// quiet pays nothing to stay tracked.
type evidenceBucket struct {
	tokens float64
	last   time.Time
}

// NewEvidenceLimiter builds a limiter for a sustained records-per-minute rate. The bucket
// starts full: a credential's first burst is legitimate, and the sustained rate is what
// the operator set.
func NewEvidenceLimiter(recordsPerMinute int) *EvidenceLimiter {
	if recordsPerMinute < 1 {
		recordsPerMinute = 1
	}
	rate := float64(recordsPerMinute) / 60.0
	return &EvidenceLimiter{
		rate:     rate,
		burst:    float64(recordsPerMinute),
		buckets:  make(map[string]*evidenceBucket),
		refusals: make(map[string]int64),
	}
}

// allow spends n tokens for the named credential. A refusal counts against that
// credential only, and the whole ask is granted or refused as one: a caller cannot
// half-spend a batch, because a batch is the unit the caller retries.
func (l *EvidenceLimiter) allow(p Principal, n int, now time.Time) bool {
	if l == nil {
		// No limiter wired is the same as an unbounded one; construction builds one, so
		// reaching here means a process wired around it on purpose. Fail open on rate,
		// because the alternative is refusing every record with no operator knob.
		return true
	}
	who := evidenceCaller(p)
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[who]
	if !ok {
		// The bucket starts full, so the credential's first batch is judged by the burst
		// bound, not by history it does not have.
		b = &evidenceBucket{tokens: l.burst, last: now}
		l.buckets[who] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < float64(n) {
		l.refusals[who]++
		return false
	}
	b.tokens -= float64(n)
	return true
}

// refusalCounts returns a copy of the per-credential refusal counts. A copy, because the
// status read is a snapshot: the counts keep moving after it is taken.
func (l *EvidenceLimiter) refusalCounts() map[string]int64 {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]int64, len(l.refusals))
	for k, v := range l.refusals {
		out[k] = v
	}
	return out
}

// refusalsTotal is the counter the status read shows: how many batches this process has
// refused for rate, across every credential. It is a gauge of the intake surface, not a
// per-submitter indictment; the per-credential counts are the same read's detail.
func (l *EvidenceLimiter) refusalsTotal() int64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var total int64
	for _, v := range l.refusals {
		total += v
	}
	return total
}

// evidenceCaller names the bucket a principal spends from. The token is the credential;
// an agent without a token is its own principal; anything else is the system itself,
// which is a named bucket so even internal submission is rate-visible.
func evidenceCaller(p Principal) string {
	switch {
	case p.TokenID != "":
		return "token:" + p.TokenID
	case p.AgentID != "":
		return "agent:" + p.AgentID
	default:
		return "system"
	}
}
