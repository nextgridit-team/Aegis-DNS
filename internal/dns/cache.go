package dns

import (
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"
)

// cacheKey is the answer-cache identity of a question. The DO bit is part of it
// because a DNSSEC-OK query can receive records a non-DO query must not be served
// from cache.
//
// view is the upstream set the question's route selected (see ViewSelector). The
// cache is one map for the whole process, so without it two clients routed to
// different upstreams — the split-horizon case: an internal server for one subnet,
// the public resolver for another — share one entry, and whichever asked first
// answers for both until the TTL runs out. The identity a decision is made on is the
// client's, so the cached answer has to be identified the same way.
type cacheKey struct {
	name   string
	qtype  uint16
	qclass uint16
	do     bool
	view   string
}

// ViewSelector is implemented by an Exchanger that can name, without exchanging
// anything, the upstream set it would use for a question and client tag. The
// resolver's router implements it; an Exchanger that does not route by tag leaves the
// cache unpartitioned, which is correct when every client reaches one view.
//
// The empty string is a legitimate answer meaning "this exchanger has one view".
type ViewSelector interface {
	CacheView(req *mdns.Msg, tag string) string
}

// cacheEntry is one cached response: the answer section, the rcode, and the instant
// it stops being servable.
type cacheEntry struct {
	answer  []mdns.RR
	rcode   int
	expires time.Time
}

// Cache is the positive/negative answer cache. It is bounded by entry count, clamps
// every TTL into the configured window, and never serves a record past its expiry.
type Cache struct {
	maxEntries  int
	minTTL      time.Duration
	maxTTL      time.Duration
	negativeTTL time.Duration

	mu      sync.RWMutex
	entries map[cacheKey]cacheEntry

	hits   atomic.Uint64
	misses atomic.Uint64
	served atomic.Uint64
}

// NewCache builds a cache. maxEntries <= 0 disables caching entirely (Get always
// misses, Put is a no-op), which is how config's "0 disables the cache" behaves.
func NewCache(maxEntries int, minTTL, maxTTL, negativeTTL time.Duration) *Cache {
	return &Cache{
		maxEntries:  maxEntries,
		minTTL:      minTTL,
		maxTTL:      maxTTL,
		negativeTTL: negativeTTL,
		entries:     make(map[cacheKey]cacheEntry),
	}
}

// Hits, Misses and Served report cache counters; Hits+Misses counts lookups.
func (c *Cache) Hits() uint64   { return c.hits.Load() }
func (c *Cache) Misses() uint64 { return c.misses.Load() }
func (c *Cache) Served() uint64 { return c.served.Load() }

// Enabled reports whether the cache does anything.
func (c *Cache) Enabled() bool { return c != nil && c.maxEntries > 0 }

// clampTTL bounds a response TTL into [minTTL, maxTTL].
func (c *Cache) clampTTL(ttl uint32) uint32 {
	d := time.Duration(ttl) * time.Second
	if c.minTTL > 0 && d < c.minTTL {
		d = c.minTTL
	}
	if c.maxTTL > 0 && d > c.maxTTL {
		d = c.maxTTL
	}
	return uint32(d / time.Second)
}

// Get returns a cached response with its TTLs rewritten to the time remaining.
// The returned records are fresh copies: a caller may mutate them without touching
// what other queries will be served.
func (c *Cache) Get(k cacheKey, now time.Time) ([]mdns.RR, int, bool) {
	if !c.Enabled() {
		return nil, 0, false
	}
	c.mu.RLock()
	e, ok := c.entries[k]
	c.mu.RUnlock()
	if !ok || !now.Before(e.expires) {
		c.misses.Add(1)
		return nil, 0, false
	}
	c.hits.Add(1)
	c.served.Add(1)
	return rewriteTTL(e.answer, e.expires, now), e.rcode, true
}

// Put stores a response. A negative response (NXDOMAIN/NODATA) is stored under
// negative_ttl; a positive one under the minimum TTL of its records, clamped.
func (c *Cache) Put(k cacheKey, rcode int, answer []mdns.RR, now time.Time) {
	if !c.Enabled() {
		return
	}

	var ttl uint32
	switch {
	case rcode != mdns.RcodeSuccess || len(answer) == 0:
		ttl = uint32(c.negativeTTL / time.Second)
	default:
		ttl = c.clampTTL(minRecordTTL(answer))
	}
	if ttl == 0 {
		return
	}

	copied := make([]mdns.RR, 0, len(answer))
	for _, rr := range answer {
		cp := mdns.Copy(rr)
		if cp == nil {
			continue
		}
		cp.Header().Ttl = ttl
		copied = append(copied, cp)
	}

	c.mu.Lock()
	if len(c.entries) >= c.maxEntries {
		c.sweepLocked(now)
	}
	c.entries[k] = cacheEntry{answer: copied, rcode: rcode, expires: now.Add(time.Duration(ttl) * time.Second)}
	c.mu.Unlock()
}

// sweepLocked drops expired entries, then evicts arbitrary entries until there is
// room for one more. It is the bound that keeps the cache from growing with traffic.
func (c *Cache) sweepLocked(now time.Time) {
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
	for k := range c.entries {
		if len(c.entries) < c.maxEntries {
			break
		}
		delete(c.entries, k)
	}
}

// minRecordTTL is the smallest TTL in a response, which is how long the whole
// answer can be served.
func minRecordTTL(answer []mdns.RR) uint32 {
	first := true
	var min uint32
	for _, rr := range answer {
		ttl := rr.Header().Ttl
		if first || ttl < min {
			min = ttl
			first = false
		}
	}
	return min
}

// rewriteTTL returns copies of the records with their TTLs set to the time left
// before expiry.
func rewriteTTL(answer []mdns.RR, expires, now time.Time) []mdns.RR {
	remaining := expires.Sub(now)
	if remaining < 0 {
		remaining = 0
	}
	ttl := uint32(remaining / time.Second)
	out := make([]mdns.RR, 0, len(answer))
	for _, rr := range answer {
		cp := mdns.Copy(rr)
		if cp == nil {
			continue
		}
		cp.Header().Ttl = ttl
		out = append(out, cp)
	}
	return out
}
