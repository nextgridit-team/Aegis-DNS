package detection

// The bounded state a detector keeps, and the factory that builds it.
//
// The design's rule: every per-client or per-domain structure holds at most its
// configured number of entries, and the least-recently-active entry is evicted when a
// new key arrives at the cap. "Least recently active" follows the order Observe touched
// the entry, which the pass hands it — never a wall clock — so eviction order is
// deterministic under a test's injected time and the same replay always leaves the same
// state behind.
//
// A detector builds its structures through StateFactory rather than with a plain map,
// so the caps come from the runtime's configuration, the counters are the runtime's
// own, and the status read can report every structure it handed out. The rule is
// stated, not type-forced: a detector that keeps uncounted state hides it from status,
// and that is a review finding, not a runtime failure.

// StateFactory builds the bounded structures a detector keeps, with the caps the
// runtime's configuration sets. Build all of a detector's state through it.
type StateFactory struct {
	// MaxClients caps every per-client structure: the number of clients whose state
	// lives in memory at once.
	MaxClients int
	// MaxDomains caps every per-domain structure. It is larger than MaxClients because
	// domain cardinality is the open internet's, not the local network's.
	MaxDomains int
}

// Clients builds a bounded map keyed by client id, reported under name.
func (f StateFactory) Clients[V any](name string) *Bounded[V] {
	return newBounded[V](name, f.MaxClients)
}

// Domains builds a bounded map keyed by domain, reported under name.
func (f StateFactory) Domains[V any](name string) *Bounded[V] {
	return newBounded[V](name, f.MaxDomains)
}

// entry is one key's slot, linked into Bounded's activity order by its own fields. The
// links live on the entry rather than in a container's wrapper objects, so touching an
// entry never needs a type assertion on the way back out.
type entry[V any] struct {
	key        string
	value      V
	prev, next *entry[V]
}

// Bounded is a map that holds at most its cap, evicting the least-recently-active entry
// when a new key arrives at the cap. At is a touch; Entry is a touch that creates.
//
// A Bounded value belongs to one goroutine — the pass that feeds its detector — so it
// takes no lock. The status read goes through the runtime's Structures report, which the
// pass itself writes between passes.
type Bounded[V any] struct {
	name      string
	cap       int
	entries   map[string]*entry[V]
	head      *entry[V] // least recently active
	tail      *entry[V] // most recently active
	evictions int64
	// onEvict, when set, sees each entry a full structure removes.
	onEvict func(key string, value V)
}

func newBounded[V any](name string, cap int) *Bounded[V] {
	if cap < 1 {
		cap = 1
	}
	return &Bounded[V]{
		name:    name,
		cap:     cap,
		entries: make(map[string]*entry[V], cap),
	}
}

// unlink takes an entry out of the activity order.
func (b *Bounded[V]) unlink(e *entry[V]) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		b.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		b.tail = e.prev
	}
	e.prev, e.next = nil, nil
}

// linkBack makes an entry the most recently active one.
func (b *Bounded[V]) linkBack(e *entry[V]) {
	e.prev, e.next = b.tail, nil
	if b.tail != nil {
		b.tail.next = e
	} else {
		b.head = e
	}
	b.tail = e
}

// At returns the entry for key and marks it active, or nil when absent.
func (b *Bounded[V]) At(key string) *V {
	e, ok := b.entries[key]
	if !ok {
		return nil
	}
	b.unlink(e)
	b.linkBack(e)
	return &e.value
}

// Entry returns the entry for key, building it with build when absent. At the cap, the
// least-recently-active entry is evicted and counted first. The key becomes the most
// recently active one.
func (b *Bounded[V]) Entry(key string, build func() V) *V {
	if e, ok := b.entries[key]; ok {
		b.unlink(e)
		b.linkBack(e)
		return &e.value
	}
	if len(b.entries) >= b.cap {
		if oldest := b.head; oldest != nil {
			b.unlink(oldest)
			delete(b.entries, oldest.key)
			b.evictions++
			if b.onEvict != nil {
				b.onEvict(oldest.key, oldest.value)
			}
		}
	}
	e := &entry[V]{key: key, value: build()}
	b.entries[key] = e
	b.linkBack(e)
	return &e.value
}

// peek returns a copy of the value for key. Like Has, it does not count as activity.
func (b *Bounded[V]) peek(key string) (V, bool) {
	e, ok := b.entries[key]
	if !ok {
		var zero V
		return zero, false
	}
	return e.value, true
}

// Has reports whether key is present. It does not count as activity.
func (b *Bounded[V]) Has(key string) bool {
	_, ok := b.entries[key]
	return ok
}

// oldest returns the least recently active entry without touching it.
func (b *Bounded[V]) oldest() (key string, value V, ok bool) {
	if b.head == nil {
		return "", value, false
	}
	return b.head.key, b.head.value, true
}

// Remove drops key if present, uncounted: removal is the caller's own doing, not a
// full structure's.
func (b *Bounded[V]) Remove(key string) {
	if e, ok := b.entries[key]; ok {
		b.unlink(e)
		delete(b.entries, key)
	}
}

// Len is the number of entries held; it never exceeds the cap.
func (b *Bounded[V]) Len() int { return len(b.entries) }

// Cap is the entry bound the structure was built with.
func (b *Bounded[V]) Cap() int { return b.cap }

// Evictions counts entries the full structure removed to make room.
func (b *Bounded[V]) Evictions() int64 { return b.evictions }

// report renders the structure for the status read.
func (b *Bounded[V]) report() Structure {
	return Structure{
		Name:      b.name,
		Cap:       b.cap,
		Len:       len(b.entries),
		Evictions: b.evictions,
	}
}
