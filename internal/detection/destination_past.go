package detection

// What the new-destination detector learned: when each client is active and how often it brings
// in new domains, and which domains the deployment uses. Names and client ids are kept as hashes,
// because the detector only ever asks whether it has seen one. That makes the stored rows small;
// it does not make them anonymous.

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"slices"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

const (
	day         = 24 * time.Hour
	daySeconds  = int64(day / time.Second)
	hourSeconds = int64(time.Hour / time.Second)

	// pastDays is how many days of a client's rhythm are kept: the bits of a uint16.
	pastDays = 16
	// forgetDays is how long a client or domain nobody hears of is remembered. It is longer
	// than a monthly job's pause in the shortest month.
	forgetDays = 35
	// silentGap restarts the learning: with no lookup at all for this long the detector was
	// probably off, and what it knows is out of date.
	silentGap = 4 * daySeconds
)

// learnClock is when the learning began and the newest lookup seen, in Unix seconds.
type learnClock struct{ Began, Last int64 }

// domainPast is what is known of one domain.
type domainPast struct {
	First   int64 // Unix seconds
	LastDay int32
	Count   uint8 // clients that asked for it, up to one more than Users holds
	Users   [destinationUsers]uint64
}

// clientPast is one client's rhythm. Bit i of a day mask stands for i days before LastDay.
type clientPast struct {
	First   int64 // Unix seconds
	LastDay int32
	Active  uint16
	Hours   [24]uint16
	Brought [pastDays]uint8 // domains nobody used before, by days before LastDay
	Usual   recentMask      // the hours with a lookup for a domain that was not new

	// What follows was added in version 2 of the stored rows; see decode.

	Counted int64           // when the counts below began, in Unix seconds
	Fresh   recentMask      // the five-minute periods with a domain nobody used before
	Busiest [pastDays]uint8 // the most such periods in two hours, by days before LastDay
}

// maskBits is how many intervals a recentMask covers.
const maskBits = 24

// recentMask marks the latest intervals of a fixed length: the hours of a day, for one. Bit i
// stands for i intervals before Last.
type recentMask struct {
	Last int64 // counted from 1970
	Bits uint32
}

// until returns the marks of the 24 intervals that end with one, which is bit 0.
func (m recentMask) until(interval int64) uint32 {
	const window = 1<<maskBits - 1
	if ahead := interval - m.Last; ahead >= 0 {
		return m.Bits << min(ahead, 32) & window
	}
	return m.Bits >> min(m.Last-interval, 32) & window
}

// mark sets an interval.
func (m *recentMask) mark(interval int64) {
	if interval > m.Last {
		m.Bits, m.Last = m.until(interval), interval
	}
	if behind := m.Last - interval; behind < maskBits {
		m.Bits |= 1 << behind
	}
}

// hourOfDay is a moment's hour, 0 to 23, in UTC.
func hourOfDay(at int64) int { return int(at % daySeconds / hourSeconds) }

// stableHash64 hashes a key the same way in every process.
func stableHash64(s string) uint64 {
	sum := sha256.Sum256([]byte(s))
	return binary.BigEndian.Uint64(sum[:8])
}

func stableHash(s string) string {
	return string(binary.BigEndian.AppendUint64(nil, stableHash64(s)))
}

// tick moves the clock and forgets what is too old, once a day.
func (d *Destination) tick(at int64) {
	if d.clock.Began == 0 || at-d.clock.Last > silentGap {
		d.clock = learnClock{Began: at, Last: at}
		d.unsaved[clockKey] = true
	}
	if at <= d.clock.Last {
		return
	}
	if at/hourSeconds != d.clock.Last/hourSeconds {
		d.unsaved[clockKey] = true
	}
	if today := at / daySeconds; today != d.clock.Last/daySeconds {
		oldest := dayNumber(at) - forgetDays
		forget(d.clients, func(p clientPast) bool { return p.LastDay < oldest }, clientKey, d.unsaved)
		forget(d.once, func(p domainPast) bool { return p.LastDay < oldest }, domainKey, d.unsaved)
		forget(d.kept, func(p domainPast) bool { return p.LastDay < oldest }, domainKey, d.unsaved)
	}
	d.clock.Last = at
}

// forget drops the least recently active entries while they are too old.
func forget[V any](b *Bounded[V], old func(V) bool, kind string, unsaved map[string]bool) {
	for {
		key, value, ok := b.oldest()
		if !ok || !old(value) {
			return
		}
		b.Remove(key)
		unsaved[kind+key] = true
	}
}

// dayNumber is the day of a moment, counted from 1970. It fits for five million years.
func dayNumber(at int64) int32 { return int32(at / daySeconds) } // #nosec G115 -- see above

// client returns a client's past with this lookup's hour in it.
func (d *Destination) client(id string, at int64) *clientPast {
	c := d.clients.Entry(id, func() clientPast { return clientPast{First: at, LastDay: dayNumber(at)} })
	before := *c
	c.advance(dayNumber(at))
	if back := c.LastDay - dayNumber(at); back < pastDays {
		c.Active |= 1 << back
		c.Hours[hourOfDay(at)] |= 1 << back
	}
	c.First = min(c.First, at)
	if c.Counted == 0 {
		c.Counted = at
	}
	if *c != before {
		d.unsaved[clientKey+id] = true
	}
	return c
}

// advance shifts the days when a new one begins.
func (c *clientPast) advance(to int32) {
	n := to - c.LastDay
	if n <= 0 {
		return
	}
	c.LastDay = to
	c.Active <<= min(n, pastDays)
	for h := range c.Hours {
		c.Hours[h] <<= min(n, pastDays)
	}
	shiftDays(&c.Brought, n)
	shiftDays(&c.Busiest, n)
}

// shiftDays moves the counts of each day n days back.
func shiftDays(counts *[pastDays]uint8, n int32) {
	n = min(n, pastDays)
	copy(counts[n:], counts[:pastDays-n])
	clear(counts[:n])
}

// brought counts a domain nobody asked for before this client did. The client's first day does
// not count, because everything is new on it.
func (c *clientPast) brought(at int64) {
	back := c.LastDay - dayNumber(at)
	if back < pastDays && dayNumber(at) != dayNumber(c.First) && c.Brought[back] < 255 {
		c.Brought[back]++
	}
}

// since returns how many of the kept days are not before the day of a moment.
func (c *clientPast) since(at int64) int {
	return min(max(int(c.LastDay-dayNumber(at))+1, 0), pastDays)
}

// daysBefore is on how many days before a moment's day the client was active.
func (c *clientPast) daysBefore(at int64) int { return bits.OnesCount16(c.Active >> c.since(at)) }

// broughtBefore is how many new domains the client brought in before a moment's day.
func (c *clientPast) broughtBefore(at int64) (n int) {
	for _, b := range c.Brought[c.since(at):] {
		n += int(b)
	}
	return n
}

// steady reports whether the client, before a moment's day, ran around the clock and hardly ever
// took up a new domain: a server, an appliance.
func (c *clientPast) steady(at int64) bool {
	return c.broughtBefore(at) <= destinationSteady && c.longestPause(at) < destinationPause
}

// before is the evidence that a client hardly ever takes up new domains.
func (c *clientPast) before(at int64) Evidence {
	return Evidence{Metric: "new_domains_before", Value: float64(c.broughtBefore(at)), Threshold: destinationSteady, Comparator: "<="}
}

// idleAt reports whether the client was hardly ever active around an hour of the day, judged by
// the days before the new domain appeared, so that the domain's own lookups do not count. The
// hours beside it count too: a client that asks every two hours is not idle in between.
func (c *clientPast) idleAt(hour int, appeared int64) bool {
	around := c.Hours[(hour+23)%24] | c.Hours[hour] | c.Hours[(hour+1)%24]
	return bits.OnesCount16(around>>c.since(appeared))*destinationIdleShare <= c.daysBefore(appeared)
}

// longestPause is the longest run of idle hours in the client's day, across midnight too.
func (c *clientPast) longestPause(appeared int64) (longest int) {
	run := 0
	for h := range 48 {
		if !c.idleAt(h%24, appeared) {
			run = 0
			continue
		}
		run++
		longest = max(longest, min(run, 24))
	}
	return longest
}

// domain returns what is known of a domain and whether this lookup is the first. A domain moves
// to the set of used ones on its second day, so that names asked for once, however many, push out
// only each other.
func (d *Destination) domain(hash string, at int64) (p *domainPast, created bool) {
	today := dayNumber(at)
	if p = d.kept.At(hash); p == nil {
		p = d.once.Entry(hash, func() domainPast {
			created = true
			return domainPast{First: at, LastDay: today}
		})
	}
	if created {
		d.unsaved[domainKey+hash] = true
	}
	if today <= p.LastDay {
		return p, created
	}
	p.LastDay = today
	d.unsaved[domainKey+hash] = true
	if d.once.Has(hash) {
		moved := *p
		d.once.Remove(hash)
		p = d.kept.Entry(hash, func() domainPast { return moved })
	}
	return p, created
}

// known returns what is known of a domain without counting as a use of it.
func (d *Destination) known(hash string) (domainPast, bool) {
	if p, ok := d.kept.peek(hash); ok {
		return p, true
	}
	return d.once.peek(hash)
}

// addUser counts a client that asks for the domain and reports whether that changed anything.
func (p *domainPast) addUser(id string) bool {
	user := binary.BigEndian.Uint64([]byte(id))
	if p.Count > destinationUsers || slices.Contains(p.Users[:p.Count], user) {
		return false
	}
	if p.Count < destinationUsers {
		p.Users[p.Count] = user
	}
	p.Count++
	return true
}

// The kinds of memory key, and the version every value begins with.
const (
	clockKey      = "t"
	clientKey     = "c"
	domainKey     = "d"
	memoryVersion = 2
)

// clientSizeV1 is the size of a clientPast in rows of version 1, which end before Counted.
const clientSizeV1 = 8 + 4 + 2 + 2*24 + pastDays + 8 + 4

// Unsaved returns every change since the last Saved, for the store.
func (d *Destination) Unsaved() []storage.MemoryRow {
	out := make([]storage.MemoryRow, 0, len(d.unsaved))
	for key := range d.unsaved {
		row := storage.MemoryRow{Key: key[:1] + hex.EncodeToString([]byte(key[1:]))}
		if v := d.current(key); v != nil {
			value, err := binary.Append([]byte{memoryVersion}, binary.BigEndian, v)
			if err != nil {
				continue // only a type without a fixed size fails, and there is none here
			}
			row.Value = value
		}
		out = append(out, row)
	}
	return out
}

// current returns the current value of a memory key, or nil when it was forgotten.
func (d *Destination) current(key string) any {
	switch key[:1] {
	case clockKey:
		return d.clock
	case clientKey:
		if p, ok := d.clients.peek(key[1:]); ok {
			return p
		}
	case domainKey:
		if p, ok := d.known(key[1:]); ok {
			return p
		}
	}
	return nil
}

// Saved forgets the changes Unsaved returned: they are stored.
func (d *Destination) Saved() { clear(d.unsaved) }

// Remember restores what a previous process stored. A row it cannot read is removed from the
// store with the next pass.
func (d *Destination) Remember(rows []storage.MemoryRow) {
	var clients []remembered[clientPast]
	var domains []remembered[domainPast]
	for _, row := range rows {
		kind, key, ok := memoryKey(row.Key)
		if !ok {
			continue
		}
		read := false
		switch kind {
		case clockKey:
			read = decode(row.Value, &d.clock)
		case clientKey:
			clients, read = appendDecoded(clients, key, row.Value)
		case domainKey:
			domains, read = appendDecoded(domains, key, row.Value)
		}
		if !read {
			d.unsaved[kind+key] = true
		}
	}
	// The least recently active go in first, which keeps the order of eviction.
	slices.SortStableFunc(clients, func(a, b remembered[clientPast]) int { return cmp.Compare(a.value.LastDay, b.value.LastDay) })
	slices.SortStableFunc(domains, func(a, b remembered[domainPast]) int { return cmp.Compare(a.value.LastDay, b.value.LastDay) })
	for _, c := range clients {
		d.clients.Entry(c.key, func() clientPast { return c.value })
	}
	for _, p := range domains {
		set := d.once
		if dayNumber(p.value.First) < p.value.LastDay {
			set = d.kept
		}
		set.Entry(p.key, func() domainPast { return p.value })
	}
}

// memoryKey splits a stored key into its kind and the hash it was written from.
func memoryKey(stored string) (kind, key string, ok bool) {
	if stored == "" {
		return "", "", false
	}
	raw, err := hex.DecodeString(stored[1:])
	return stored[:1], string(raw), err == nil
}

// remembered is one stored entry with its key.
type remembered[V any] struct {
	key   string
	value V
}

func appendDecoded[V any](list []remembered[V], key string, value []byte) ([]remembered[V], bool) {
	r := remembered[V]{key: key}
	if !decode(value, &r.value) {
		return list, false
	}
	return append(list, r), true
}

// decode reads a stored value of exactly the right size. Version 1 differs only in clients,
// whose later fields are then zero: their counting begins with the next lookup.
func decode(value []byte, into any) bool {
	if len(value) == 0 {
		return false
	}
	version, fields := value[0], value[1:]
	if _, client := into.(*clientPast); client && version == 1 {
		fields = append(slices.Clone(fields), make([]byte, binary.Size(into)-clientSizeV1)...)
	}
	if version < 1 || version > memoryVersion || len(fields) != binary.Size(into) {
		return false
	}
	_, err := binary.Decode(fields, binary.BigEndian, into)
	return err == nil
}
