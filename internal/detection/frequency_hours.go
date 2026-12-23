package detection

// The hours at which a client is usually busy.
//
// A nightly backup and a program that starts at two in the morning rise alike, and the hour before
// says nothing about either. The client's own earlier days do. So for every client that was ever
// busy, the busiest rate of each hour is kept for fifteen days. A rise is usual, and raises nothing,
// when the client was about as busy at about the same time on several of the last days, or in both
// of the last two weeks. The first ones raise, because nobody can know yet that they come back.
//
// A client that is busy for most of the day has no usual hours. It raises as it did before, or a
// program that never pauses would be its own excuse after a few days.
//
// The days are more than a replay after a restart covers, so this is stored, by a hash of the client.

import (
	"encoding/binary"
	"encoding/hex"
	"math"
	"slices"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

const (
	dayHours = 24
	// usualHours is how many hours are kept: two weeks, and a day so that the hours around the
	// same time two weeks ago are complete.
	usualHours = 15 * dayHours
	// usualDays is how many of the last seven days must have been as busy.
	usualDays = 3
	// usualRise is how many times an earlier day's rate still counts as about as busy. It is below
	// the ratio that makes a rise, so a rise on top of a usual one is still seen.
	usualRise = 2
	// constantHours is how many busy hours in a day are too many for a routine.
	constantHours = 12
	// rateScale is the precision of a kept rate: tenths of a query per minute.
	rateScale = 10

	usualVersion = 1
	usualKey     = "h"
)

var _ Learner = (*Frequency)(nil)

// clientHours is the busiest rate of each hour a client was busy in, in tenths of a query per minute.
type clientHours struct {
	last  int64 // the newest hour in the ring, counted from 1970
	peaks [usualHours]uint16
}

// at is the rate of an hour, zero outside the ring.
func (c *clientHours) at(hour int64) uint16 {
	if hour < 0 || hour > c.last || hour <= c.last-usualHours {
		return 0
	}
	return c.peaks[hour%usualHours]
}

// put raises the rate of an hour and reports whether that changed anything.
func (c *clientHours) put(hour int64, rate uint16) bool {
	if hour <= c.last-usualHours {
		return false
	}
	for h := max(c.last+1, hour-usualHours+1); h <= hour; h++ {
		c.peaks[h%usualHours] = 0
	}
	c.last = max(c.last, hour)
	if c.peaks[hour%usualHours] >= rate {
		return false
	}
	c.peaks[hour%usualHours] = rate
	return true
}

// earlier is what the client's earlier days say about a rate.
type earlier struct {
	peak  float64 // the busiest rate at about this time on an earlier day
	days  int     // how many of the last seven days were about as busy at this time
	weeks int     // the same for the same weekday, one and two weeks ago
}

func (e earlier) usual() bool { return e.days >= usualDays || e.weeks == 2 }

// compare looks at the hours around the same time on the last seven days and two weeks ago.
func (c *clientHours) compare(hour int64, current float64) earlier {
	var e earlier
	busy := 0
	for h := hour - dayHours + 1; h <= hour; h++ {
		if c.at(h) > 0 {
			busy++
		}
	}
	if busy > constantHours {
		return e
	}
	for _, back := range [...]int64{1, 2, 3, 4, 5, 6, 7, 14} {
		same := hour - back*dayHours
		peak := float64(max(c.at(same-1), c.at(same), c.at(same+1))) / rateScale
		e.peak = max(e.peak, peak)
		if current > usualRise*peak {
			continue
		}
		if back <= 7 {
			e.days++
		}
		if back >= 7 {
			e.weeks++
		}
	}
	return e
}

// busyAt compares a busy client's rate with its earlier days, and keeps it for the later ones.
func (d *Frequency) busyAt(client string, minute int64, current float64) earlier {
	hour, key := minute/60, stableHash(client)
	d.forgetHours(hour)
	c := d.hours.Entry(key, func() clientHours { return clientHours{last: hour} })
	e := c.compare(hour, current)
	if c.put(hour, uint16(min(math.Round(current*rateScale), math.MaxUint16))) {
		d.unsaved[usualKey+key] = true
	}
	return e
}

// forgetHours drops, once an hour, the clients that were not busy for as long as hours are kept.
func (d *Frequency) forgetHours(hour int64) {
	if hour <= d.hour {
		return
	}
	d.hour = hour
	forget(d.hours, func(c clientHours) bool { return c.last <= hour-usualHours }, usualKey, d.unsaved)
}

// Learning is always false: the detector raises from the start.
func (d *Frequency) Learning() bool { return false }

// Unsaved returns every change since the last Saved, for the store.
func (d *Frequency) Unsaved() []storage.MemoryRow {
	out := make([]storage.MemoryRow, 0, len(d.unsaved))
	for key := range d.unsaved {
		row := storage.MemoryRow{Key: key[:1] + hex.EncodeToString([]byte(key[1:]))}
		if c, ok := d.hours.peek(key[1:]); ok {
			row.Value = c.encode()
		}
		out = append(out, row)
	}
	return out
}

// Saved forgets the changes Unsaved returned: they are stored.
func (d *Frequency) Saved() { clear(d.unsaved) }

// Remember restores what a previous process stored. A row it cannot read is removed from the
// store with the next pass.
func (d *Frequency) Remember(rows []storage.MemoryRow) {
	var list []remembered[clientHours]
	for _, row := range rows {
		kind, key, ok := memoryKey(row.Key)
		if !ok {
			continue
		}
		hours, read := decodeHours(row.Value)
		if kind != usualKey || !read {
			d.unsaved[kind+key] = true
			continue
		}
		list = append(list, remembered[clientHours]{key, hours})
	}
	// The least recently busy go in first, which keeps the order of eviction.
	slices.SortStableFunc(list, func(a, b remembered[clientHours]) int { return int(a.value.last - b.value.last) })
	for _, c := range list {
		d.hours.Entry(c.key, func() clientHours { return c.value })
	}
}

// encode writes the version, the newest hour, and for each busy hour how long before that it was
// and its rate.
func (c *clientHours) encode() []byte {
	out := binary.BigEndian.AppendUint32([]byte{usualVersion}, unix32(c.last))
	for back := range uint16(usualHours) {
		if rate := c.at(c.last - int64(back)); rate > 0 {
			out = binary.BigEndian.AppendUint16(out, back)
			out = binary.BigEndian.AppendUint16(out, rate)
		}
	}
	return out
}

func decodeHours(value []byte) (c clientHours, ok bool) {
	if len(value) < 5 || value[0] != usualVersion || (len(value)-5)%4 != 0 {
		return c, false
	}
	c.last = int64(binary.BigEndian.Uint32(value[1:]))
	for rest := value[5:]; len(rest) > 0; rest = rest[4:] {
		back := int64(binary.BigEndian.Uint16(rest))
		if back >= usualHours || back > c.last {
			return c, false
		}
		c.peaks[(c.last-back)%usualHours] = binary.BigEndian.Uint16(rest[2:])
	}
	return c, true
}
