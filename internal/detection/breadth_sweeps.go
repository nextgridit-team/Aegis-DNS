package detection

// Names a client met before.
//
// An inventory or an audit asks for the same hosts every night or every week, and looks like a
// walk each time. What tells them apart is that a routine meets the names it met before. So when
// a client raises, the names it met are kept, and they do not count again in a later sweep. Only
// names that existed are kept: a list of guesses stays a list of guesses, however often it is tried.
//
// New names always count, so a walk raises on a client with a routine too. What a repeat of the
// very same walk loses is a second finding, not the first.
//
// Hours in between are more than a replay after a restart covers, so this is stored. As with the
// new-destination detector, names and clients are kept as hashes.

import (
	"encoding/binary"
	"encoding/hex"
	"slices"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

const (
	// sweptNames is how many names are kept for one client and parent, the latest ones.
	sweptNames = 512
	// sweptVersion begins every stored value.
	sweptVersion = 1
	// sweptKey is the kind of the stored keys.
	sweptKey = "s"
)

var _ Learner = (*Breadth)(nil)

// sweptParent is what one client met under one parent.
type sweptParent struct {
	lastDay int32
	next    int // the oldest name, once full
	names   []sweptName
}

// sweptName is a name's hash and when the client first met it, in Unix seconds.
type sweptName struct{ hash, at uint32 }

// nameHash is a hash that is the same in every process.
func nameHash(s string) uint32 { return uint32(stableHash64(s) >> 32) } // #nosec G115 -- the upper half

func unix32(seconds int64) uint32 { return uint32(max(seconds, 0)) } // #nosec G115 -- fits until 2106

// metBefore reports whether the client met a name in an earlier sweep of the parent, at least a
// window ago. When there was such a sweep, a name that is new and exists is kept for the next one.
func (d *Breadth) metBefore(r Record, parent string, name uint32) bool {
	key := stableHash(pairKey(r.ClientID, parent))
	swept := d.swept.At(key)
	if swept == nil {
		return false
	}
	at := r.At.Unix()
	if today := dayNumber(at); today > swept.lastDay {
		swept.lastDay = today
		d.unsaved[sweptKey+key] = true
	}
	if i := slices.IndexFunc(swept.names, func(n sweptName) bool { return n.hash == name }); i >= 0 {
		return at-int64(swept.names[i].at) > int64(d.cfg.Window.Seconds())
	}
	if r.Rcode != rcodeNXDomain {
		d.keep(key, swept, sweptName{name, unix32(at)})
	}
	return false
}

// keep adds a name, in place of the oldest when there are too many.
func (d *Breadth) keep(key string, swept *sweptParent, n sweptName) {
	d.unsaved[sweptKey+key] = true
	if len(swept.names) < sweptNames {
		swept.names = append(swept.names, n)
		return
	}
	swept.names[swept.next] = n
	swept.next = (swept.next + 1) % sweptNames
	d.forgotten++
}

// firstSweep keeps the names of the sweep that raised, unless there was one before.
func (d *Breadth) firstSweep(r Record, parent string, set *hostSet) {
	key := stableHash(pairKey(r.ClientID, parent))
	if d.swept.Has(key) {
		return
	}
	swept := d.swept.Entry(key, func() sweptParent { return sweptParent{lastDay: dayNumber(r.At.Unix())} })
	for _, h := range set.hosts {
		if !h.missing && d.fresh(r.At, h) {
			d.keep(key, swept, sweptName{h.name, unix32(h.first / 1e9)})
		}
	}
}

// forgetOld drops, once a day, the sweeps that were not repeated for a long time.
func (d *Breadth) forgetOld(at int64) {
	today := dayNumber(at)
	if today <= d.today {
		return
	}
	d.today = today
	forget(d.swept, func(s sweptParent) bool { return s.lastDay < today-forgetDays }, sweptKey, d.unsaved)
}

// Learning is always false: the detector raises from the start.
func (d *Breadth) Learning() bool { return false }

// Unsaved returns every change since the last Saved, for the store.
func (d *Breadth) Unsaved() []storage.MemoryRow {
	out := make([]storage.MemoryRow, 0, len(d.unsaved))
	for key := range d.unsaved {
		row := storage.MemoryRow{Key: key[:1] + hex.EncodeToString([]byte(key[1:]))}
		if s, ok := d.swept.peek(key[1:]); ok {
			row.Value = s.encode()
		}
		out = append(out, row)
	}
	return out
}

// Saved forgets the changes Unsaved returned: they are stored.
func (d *Breadth) Saved() { clear(d.unsaved) }

// Remember restores what a previous process stored. A row it cannot read is removed from the
// store with the next pass.
func (d *Breadth) Remember(rows []storage.MemoryRow) {
	var list []remembered[sweptParent]
	for _, row := range rows {
		kind, key, ok := memoryKey(row.Key)
		if !ok {
			continue
		}
		swept, read := decodeSwept(row.Value)
		if kind != sweptKey || !read {
			d.unsaved[kind+key] = true
			continue
		}
		list = append(list, remembered[sweptParent]{key, swept})
	}
	// The least recently active go in first, which keeps the order of eviction.
	slices.SortStableFunc(list, func(a, b remembered[sweptParent]) int { return int(a.value.lastDay) - int(b.value.lastDay) })
	for _, s := range list {
		d.swept.Entry(s.key, func() sweptParent { return s.value })
	}
}

// encode writes the version, the last day and the names, the oldest first.
func (s sweptParent) encode() []byte {
	out := make([]byte, 0, 5+8*len(s.names))
	out = append(out, sweptVersion)
	out = binary.BigEndian.AppendUint32(out, unix32(int64(s.lastDay)))
	for _, n := range slices.Concat(s.names[s.next:], s.names[:s.next]) {
		out = binary.BigEndian.AppendUint32(out, n.hash)
		out = binary.BigEndian.AppendUint32(out, n.at)
	}
	return out
}

func decodeSwept(value []byte) (s sweptParent, ok bool) {
	if len(value) < 5 || value[0] != sweptVersion || (len(value)-5)%8 != 0 || len(value) > 5+8*sweptNames {
		return s, false
	}
	s.lastDay = int32(binary.BigEndian.Uint32(value[1:])) // #nosec G115 -- a day number; see dayNumber
	for rest := value[5:]; len(rest) > 0; rest = rest[8:] {
		s.names = append(s.names, sweptName{binary.BigEndian.Uint32(rest), binary.BigEndian.Uint32(rest[4:])})
	}
	return s, true
}
