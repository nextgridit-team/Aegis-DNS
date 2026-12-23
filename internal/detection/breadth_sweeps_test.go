package detection

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// sweeps returns names of hosts, n of them from the given one on, asked for within half an hour.
func sweeps(client string, from, n int, at time.Time) []Record {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("%s-%s", hostWalk(100)[(from+i)%100], []string{"north", "south", "east", "west", "hill", "lake"}[(from+i)/100])
	}
	out := walk(client, names, at)
	for i := range out {
		out[i].At = at.Add(time.Duration(i) * 30 * time.Minute / time.Duration(n))
	}
	return out
}

// raised is whether the detector raises on records seen one by one, and the last candidate.
func raised(d *Breadth, recs []Record) (c Candidate, ok bool) {
	for i := range recs {
		for _, got := range d.Observe(recs[i:i+1], time.Time{}) {
			c, ok = got, true
		}
	}
	return c, ok
}

// relaunched stores what the detector learned and builds another from it.
func relaunched(d *Breadth, stored map[string][]byte) *Breadth {
	for _, row := range d.Unsaved() {
		if row.Value == nil {
			delete(stored, row.Key)
			continue
		}
		stored[row.Key] = row.Value
	}
	d.Saved()
	next := newBreadth()
	for _, k := range slices.Sorted(maps.Keys(stored)) {
		next.Remember([]storage.MemoryRow{{Key: k, Value: stored[k]}})
	}
	return next
}

const night = 24 * time.Hour

// TestARoutineSweepRaisesOnce pins the first finding, and the silence after it, for sweeps larger
// than what is kept of one window and across restarts.
func TestARoutineSweepRaisesOnce(t *testing.T) {
	for _, n := range []int{40, 300} {
		for _, restart := range []bool{false, true} {
			d, stored, nights := newBreadth(), map[string][]byte{}, []int{}
			for i := range 10 {
				if _, ok := raised(d, sweeps("c1", 0, n, entropyStart.Add(time.Duration(i)*night))); ok {
					nights = append(nights, i)
				}
				if restart {
					d = relaunched(d, stored)
				}
			}
			if !slices.Equal(nights, []int{0}) {
				t.Errorf("%d hosts, restart %v: raised in nights %v", n, restart, nights)
			}
		}
	}
}

// TestNewNamesOfASweeperRaise pins that a routine hides nothing but its own names.
func TestNewNamesOfASweeperRaise(t *testing.T) {
	d := newBreadth()
	raised(d, sweeps("c1", 0, 40, entropyStart))
	c, ok := raised(d, slices.Concat(sweeps("c1", 0, 40, entropyStart.Add(night)), sweeps("c1", 40, 20, entropyStart.Add(night+time.Hour))))
	if !ok || evidenceOf(c)["distinct_hosts"].Value != 20 || evidenceOf(c)["hosts_of_earlier_sweeps"].Value != 40 {
		t.Fatalf("raised %v: %+v", ok, c.Evidence)
	}
	if _, ok := raised(d, sweeps("c2", 0, 40, entropyStart.Add(3*night))); ok {
		t.Error("names another client met raised")
	}
	other := sweeps("c1", 0, 40, entropyStart.Add(4*night))
	for i := range other {
		other[i].Name = strings.Replace(other[i].Name, "example.com", "example.net", 1)
	}
	if _, ok := raised(d, other); !ok {
		t.Error("the same names under another parent did not raise")
	}
}

// TestAGrowingNetworkStaysFamiliar pins that a few new hosts a night never add up.
func TestAGrowingNetworkStaysFamiliar(t *testing.T) {
	d := newBreadth()
	for i := range 20 {
		if _, ok := raised(d, sweeps("c1", 0, 40+3*i, entropyStart.Add(time.Duration(i)*night))); ok != (i == 0) {
			t.Errorf("night %d: raised %v", i, ok)
		}
	}
}

// TestGuessesAreNeverFamiliar pins that a list of names that do not exist raises every time.
func TestGuessesAreNeverFamiliar(t *testing.T) {
	d, stored := newBreadth(), map[string][]byte{}
	for i := range 5 {
		recs := sweeps("c1", 0, 30, entropyStart.Add(time.Duration(i)*night))
		for j := range recs {
			recs[j].Rcode = rcodeNXDomain
		}
		if _, ok := raised(d, recs); !ok {
			t.Errorf("night %d did not raise", i)
		}
		d = relaunched(d, stored)
	}
}

// TestOnlyReportedNamesBecomeFamiliar pins that names from before the window of the first finding,
// which it did not count, are not kept with it.
func TestOnlyReportedNamesBecomeFamiliar(t *testing.T) {
	d := newBreadth()
	raised(d, slices.Concat(sweeps("c1", 0, 15, entropyStart), sweeps("c1", 100, 40, entropyStart.Add(5*time.Hour))))
	if _, ok := raised(d, sweeps("c1", 0, 25, entropyStart.Add(night))); !ok {
		t.Error("twenty-five names that no finding counted did not raise")
	}
}

// TestAMonthlySweepStaysFamiliar pins that every sweep renews what is known.
func TestAMonthlySweepStaysFamiliar(t *testing.T) {
	d, stored := newBreadth(), map[string][]byte{}
	for i := range 4 {
		if _, ok := raised(d, sweeps("c1", 0, 40, entropyStart.Add(time.Duration(i)*30*night))); ok != (i == 0) {
			t.Errorf("month %d: raised %v", i, ok)
		}
		d = relaunched(d, stored)
	}
}

// TestAWalkAcrossARestartRaises pins that names met just before a restart, and stored because the
// client has a routine, still count when the last window is replayed.
func TestAWalkAcrossARestartRaises(t *testing.T) {
	d, stored := newBreadth(), map[string][]byte{}
	raised(d, sweeps("c1", 0, 40, entropyStart))
	before, after := sweeps("c1", 40, 15, entropyStart.Add(night)), sweeps("c1", 55, 15, entropyStart.Add(night+time.Hour))
	raised(d, before)
	d = relaunched(d, stored)
	d.Observe(before, time.Time{}) // the replay
	if _, ok := raised(d, after); !ok {
		t.Error("thirty new names around a restart did not raise")
	}
}

// TestSweepsAreBoundedAndForgotten pins the caps, the counter, and that what is dropped leaves the store.
func TestSweepsAreBoundedAndForgotten(t *testing.T) {
	d, stored := newBreadth(), map[string][]byte{}
	raised(d, sweeps("c1", 0, 600, entropyStart))
	key := stableHash(pairKey("c1", "example.com"))
	if n := len(d.swept.At(key).names); n != sweptNames {
		t.Errorf("%d names kept, want %d", n, sweptNames)
	}
	if s := d.Structures()[2]; s.Name != "swept_parents" || s.Drops != 600-sweptNames || s.Cap != 8 {
		t.Errorf("structure %+v", s)
	}
	was := *d.swept.At(key)
	oldestFirst := slices.Concat(was.names[was.next:], was.names[:was.next])
	d = relaunched(d, stored)
	if got := d.swept.At(key); got == nil || !slices.Equal(got.names, oldestFirst) || got.lastDay != was.lastDay {
		t.Error("the restarted detector knows something else")
	}
	raised(d, sweeps("late", 0, 1, entropyStart.Add((forgetDays+5)*night)))
	relaunched(d, stored)
	if d.swept.Len() != 0 || len(stored) != 0 {
		t.Errorf("%d pairs and %d rows after %d idle days", d.swept.Len(), len(stored), forgetDays+5)
	}
}

// TestADamagedSweepIsRemoved pins that a row that cannot be read costs one entry and does not stay.
func TestADamagedSweepIsRemoved(t *testing.T) {
	whole := sweptParent{lastDay: 3, names: []sweptName{{1, 2}}}.encode()
	for _, value := range [][]byte{nil, whole[:4], whole[:9], append([]byte{sweptVersion + 1}, whole[1:]...), append(whole[:5:5], make([]byte, 8*(sweptNames+1))...)} {
		d := newBreadth()
		d.Remember([]storage.MemoryRow{{Key: sweptKey + "01", Value: value}, {Key: ""}})
		if got := d.Unsaved(); d.swept.Len() != 0 || len(got) != 1 || got[0].Key != sweptKey+"01" || got[0].Value != nil {
			t.Errorf("a row of %d bytes: %+v is to be written", len(value), got)
		}
	}
}

// TestTheLeastRecentSweepGoesFirst pins that a pair pushed out leaves the store, and that
// restoring keeps the order of eviction.
func TestTheLeastRecentSweepGoesFirst(t *testing.T) {
	d, stored := newBreadth(), map[string][]byte{}
	for i := range 14 {
		raised(d, sweeps(fmt.Sprintf("c%d", i), 40*i, 40, entropyStart.Add(time.Duration(i)*night)))
		relaunched(d, stored)
	}
	if gone := d.swept.Evictions(); len(stored) != 8 || gone == 0 {
		t.Errorf("%d rows stored for 8 pairs, %d pushed out", len(stored), gone)
	}
	var rows []storage.MemoryRow
	for i := range 9 {
		rows = append(rows, storage.MemoryRow{Key: fmt.Sprintf("%s0%d", sweptKey, i), Value: sweptParent{lastDay: int32(20 - i)}.encode()})
	}
	d = newBreadth()
	d.Remember(rows)
	if d.swept.Has("\x08") || !d.swept.Has("\x00") {
		t.Error("the most recent sweep went first")
	}
}
