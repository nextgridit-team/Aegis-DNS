package detection

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// rateDays drives a detector through days on which a client is busy, and can restart it.
type rateDays struct {
	d     *Frequency
	store map[string][]byte
}

func newRateDays() *rateDays { return &rateDays{d: newFrequency(), store: map[string][]byte{}} }

// busy lets the client ask perMinute times a minute for a quarter of an hour, after an hour with
// little to do, and returns the last candidate it raised.
func (h *rateDays) busy(client string, day int, clock time.Duration, perMinute int) (last *Candidate) {
	from := entropyStart.Truncate(24 * time.Hour).Add(time.Duration(day)*24*time.Hour + clock)
	quiet := make([]int, 75)
	quiet[0] = 1
	for i := 60; i < 75; i++ {
		quiet[i] = perMinute
	}
	for _, r := range minuteCounts(client, from.Add(-time.Hour), quiet) {
		for _, c := range h.d.Observe([]Record{r}, r.At) {
			last = &c
		}
	}
	return last
}

// save stores what changed.
func (h *rateDays) save() {
	for _, row := range h.d.Unsaved() {
		if row.Value == nil {
			delete(h.store, row.Key)
			continue
		}
		h.store[row.Key] = row.Value
	}
	h.d.Saved()
}

// restart hands what the detector stored to a new one.
func (h *rateDays) restart() {
	h.save()
	h.d = newFrequency()
	var rows []storage.MemoryRow
	for key, value := range h.store {
		rows = append(rows, storage.MemoryRow{Key: key, Value: value})
	}
	h.d.Remember(rows)
}

// TestARoutineBecomesUsual pins on which days a repeated busy quarter of an hour raises.
func TestARoutineBecomesUsual(t *testing.T) {
	for _, tc := range []struct {
		name string
		days []int
		rate func(day int) int
		want []int
	}{
		{"every night", []int{0, 1, 2, 3, 4, 20}, nil, []int{0, 1, 2, 20}},
		{"every other night", []int{0, 2, 4, 6, 8}, nil, []int{0, 2, 4}},
		{"every third night", []int{0, 3, 6, 9}, nil, []int{0, 3, 6, 9}},
		{"every week", []int{0, 7, 14, 21}, nil, []int{0, 7}},
		{"every two weeks", []int{0, 14, 28}, nil, []int{0, 14, 28}},
		{"twice as busy", []int{0, 1, 2, 3}, func(d int) int { return 5 + 5*(d/3) }, []int{0, 1, 2}},
		{"three times as busy", []int{0, 1, 2, 3}, func(d int) int { return 5 + 10*(d/3) }, []int{0, 1, 2, 3}},
	} {
		for _, restart := range []bool{false, true} {
			h, got := newRateDays(), []int(nil)
			for _, day := range tc.days {
				rate := 5
				if tc.rate != nil {
					rate = tc.rate(day)
				}
				if h.busy("c1", day, 2*time.Hour, rate) != nil {
					got = append(got, day)
				}
				if restart {
					h.restart()
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s, restart %v: raised on days %v, want %v", tc.name, restart, got, tc.want)
			}
		}
	}
}

// TestAnotherHourIsNotUsual moves a rise away from the hours of a routine, and to another client.
func TestAnotherHourIsNotUsual(t *testing.T) {
	for _, tc := range []struct {
		client string
		clock  time.Duration
		raises bool
	}{
		{"c1", 2 * time.Hour, false},
		{"c1", 3*time.Hour + 10*time.Minute, false},
		{"c1", time.Hour + 10*time.Minute, false},
		{"c1", 4*time.Hour + 10*time.Minute, true},
		{"c1", 14 * time.Hour, true},
		{"c2", 2 * time.Hour, true},
	} {
		h := newRateDays()
		for day := range 5 {
			h.busy("c1", day, 2*time.Hour, 5)
		}
		if got := h.busy(tc.client, 5, tc.clock, 5) != nil; got != tc.raises {
			t.Errorf("%s at %v: raised %v, want %v", tc.client, tc.clock, got, tc.raises)
		}
	}
}

// TestAFindingShowsTheEarlierRate also pins that a rise seen before ranks lower.
func TestAFindingShowsTheEarlierRate(t *testing.T) {
	h := newRateDays()
	first := h.busy("c1", 0, 2*time.Hour, 5)
	if first == nil || first.Severity != "medium" || slices.ContainsFunc(first.Evidence, func(e Evidence) bool { return e.Metric == "same_hours_queries_per_minute" }) {
		t.Fatalf("the first rise is %+v, want medium and no earlier rate", first)
	}
	want := []Evidence{
		{Metric: "same_hours_queries_per_minute", Value: 5, Threshold: 0, Comparator: ">"},
		{Metric: "earlier_days_as_busy", Value: 1, Threshold: 3, Comparator: "<"},
	}
	second := h.busy("c1", 1, 2*time.Hour, 5)
	if second == nil || second.Severity != "low" || second.Confidence != "low" || !reflect.DeepEqual(second.Evidence[len(second.Evidence)-2:], want) {
		t.Errorf("the second rise is %+v, want low and %+v", second, want)
	}
	want[1].Value = 0
	above := h.busy("c1", 2, 2*time.Hour, 20)
	if above == nil || above.Severity != "medium" || !reflect.DeepEqual(above.Evidence[len(above.Evidence)-2:], want) {
		t.Errorf("a rise far above the usual one is %+v, want medium and %+v", above, want)
	}
}

// TestAClientThatNeverPausesKeepsRaising: being busy all day is not a routine.
func TestAClientThatNeverPausesKeepsRaising(t *testing.T) {
	for _, tc := range []struct {
		hours  int
		raises bool
	}{{24, true}, {13, true}, {12, false}} {
		d := newFrequency()
		var last []Candidate
		for day := range 6 {
			from := entropyStart.Truncate(24 * time.Hour).Add(time.Duration(day) * 24 * time.Hour)
			last = nil
			for i, r := range minuteCounts("c1", from, slices.Repeat([]int{4}, tc.hours*60-1)) {
				if got := d.Observe([]Record{r}, r.At); i > 4*60*(tc.hours-1)+60 {
					last = append(last, got...)
				}
			}
		}
		if (len(last) > 0) != tc.raises {
			t.Errorf("busy for %d hours a day: %d candidates in the last hour of the sixth day", tc.hours, len(last))
		}
	}
}

// TestUsualHoursAreBounded covers eviction, forgetting and rows that cannot be read.
func TestUsualHoursAreBounded(t *testing.T) {
	h := newRateDays()
	for i := range 11 {
		h.busy(fmt.Sprintf("c%d", i), 0, time.Duration(2+i)*time.Hour, 5)
		h.save()
	}
	h.restart()
	if len(h.store) != 8 || h.d.hours.Len() != 8 {
		t.Errorf("%d rows and %d clients kept, want 8", len(h.store), h.d.hours.Len())
	}
	h.busy("late", 16, 2*time.Hour, 5)
	h.restart()
	if len(h.store) != 1 || h.d.hours.Len() != 1 {
		t.Errorf("%d rows and %d clients after sixteen days, want 1", len(h.store), h.d.hours.Len())
	}

	good := (&clientHours{last: 500000}).encode()
	for _, bad := range [][]byte{nil, {usualVersion}, append([]byte{9}, good[1:]...), append(good, 1, 2), append(good, usualHours>>8, usualHours&0xff, 0, 1)} {
		d := newFrequency()
		d.Remember([]storage.MemoryRow{{Key: usualKey + "01", Value: bad}})
		if rows := d.Unsaved(); d.hours.Len() != 0 || len(rows) != 1 || rows[0].Value != nil {
			t.Errorf("a row of %d bytes: %d clients, %v is to be written", len(bad), d.hours.Len(), rows)
		}
	}

	var rows []storage.MemoryRow
	for i := range 9 {
		rows = append(rows, storage.MemoryRow{Key: fmt.Sprintf("%s0%d", usualKey, i), Value: (&clientHours{last: int64(500 - i)}).encode()})
	}
	d := newFrequency()
	d.Remember(rows)
	if d.hours.Has("\x08") || !d.hours.Has("\x00") {
		t.Error("the client that was busy last went first")
	}
}

// TestTheRingOfHours checks the edges of the ring, and that it is stored and read back whole.
func TestTheRingOfHours(t *testing.T) {
	c := clientHours{last: 1000}
	for _, p := range []struct {
		hour int64
		rate uint16
		want bool
	}{{1000, 50, true}, {1000, 40, false}, {1000, 60, true}, {1000 - usualHours, 9, false}, {1001 - usualHours, 9, true}, {1002, 70, true}} {
		if got := c.put(p.hour, p.rate); got != p.want {
			t.Errorf("put(%d, %d) = %v", p.hour, p.rate, got)
		}
	}
	for hour, want := range map[int64]uint16{1000: 60, 1001: 0, 1002: 70, 1003: 0, 1001 - usualHours: 0, 1002 - usualHours: 0, -1: 0} {
		if got := c.at(hour); got != want {
			t.Errorf("hour %d has %d, want %d", hour, got, want)
		}
	}
	back, ok := decodeHours(c.encode())
	if !ok || back != c {
		t.Error("the stored ring differs")
	}
	c.put(1002+3*usualHours, 5)
	if c.at(1002+2*usualHours) != 0 || c.at(1002+3*usualHours) != 5 || len(c.encode()) != 9 {
		t.Error("a long pause left old hours in the ring")
	}
}
