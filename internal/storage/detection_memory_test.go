package storage

import (
	"context"
	"reflect"
	"testing"
)

func memoryOf(t *testing.T, s *Store, detector string) map[string]string {
	t.Helper()
	rows, err := s.DetectionMemory(context.Background(), detector)
	if err != nil {
		t.Fatalf("DetectionMemory: %v", err)
	}
	out := map[string]string{}
	for _, r := range rows {
		out[r.Key] = string(r.Value)
	}
	return out
}

// TestMemoryIsWrittenWithThePass pins insert, replace and remove, and that detectors do not see
// each other's rows.
func TestMemoryIsWrittenWithThePass(t *testing.T) {
	s, _ := testStore(t)
	commitPass(t, s, FindingPass{Cursor: 1, Memory: []MemoryRow{
		{Detector: "a", Key: "k1", Value: []byte("one")}, {Detector: "a", Key: "k2", Value: []byte("two")}, {Detector: "b", Key: "k1", Value: []byte("other")},
	}})
	commitPass(t, s, FindingPass{Cursor: 2, Memory: []MemoryRow{
		{Detector: "a", Key: "k1", Value: []byte("new")}, {Detector: "a", Key: "k2"}, {Detector: "a", Key: "never-there"},
	}})
	if got := memoryOf(t, s, "a"); !reflect.DeepEqual(got, map[string]string{"k1": "new"}) {
		t.Errorf("a remembers %v", got)
	}
	if got := memoryOf(t, s, "b"); !reflect.DeepEqual(got, map[string]string{"k1": "other"}) {
		t.Errorf("b remembers %v", got)
	}
}

// TestARefusedPassLeavesMemoryAndPositionAlone pins that the three writes are one.
func TestARefusedPassLeavesMemoryAndPositionAlone(t *testing.T) {
	s, _ := testStore(t)
	err := func() error {
		_, err := s.CommitFindingPass(context.Background(), FindingPass{Cursor: 5, At: passAt,
			Raised: []FindingRow{proposal("det_1", nil)},
			Memory: []MemoryRow{{Detector: "a", Key: "k1", Value: []byte("one")}, {Detector: "a", Key: "", Value: []byte("refused")}}})
		return err
	}()
	if err == nil {
		t.Fatal("a row without a key was accepted")
	}
	cursor, err := s.DetectionCursor(context.Background())
	if err != nil || cursor != 0 || len(memoryOf(t, s, "a")) != 0 || len(allFindings(t, s)) != 0 {
		t.Errorf("cursor %d (%v), memory %v, findings %v", cursor, err, memoryOf(t, s, "a"), allFindings(t, s))
	}
}
