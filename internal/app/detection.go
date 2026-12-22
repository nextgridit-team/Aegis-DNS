package app

// The detector runtime's read into the composite status payload. The runtime owns its
// whole picture — the configuration in effect, the cursor's age, the last pass, the
// restart replay, and each detector's bounded state — so the app layer passes the
// snapshot through rather than re-describing it: one shape, no drift between the
// runtime's own report and the status read an operator sees.

import (
	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// DetectionRuntime is the detector runtime's read for the status payload. Nil means
// this process runs no detection pass, and the status carries no detection section
// rather than an empty one: "this process does not detect" and "this process detected
// nothing" must not read the same.
type DetectionRuntime interface {
	Status() detection.Status
}

// detectionStatus reads the runtime's snapshot, or nil when this process runs no
// detection. The runtime's Status never fails — a runtime that could not start says so
// in its snapshot — so unlike the retention read there is no error path to swallow here.
func (b base) detectionStatus() *detection.Status {
	if b.deps.Detection == nil {
		return nil
	}
	st := b.deps.Detection.Status()
	return &st
}
