package main

// The registered detectors and the flags that tune them. Each detector has an enable switch
// and its thresholds, so a deployment tunes one without touching the others.

import (
	"flag"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// detectorFlags holds the per-detector flag values until flag.Parse has run.
type detectorFlags struct {
	entropyEnabled    *bool
	entropyWindow     *time.Duration
	entropyLabels     *int
	entropyCharacters *int
	entropyBits       *int
}

// registerDetectorFlags declares the flags. Call it before flag.Parse.
func registerDetectorFlags(env *envReader) detectorFlags {
	def := detection.DefaultSubdomainEntropyConfig()
	return detectorFlags{
		entropyEnabled: flag.Bool("detection-subdomain-entropy-enabled",
			env.bool("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_ENABLED", def.Enabled),
			"run the subdomain entropy detector (env AEGIS_DETECTION_SUBDOMAIN_ENTROPY_ENABLED)"),
		entropyWindow: flag.Duration("detection-subdomain-entropy-window",
			env.duration("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_WINDOW", def.Window),
			"how far back generated-looking labels count (env AEGIS_DETECTION_SUBDOMAIN_ENTROPY_WINDOW)"),
		entropyLabels: flag.Int("detection-subdomain-entropy-min-labels",
			env.integer("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_LABELS", def.MinLabels),
			"distinct generated-looking labels under one domain that raise a finding (env AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_LABELS)"),
		entropyCharacters: flag.Int("detection-subdomain-entropy-min-characters",
			env.integer("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_CHARACTERS", def.MinCharacters),
			"characters those labels must carry together (env AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_CHARACTERS)"),
		entropyBits: flag.Int("detection-subdomain-entropy-min-bits",
			env.integer("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_BITS", def.MinBits),
			"bits of evidence for generated text one label needs to count (env AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_BITS)"),
	}
}

// build validates the parsed thresholds and constructs the enabled detectors. A disabled
// detector's thresholds are validated too: a value that would be refused when it is switched
// on is refused now.
func (f detectorFlags) build(cfg detection.Config) ([]detection.Detector, error) {
	entropy := detection.SubdomainEntropyConfig{
		Enabled:       *f.entropyEnabled,
		Window:        *f.entropyWindow,
		MinLabels:     *f.entropyLabels,
		MinCharacters: *f.entropyCharacters,
		MinBits:       *f.entropyBits,
	}
	if err := entropy.Validate(); err != nil {
		return nil, err
	}
	state := detection.StateFactory{MaxClients: cfg.MaxClients, MaxDomains: cfg.MaxDomains}
	var detectors []detection.Detector
	if entropy.Enabled {
		detectors = append(detectors, detection.NewSubdomainEntropy(state, entropy))
	}
	return detectors, nil
}
