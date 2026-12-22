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

	dgaEnabled       *bool
	dgaWindow        *time.Duration
	dgaNames         *int
	dgaBits          *int
	dgaFailed        *int
	dgaFailedPercent *int
}

// registerDetectorFlags declares the flags. Call it before flag.Parse.
func registerDetectorFlags(env *envReader) detectorFlags {
	var f detectorFlags
	f.registerEntropy(env)
	f.registerDGA(env)
	return f
}

func (f *detectorFlags) registerEntropy(env *envReader) {
	def := detection.DefaultSubdomainEntropyConfig()
	f.entropyEnabled = flag.Bool("detection-subdomain-entropy-enabled",
		env.bool("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_ENABLED", def.Enabled),
		"run the subdomain entropy detector (env AEGIS_DETECTION_SUBDOMAIN_ENTROPY_ENABLED)")
	f.entropyWindow = flag.Duration("detection-subdomain-entropy-window",
		env.duration("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_WINDOW", def.Window),
		"how far back generated-looking labels count (env AEGIS_DETECTION_SUBDOMAIN_ENTROPY_WINDOW)")
	f.entropyLabels = flag.Int("detection-subdomain-entropy-min-labels",
		env.integer("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_LABELS", def.MinLabels),
		"distinct generated-looking labels under one domain that raise a finding (env AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_LABELS)")
	f.entropyCharacters = flag.Int("detection-subdomain-entropy-min-characters",
		env.integer("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_CHARACTERS", def.MinCharacters),
		"characters those labels must carry together (env AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_CHARACTERS)")
	f.entropyBits = flag.Int("detection-subdomain-entropy-min-bits",
		env.integer("AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_BITS", def.MinBits),
		"bits of evidence for generated text one label needs to count (env AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_BITS)")
}

func (f *detectorFlags) registerDGA(env *envReader) {
	def := detection.DefaultDGAConfig()
	f.dgaEnabled = flag.Bool("detection-dga-enabled",
		env.bool("AEGIS_DETECTION_DGA_ENABLED", def.Enabled),
		"run the DGA-like names detector (env AEGIS_DETECTION_DGA_ENABLED)")
	f.dgaWindow = flag.Duration("detection-dga-window",
		env.duration("AEGIS_DETECTION_DGA_WINDOW", def.Window),
		"how far back failed names count (env AEGIS_DETECTION_DGA_WINDOW)")
	f.dgaNames = flag.Int("detection-dga-min-names",
		env.integer("AEGIS_DETECTION_DGA_MIN_NAMES", def.MinNames),
		"distinct unlikely names that do not exist that raise a finding (env AEGIS_DETECTION_DGA_MIN_NAMES)")
	f.dgaBits = flag.Int("detection-dga-min-bits",
		env.integer("AEGIS_DETECTION_DGA_MIN_BITS", def.MinBits),
		"bits of evidence for generated text that make a name unlikely (env AEGIS_DETECTION_DGA_MIN_BITS)")
	f.dgaFailed = flag.Int("detection-dga-min-failed",
		env.integer("AEGIS_DETECTION_DGA_MIN_FAILED", def.MinFailed),
		"distinct names of any kind that do not exist that raise a finding when most lookups fail (env AEGIS_DETECTION_DGA_MIN_FAILED)")
	f.dgaFailedPercent = flag.Int("detection-dga-min-failed-percent",
		env.integer("AEGIS_DETECTION_DGA_MIN_FAILED_PERCENT", def.MinFailedPercent),
		"share of a client's distinct domains that must fail for that (env AEGIS_DETECTION_DGA_MIN_FAILED_PERCENT)")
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
	dga := detection.DGAConfig{
		Enabled:          *f.dgaEnabled,
		Window:           *f.dgaWindow,
		MinNames:         *f.dgaNames,
		MinBits:          *f.dgaBits,
		MinFailed:        *f.dgaFailed,
		MinFailedPercent: *f.dgaFailedPercent,
	}
	if err := dga.Validate(); err != nil {
		return nil, err
	}
	state := detection.StateFactory{MaxClients: cfg.MaxClients, MaxDomains: cfg.MaxDomains}
	var detectors []detection.Detector
	if entropy.Enabled {
		detectors = append(detectors, detection.NewSubdomainEntropy(state, entropy))
	}
	if dga.Enabled {
		detectors = append(detectors, detection.NewDGA(state, dga))
	}
	return detectors, nil
}
