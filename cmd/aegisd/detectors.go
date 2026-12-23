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

	beaconEnabled  *bool
	beaconWindow   *time.Duration
	beaconSamples  *int
	beaconDuration *time.Duration
	beaconPercent  *int

	tunnelEnabled       *bool
	tunnelWindow        *time.Duration
	tunnelLabels        *int
	tunnelSubdomainLen  *int
	tunnelBits          *int
	tunnelVolume        *int
	tunnelTXTPercent    *int
	tunnelNameLength    *int
	breadthEnabled      *bool
	breadthWindow       *time.Duration
	breadthLabels       *int
	frequencyEnabled    *bool
	frequencyWindow     *time.Duration
	frequencyHistory    *time.Duration
	frequencyFloor      *float64
	frequencySustained  *float64
	frequencyRatio      *float64
	frequencyMad        *float64
	frequencyActive     *int
	destinationEnabled  *bool
	destinationLearning *time.Duration
	destinationHours    *int
	destinationPeriods  *int

	blockRetriesEnabled  *bool
	blockRetriesWindow   *time.Duration
	blockRetriesAttempts *int
	blockRetriesSpan     *time.Duration
}

// registerDetectorFlags declares the flags. Call it before flag.Parse.
func registerDetectorFlags(env *envReader) detectorFlags {
	var f detectorFlags
	f.registerEntropy(env)
	f.registerDGA(env)
	f.registerBeacon(env)
	f.registerTunnel(env)
	f.registerBreadth(env)
	f.registerFrequency(env)
	f.registerDestination(env)
	f.registerBlockRetries(env)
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

func (f *detectorFlags) registerBeacon(env *envReader) {
	def := detection.DefaultBeaconConfig()
	f.beaconEnabled = flag.Bool("detection-beacon-enabled",
		env.bool("AEGIS_DETECTION_BEACON_ENABLED", def.Enabled),
		"run the beaconing detector (env AEGIS_DETECTION_BEACON_ENABLED)")
	f.beaconWindow = flag.Duration("detection-beacon-window",
		env.duration("AEGIS_DETECTION_BEACON_WINDOW", def.Window),
		"how far back contacts count; the longest interval that can raise is this divided by the samples (env AEGIS_DETECTION_BEACON_WINDOW)")
	f.beaconSamples = flag.Int("detection-beacon-min-samples",
		env.integer("AEGIS_DETECTION_BEACON_MIN_SAMPLES", def.MinSamples),
		"intervals between contacts with one name that raise a finding (env AEGIS_DETECTION_BEACON_MIN_SAMPLES)")
	f.beaconDuration = flag.Duration("detection-beacon-min-duration",
		env.duration("AEGIS_DETECTION_BEACON_MIN_DURATION", def.MinDuration),
		"how long the name must have been regular (env AEGIS_DETECTION_BEACON_MIN_DURATION)")
	f.beaconPercent = flag.Int("detection-beacon-min-regular-percent",
		env.integer("AEGIS_DETECTION_BEACON_MIN_REGULAR_PERCENT", def.MinRegularPercent),
		"share of intervals that must fit the schedule (env AEGIS_DETECTION_BEACON_MIN_REGULAR_PERCENT)")
}

func (f *detectorFlags) registerTunnel(env *envReader) {
	def := detection.DefaultTunnelConfig()
	f.tunnelEnabled = flag.Bool("detection-tunnel-enabled",
		env.bool("AEGIS_DETECTION_TUNNEL_ENABLED", def.Enabled),
		"run the DNS tunneling detector (env AEGIS_DETECTION_TUNNEL_ENABLED)")
	f.tunnelWindow = flag.Duration("detection-tunnel-window",
		env.duration("AEGIS_DETECTION_TUNNEL_WINDOW", def.Window),
		"how far back payload-shaped subdomains count (env AEGIS_DETECTION_TUNNEL_WINDOW)")
	f.tunnelLabels = flag.Int("detection-tunnel-min-labels",
		env.integer("AEGIS_DETECTION_TUNNEL_MIN_LABELS", def.MinLabels),
		"distinct payload-shaped subdomains under one domain that raise a finding (env AEGIS_DETECTION_TUNNEL_MIN_LABELS)")
	f.tunnelSubdomainLen = flag.Int("detection-tunnel-min-subdomain-length",
		env.integer("AEGIS_DETECTION_TUNNEL_MIN_SUBDOMAIN_LENGTH", def.MinSubdomainLength),
		"mean characters those subdomains must carry (env AEGIS_DETECTION_TUNNEL_MIN_SUBDOMAIN_LENGTH)")
	f.tunnelBits = flag.Int("detection-tunnel-min-bits",
		env.integer("AEGIS_DETECTION_TUNNEL_MIN_BITS", def.MinBits),
		"bits of evidence for generated text one subdomain needs to count (env AEGIS_DETECTION_TUNNEL_MIN_BITS)")
	f.tunnelVolume = flag.Int("detection-tunnel-min-volume",
		env.integer("AEGIS_DETECTION_TUNNEL_MIN_VOLUME", def.MinVolume),
		"payload-shaped queries under the domain, inside the window, that make the severity high (env AEGIS_DETECTION_TUNNEL_MIN_VOLUME)")
	f.tunnelTXTPercent = flag.Int("detection-tunnel-min-txt-percent",
		env.integer("AEGIS_DETECTION_TUNNEL_MIN_TXT_PERCENT", def.MinTXTPercent),
		"share of those queries on TXT records that reads as a payload channel (env AEGIS_DETECTION_TUNNEL_MIN_TXT_PERCENT)")
	f.tunnelNameLength = flag.Int("detection-tunnel-min-name-length",
		env.integer("AEGIS_DETECTION_TUNNEL_MIN_NAME_LENGTH", def.MinNameLength),
		"mean length of the whole names that makes the finding high-confidence (env AEGIS_DETECTION_TUNNEL_MIN_NAME_LENGTH)")
}

func (f *detectorFlags) registerBreadth(env *envReader) {
	def := detection.DefaultBreadthConfig()
	f.breadthEnabled = flag.Bool("detection-breadth-enabled",
		env.bool("AEGIS_DETECTION_BREADTH_ENABLED", def.Enabled),
		"run the subdomain breadth detector (env AEGIS_DETECTION_BREADTH_ENABLED)")
	f.breadthWindow = flag.Duration("detection-breadth-window",
		env.duration("AEGIS_DETECTION_BREADTH_WINDOW", def.Window),
		"how far back host names count (env AEGIS_DETECTION_BREADTH_WINDOW)")
	f.breadthLabels = flag.Int("detection-breadth-min-labels",
		env.integer("AEGIS_DETECTION_BREADTH_MIN_LABELS", def.MinLabels),
		"distinct host names under one parent that raise a finding (env AEGIS_DETECTION_BREADTH_MIN_LABELS)")
}

func (f *detectorFlags) registerBlockRetries(env *envReader) {
	def := detection.DefaultBlockRetriesConfig()
	f.blockRetriesEnabled = flag.Bool("detection-block-retries-enabled",
		env.bool("AEGIS_DETECTION_BLOCK_RETRIES_ENABLED", def.Enabled),
		"run the repeated-blocked-attempts detector (env AEGIS_DETECTION_BLOCK_RETRIES_ENABLED)")
	f.blockRetriesWindow = flag.Duration("detection-block-retries-window",
		env.duration("AEGIS_DETECTION_BLOCK_RETRIES_WINDOW", def.Window),
		"how far back a client's blocked attempts at one domain count (env AEGIS_DETECTION_BLOCK_RETRIES_WINDOW)")
	f.blockRetriesAttempts = flag.Int("detection-block-retries-min-attempts",
		env.integer("AEGIS_DETECTION_BLOCK_RETRIES_MIN_ATTEMPTS", def.MinAttempts),
		"blocked attempts, in separate minutes, that raise a finding (env AEGIS_DETECTION_BLOCK_RETRIES_MIN_ATTEMPTS)")
	f.blockRetriesSpan = flag.Duration("detection-block-retries-min-span",
		env.duration("AEGIS_DETECTION_BLOCK_RETRIES_MIN_SPAN", def.MinSpan),
		"span from the first to the last counted attempt a finding requires (env AEGIS_DETECTION_BLOCK_RETRIES_MIN_SPAN)")
}

// registerFrequency declares the frequency detector's flags.
func (f *detectorFlags) registerFrequency(env *envReader) {
	def := detection.DefaultFrequencyConfig()
	f.frequencyEnabled = flag.Bool("detection-frequency-enabled",
		env.bool("AEGIS_DETECTION_FREQUENCY_ENABLED", def.Enabled),
		"run the query frequency detector (env AEGIS_DETECTION_FREQUENCY_ENABLED)")
	f.frequencyWindow = flag.Duration("detection-frequency-window",
		env.duration("AEGIS_DETECTION_FREQUENCY_WINDOW", def.Window),
		"the span the recent query rate is measured over, in whole minutes (env AEGIS_DETECTION_FREQUENCY_WINDOW)")
	f.frequencyHistory = flag.Duration("detection-frequency-history",
		env.duration("AEGIS_DETECTION_FREQUENCY_HISTORY", def.History),
		"the span before the window the client's own baseline is measured over, in whole minutes (env AEGIS_DETECTION_FREQUENCY_HISTORY)")
	f.frequencyFloor = flag.Float64("detection-frequency-min-rate",
		env.floating("AEGIS_DETECTION_FREQUENCY_MIN_RATE", def.FloorRate),
		"queries per minute the recent rate must reach before any test applies (env AEGIS_DETECTION_FREQUENCY_MIN_RATE)")
	f.frequencySustained = flag.Float64("detection-frequency-min-sustained-rate",
		env.floating("AEGIS_DETECTION_FREQUENCY_MIN_SUSTAINED_RATE", def.SustainedRate),
		"queries per minute that are abnormal on their own, whatever the client's history says (env AEGIS_DETECTION_FREQUENCY_MIN_SUSTAINED_RATE)")
	f.frequencyRatio = flag.Float64("detection-frequency-min-ratio",
		env.floating("AEGIS_DETECTION_FREQUENCY_MIN_RATIO", def.MinRatio),
		"how many times its own baseline a changed rate must be (env AEGIS_DETECTION_FREQUENCY_MIN_RATIO)")
	f.frequencyMad = flag.Float64("detection-frequency-min-mad",
		env.floating("AEGIS_DETECTION_FREQUENCY_MIN_MAD", def.MinMadMultiples),
		"how many baseline deviations a changed rate must clear its baseline by (env AEGIS_DETECTION_FREQUENCY_MIN_MAD)")
	f.frequencyActive = flag.Int("detection-frequency-min-active-minutes",
		env.integer("AEGIS_DETECTION_FREQUENCY_MIN_ACTIVE_MINUTES", def.MinActiveMinutes),
		"minutes of the window that must each carry at least half the floor's pace, so a burst does not read as a rate (env AEGIS_DETECTION_FREQUENCY_MIN_ACTIVE_MINUTES)")
}

func (f *detectorFlags) registerDestination(env *envReader) {
	def := detection.DefaultDestinationConfig()
	f.destinationEnabled = flag.Bool("detection-destination-enabled",
		env.bool("AEGIS_DETECTION_DESTINATION_ENABLED", def.Enabled),
		"run the new-destination detector (env AEGIS_DETECTION_DESTINATION_ENABLED)")
	f.destinationLearning = flag.Duration("detection-destination-learning",
		env.duration("AEGIS_DETECTION_DESTINATION_LEARNING", def.Learning),
		"how long it learns which domains are in use before it raises (env AEGIS_DETECTION_DESTINATION_LEARNING)")
	f.destinationHours = flag.Int("detection-destination-min-hours",
		env.integer("AEGIS_DETECTION_DESTINATION_MIN_HOURS", def.MinHours),
		"separate hours of a day in which a client must ask for a new domain (env AEGIS_DETECTION_DESTINATION_MIN_HOURS)")
	f.destinationPeriods = flag.Int("detection-destination-min-periods",
		env.integer("AEGIS_DETECTION_DESTINATION_MIN_PERIODS", def.MinPeriods),
		"separate five-minute periods of two hours in which a client must bring in new domains (env AEGIS_DETECTION_DESTINATION_MIN_PERIODS)")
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
	beacon := detection.BeaconConfig{
		Enabled:           *f.beaconEnabled,
		Window:            *f.beaconWindow,
		MinSamples:        *f.beaconSamples,
		MinDuration:       *f.beaconDuration,
		MinRegularPercent: *f.beaconPercent,
	}
	if err := beacon.Validate(); err != nil {
		return nil, err
	}
	tunnel := detection.TunnelConfig{
		Enabled:            *f.tunnelEnabled,
		Window:             *f.tunnelWindow,
		MinLabels:          *f.tunnelLabels,
		MinSubdomainLength: *f.tunnelSubdomainLen,
		MinBits:            *f.tunnelBits,
		MinVolume:          *f.tunnelVolume,
		MinTXTPercent:      *f.tunnelTXTPercent,
		MinNameLength:      *f.tunnelNameLength,
	}
	if err := tunnel.Validate(); err != nil {
		return nil, err
	}
	breadth := detection.BreadthConfig{Enabled: *f.breadthEnabled, Window: *f.breadthWindow, MinLabels: *f.breadthLabels}
	if err := breadth.Validate(); err != nil {
		return nil, err
	}
	blockRetries := detection.BlockRetriesConfig{
		Enabled:     *f.blockRetriesEnabled,
		Window:      *f.blockRetriesWindow,
		MinAttempts: *f.blockRetriesAttempts,
		MinSpan:     *f.blockRetriesSpan,
	}
	if err := blockRetries.Validate(); err != nil {
		return nil, err
	}
	frequency := detection.FrequencyConfig{
		Enabled:          *f.frequencyEnabled,
		Window:           *f.frequencyWindow,
		History:          *f.frequencyHistory,
		FloorRate:        *f.frequencyFloor,
		SustainedRate:    *f.frequencySustained,
		MinRatio:         *f.frequencyRatio,
		MinMadMultiples:  *f.frequencyMad,
		MinActiveMinutes: *f.frequencyActive,
	}
	if err := frequency.Validate(); err != nil {
		return nil, err
	}
	destination := detection.DestinationConfig{Enabled: *f.destinationEnabled, Learning: *f.destinationLearning, MinHours: *f.destinationHours, MinPeriods: *f.destinationPeriods}
	if err := destination.Validate(); err != nil {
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
	if beacon.Enabled {
		detectors = append(detectors, detection.NewBeacon(state, beacon))
	}
	if tunnel.Enabled {
		detectors = append(detectors, detection.NewTunnel(state, tunnel))
	}
	if breadth.Enabled {
		detectors = append(detectors, detection.NewBreadth(state, breadth))
	}
	if frequency.Enabled {
		detectors = append(detectors, detection.NewFrequency(state, frequency))
	}
	if destination.Enabled {
		detectors = append(detectors, detection.NewDestination(state, destination))
	}
	if blockRetries.Enabled {
		detectors = append(detectors, detection.NewBlockRetries(state, blockRetries))
	}
	return detectors, nil
}
