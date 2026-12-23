package eval

import "github.com/nextgridit-team/aegis-dns/internal/detection"

// Detectors returns fresh instances of the detectors under evaluation, with
// the thresholds and state caps a deployment gets by default. A detector's
// change adds its instance here, so a detector can never silently drift from
// the corpus it was tuned on.
//
// Instances must be freshly constructed on every call: the scorer relies on a
// clean instance per split.
func Detectors() []detection.Detector {
	cfg := detection.DefaultConfig()
	state := detection.StateFactory{MaxClients: cfg.MaxClients, MaxDomains: cfg.MaxDomains}
	return []detection.Detector{
		detection.NewSubdomainEntropy(state, detection.DefaultSubdomainEntropyConfig()),
		detection.NewDGA(state, detection.DefaultDGAConfig()),
		detection.NewBeacon(state, detection.DefaultBeaconConfig()),
		detection.NewTunnel(state, detection.DefaultTunnelConfig()),
		detection.NewBreadth(state, detection.DefaultBreadthConfig()),
		detection.NewFrequency(state, detection.DefaultFrequencyConfig()),
		detection.NewDestination(state, detection.DefaultDestinationConfig()),
		detection.NewBlockRetries(state, detection.DefaultBlockRetriesConfig()),
	}
}
