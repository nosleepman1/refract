package chaos

import (
	"fmt"
	"sort"
	"strings"
)

// ListProfiles returns the sorted names of built-in chaos profiles.
func ListProfiles() []string {
	names := []string{
		"chaos-monkey",
		"degraded-db",
		"flaky-edge",
		"none",
		"rate-limited",
	}
	sort.Strings(names)
	return names
}

// ProfileByName constructs a deterministic chaos Policy from a named preset
// and seed.
func ProfileByName(name string, seed uint64) (Policy, error) {
	if seed == 0 {
		seed = 1
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "none":
		return Policy{Enabled: false, Seed: seed}, nil
	case "flaky-edge":
		return Policy{
			Enabled:          true,
			Seed:             seed,
			BaseLatencyMs:    25,
			JitterMs:         40,
			SpikeProbability: 0.12,
			SpikeMultiplier:  4.0,
			ErrorRate:        0.15,
			ErrorStatuses:    []int{502, 503, 504},
			TruncateRate:     0.05,
			TruncateRatio:    0.5,
		}, nil
	case "degraded-db":
		return Policy{
			Enabled:          true,
			Seed:             seed,
			BaseLatencyMs:    120,
			JitterMs:         80,
			SpikeProbability: 0.25,
			SpikeMultiplier:  3.5,
			ErrorRate:        0.10,
			ErrorStatuses:    []int{500, 503},
		}, nil
	case "rate-limited":
		return Policy{
			Enabled:       true,
			Seed:          seed,
			BaseLatencyMs: 10,
			JitterMs:      15,
			ErrorRate:     0.35,
			ErrorStatuses: []int{429},
		}, nil
	case "chaos-monkey":
		return Policy{
			Enabled:          true,
			Seed:             seed,
			BaseLatencyMs:    40,
			JitterMs:         90,
			SpikeProbability: 0.20,
			SpikeMultiplier:  5.0,
			ErrorRate:        0.25,
			ErrorStatuses:    []int{429, 500, 502, 503, 504},
			TruncateRate:     0.15,
			TruncateRatio:    0.4,
		}, nil
	default:
		return Policy{}, fmt.Errorf("unknown chaos profile %q (valid: %s)", name, strings.Join(ListProfiles(), ", "))
	}
}
