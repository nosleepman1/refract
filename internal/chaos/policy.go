// Package chaos implements a deterministic, seeded PCG chaos physics engine
// for injecting reproducible latency, tail spikes, HTTP faults, and payload
// truncation during offline traffic replay.
package chaos

import "time"

// Policy configures deterministic fault injection for a replay server.
type Policy struct {
	Enabled          bool     `json:"enabled"`
	Seed             uint64   `json:"seed"`
	BaseLatencyMs    int      `json:"base_latency_ms"`
	JitterMs         int      `json:"jitter_ms"`
	SpikeProbability float64  `json:"spike_probability"`
	SpikeMultiplier  float64  `json:"spike_multiplier"`
	ErrorRate        float64  `json:"error_rate"`
	ErrorStatuses    []int    `json:"error_statuses,omitempty"`
	TruncateRate     float64  `json:"truncate_rate"`
	TruncateRatio    float64  `json:"truncate_ratio"`
	Routes           []string `json:"routes,omitempty"`
}

// Decision captures the exact deterministic chaos action selected for one request.
type Decision struct {
	Applied       bool
	Seed          uint64
	Step          uint64
	Delay         time.Duration
	InjectStatus  int
	InjectBody    []byte
	TruncateRatio float64
	Reason        string
}
