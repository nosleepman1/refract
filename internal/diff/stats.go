package diff

import (
	"fmt"

	"github.com/nosleepman1/refract/internal/tape"
)

// CompareLatency checks whether candidate p95 latency regressed significantly
// compared to baseline according to opts thresholds.
func CompareLatency(endpoint string, base, cand tape.LatencyStats, opts Options) *Finding {
	if base.Count == 0 || cand.Count == 0 {
		return nil
	}
	ratio := opts.LatencyRatioThreshold
	if ratio <= 0 {
		ratio = 1.5
	}
	minDelta := opts.LatencyMinDeltaMs
	if minDelta <= 0 {
		minDelta = 15.0
	}

	delta := cand.P95Ms - base.P95Ms
	if delta < minDelta {
		return nil
	}
	if base.P95Ms > 0 && cand.P95Ms < base.P95Ms*ratio {
		return nil
	}

	sev := SeverityWarning
	if opts.StrictLatency {
		sev = SeverityBreaking
	}
	return &Finding{
		Severity:  sev,
		Kind:      KindLatencyRegression,
		Endpoint:  endpoint,
		Baseline:  fmt.Sprintf("%.2fms", base.P95Ms),
		Candidate: fmt.Sprintf("%.2fms", cand.P95Ms),
		Message:   fmt.Sprintf("p95 latency regressed from %.2fms to %.2fms (+%.2fms)", base.P95Ms, cand.P95Ms, delta),
	}
}
