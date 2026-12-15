// Package diff implements structural semantic JSON comparison, breaking-change
// classification, and tape-level latency and contract regression analysis.
package diff

import "time"

// Severity classifies the backward-compatibility impact of a finding.
type Severity string

const (
	SeverityBreaking Severity = "BREAKING"
	SeverityWarning  Severity = "WARNING"
	SeverityInfo     Severity = "INFO"
)

// ChangeKind identifies the specific structural or behavioral difference found.
type ChangeKind string

const (
	KindEndpointRemoved   ChangeKind = "ENDPOINT_REMOVED"
	KindEndpointAdded     ChangeKind = "ENDPOINT_ADDED"
	KindStatusRegression  ChangeKind = "STATUS_REGRESSION"
	KindStatusChanged     ChangeKind = "STATUS_CHANGED"
	KindFieldRemoved      ChangeKind = "FIELD_REMOVED"
	KindFieldAdded        ChangeKind = "FIELD_ADDED"
	KindTypeChanged       ChangeKind = "TYPE_CHANGED"
	KindNullabilityWiden  ChangeKind = "NULLABILITY_WIDENED"
	KindValueDrift        ChangeKind = "VALUE_DRIFT"
	KindHeaderChanged     ChangeKind = "HEADER_CHANGED"
	KindLatencyRegression ChangeKind = "LATENCY_REGRESSION"
)

// Finding describes one compatibility or performance delta.
type Finding struct {
	Severity  Severity   `json:"severity"`
	Kind      ChangeKind `json:"kind"`
	Endpoint  string     `json:"endpoint"`
	Path      string     `json:"path,omitempty"`
	Baseline  string     `json:"baseline,omitempty"`
	Candidate string     `json:"candidate,omitempty"`
	Message   string     `json:"message"`
}

// Options configures semantic diff and latency regression thresholds.
type Options struct {
	IgnorePaths           []string
	StrictValues          bool
	LatencyRatioThreshold float64
	LatencyMinDeltaMs     float64
	StrictLatency         bool
	CompareHeaders        []string
}

// EndpointComparison summarizes baseline vs candidate telemetry for one endpoint.
type EndpointComparison struct {
	Endpoint         string  `json:"endpoint"`
	BaselineSamples  int     `json:"baseline_samples"`
	CandidateSamples int     `json:"candidate_samples"`
	BaselineP95Ms    float64 `json:"baseline_p95_ms"`
	CandidateP95Ms   float64 `json:"candidate_p95_ms"`
	BreakingCount    int     `json:"breaking_count"`
	WarningCount     int     `json:"warning_count"`
	InfoCount        int     `json:"info_count"`
}

// Summary aggregates overall diff metrics and gate status.
type Summary struct {
	TotalFindings     int  `json:"total_findings"`
	Breaking          int  `json:"breaking"`
	Warnings          int  `json:"warnings"`
	Info              int  `json:"info"`
	EndpointsCompared int  `json:"endpoints_compared"`
	Passed            bool `json:"passed"`
}

// Report contains the complete differential contract analysis output.
type Report struct {
	BaselineFile  string               `json:"baseline_file,omitempty"`
	CandidateFile string               `json:"candidate_file,omitempty"`
	GeneratedAt   time.Time            `json:"generated_at"`
	Summary       Summary              `json:"summary"`
	Findings      []Finding            `json:"findings,omitempty"`
	EndpointStats []EndpointComparison `json:"endpoint_stats,omitempty"`
}
