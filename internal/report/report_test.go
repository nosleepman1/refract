package report

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/nosleepman1/refract/internal/diff"
)

func sampleReport() *diff.Report {
	return &diff.Report{
		GeneratedAt: time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC),
		Summary: diff.Summary{
			TotalFindings:     3,
			Breaking:          1,
			Warnings:          1,
			Info:              1,
			EndpointsCompared: 2,
			Passed:            false,
		},
		Findings: []diff.Finding{
			{
				Severity:  diff.SeverityBreaking,
				Kind:      diff.KindFieldRemoved,
				Endpoint:  "POST /v1/checkout",
				Path:      "$.currency",
				Baseline:  "string",
				Candidate: "<missing>",
				Message:   "breaking: field $.currency removed",
			},
			{
				Severity:  diff.SeverityWarning,
				Kind:      diff.KindLatencyRegression,
				Endpoint:  "GET /v1/users/{user_id}",
				Baseline:  "10.00ms",
				Candidate: "45.00ms",
				Message:   "p95 latency regressed",
			},
			{
				Severity:  diff.SeverityInfo,
				Kind:      diff.KindFieldAdded,
				Endpoint:  "POST /v1/checkout",
				Path:      "$.loyalty_tier",
				Baseline:  "<missing>",
				Candidate: "string",
				Message:   "additive field $.loyalty_tier added",
			},
		},
		EndpointStats: []diff.EndpointComparison{
			{Endpoint: "POST /v1/checkout", BaselineSamples: 2, CandidateSamples: 2, BaselineP95Ms: 12, CandidateP95Ms: 14, BreakingCount: 1, InfoCount: 1},
			{Endpoint: "GET /v1/users/{user_id}", BaselineSamples: 2, CandidateSamples: 2, BaselineP95Ms: 10, CandidateP95Ms: 45, WarningCount: 1},
		},
	}
}

func TestRenderAllFormats(t *testing.T) {
	rep := sampleReport()

	termNoColor, err := RenderDiff(rep, FormatTerminal, true)
	if err != nil {
		t.Fatalf("terminal format failed: %v", err)
	}
	if strings.Contains(string(termNoColor), "\x1b[") || !strings.Contains(string(termNoColor), "[FAIL]") {
		t.Errorf("unexpected NO_COLOR terminal output:\n%s", termNoColor)
	}

	termColor, _ := RenderDiff(rep, FormatTerminal, false)
	if !strings.Contains(string(termColor), "\x1b[") {
		t.Errorf("expected ANSI color codes when noColor=false")
	}

	jsonOut, err := RenderDiff(rep, FormatJSON, true)
	if err != nil {
		t.Fatalf("json format failed: %v", err)
	}
	var parsed diff.Report
	if err := json.Unmarshal(jsonOut, &parsed); err != nil || parsed.Summary.Breaking != 1 {
		t.Fatalf("invalid json report: err=%v parsed=%+v", err, parsed)
	}

	mdOut, err := RenderDiff(rep, FormatMarkdown, true)
	if err != nil || !strings.Contains(string(mdOut), "# Refract Contract Diff Report (FAIL)") {
		t.Fatalf("unexpected markdown output: err=%v out=%s", err, mdOut)
	}

	junitOut, err := RenderDiff(rep, FormatJUnit, true)
	if err != nil {
		t.Fatalf("junit format failed: %v", err)
	}
	var suites junitTestSuites
	if err := xml.Unmarshal(junitOut, &suites); err != nil {
		t.Fatalf("invalid junit xml: %v", err)
	}
	if suites.Tests != 2 || suites.Failures != 1 {
		t.Fatalf("unexpected junit counts: tests=%d failures=%d", suites.Tests, suites.Failures)
	}

	sarifOut, err := RenderDiff(rep, FormatSARIF, true)
	if err != nil {
		t.Fatalf("sarif format failed: %v", err)
	}
	var s sarifLog
	if err := json.Unmarshal(sarifOut, &s); err != nil {
		t.Fatalf("invalid sarif json: %v", err)
	}
	if s.Version != "2.1.0" || len(s.Runs) != 1 || len(s.Runs[0].Results) != 3 {
		t.Fatalf("unexpected sarif structure: %+v", s)
	}
	if s.Runs[0].Results[0].Level != "error" || s.Runs[0].Results[1].Level != "warning" || s.Runs[0].Results[2].Level != "note" {
		t.Errorf("unexpected sarif levels: %+v", s.Runs[0].Results)
	}

	if _, err := RenderDiff(rep, "bogus", true); err == nil {
		t.Error("expected error for unknown format")
	}
}
