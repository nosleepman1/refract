package demo

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestDemoRunProducesVerifiedArtifactsAndCatchesBreakingDiff(t *testing.T) {
	dir := t.TempDir()
	res, err := Run(context.Background(), dir)
	if err != nil {
		t.Fatalf("demo.Run failed: %v", err)
	}

	if !res.BaselineAudit.Valid || !res.CandidateAudit.Valid {
		t.Fatalf("expected valid Merkle audits: base=%+v cand=%+v", res.BaselineAudit, res.CandidateAudit)
	}
	if res.RedactionsApplied < 6 {
		t.Fatalf("expected >= 6 DLP redactions, got %d", res.RedactionsApplied)
	}
	if res.OpenAPIEndpoints != 3 {
		t.Fatalf("expected 3 clustered OpenAPI endpoints, got %d", res.OpenAPIEndpoints)
	}
	if res.DiffReport == nil || res.DiffReport.Summary.Passed || res.DiffReport.Summary.Breaking < 2 {
		t.Fatalf("expected failing diff report with breaking changes, got %+v", res.DiffReport)
	}
	if !res.ChaosDeterministic {
		t.Fatal("expected ChaosDeterministic == true")
	}

	for _, path := range []string{res.BaselineTape, res.CandidateTape, res.OpenAPIYAML, res.OpenAPIJSON} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("missing expected artifact %s: %v", path, err)
		}
	}

	rawBase, _ := os.ReadFile(res.BaselineTape)
	if strings.Contains(string(rawBase), "demo.user@example.com") || strings.Contains(string(rawBase), "d3m0d3m0") {
		t.Errorf("raw secret/PII leaked into demo baseline tape!")
	}
}
