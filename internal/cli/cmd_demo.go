package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/nosleepman1/refract/internal/demo"
	"github.com/nosleepman1/refract/internal/report"
)

func runDemo(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("demo", stderr)
	outDir := fs.String("out", ".refract-demo", "Output directory for generated demo artifacts")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON demo summary")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}

	res, err := demo.Run(ctx, *outDir)
	if err != nil {
		fmt.Fprintf(stderr, "demo: %v\n", err)
		return ExitFailure
	}

	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		_, _ = stdout.Write(append(b, '\n'))
		return ExitOK
	}

	fmt.Fprintln(stdout, "[refract demo] End-to-End Traffic Time-Travel Showcase")
	fmt.Fprintf(stdout, "  Artifacts Dir   : %s\n", res.OutDir)
	fmt.Fprintf(stdout, "  Baseline Tape   : %s (merkle_valid=%v, exchanges=%d)\n",
		res.BaselineTape, res.BaselineAudit.Valid, res.BaselineAudit.TotalExchanges)
	fmt.Fprintf(stdout, "  Candidate Tape  : %s (merkle_valid=%v, exchanges=%d)\n",
		res.CandidateTape, res.CandidateAudit.Valid, res.CandidateAudit.TotalExchanges)
	fmt.Fprintf(stdout, "  DLP Redactions  : %d secrets/PII scrubbed deterministically\n", res.RedactionsApplied)
	fmt.Fprintf(stdout, "  OpenAPI 3.1     : %s (%d clustered paths synthesized)\n",
		res.OpenAPIYAML, res.OpenAPIEndpoints)
	fmt.Fprintf(stdout, "  Chaos Replay    : deterministic=%v (PCG seeded)\n\n", res.ChaosDeterministic)

	rendered, err := report.RenderDiff(res.DiffReport, report.FormatTerminal, isNoColor())
	if err == nil {
		_, _ = stdout.Write(rendered)
	}
	fmt.Fprintf(stdout, "\nNext step: refract inspect %s --diff %s\n", res.BaselineTape, res.CandidateTape)
	return ExitOK
}
