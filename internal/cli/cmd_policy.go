package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/nosleepman1/refract/internal/policy"
	"github.com/nosleepman1/refract/internal/report"
	"github.com/nosleepman1/refract/internal/tape"
)

func runPolicy(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("policy", stderr)
	maxP95 := fs.Float64("max-p95-ms", 0, "Fail if any endpoint p95 latency exceeds ms (0 = disabled)")
	maxErr := fs.Float64("max-error-rate", 0, "Fail if any endpoint 5xx ratio exceeds rate in [0,1]")
	requireHSTS := fs.Bool("require-hsts", false, "Treat missing Strict-Transport-Security as BREAKING")
	requireCSP := fs.Bool("require-csp", false, "Treat missing Content-Security-Policy as BREAKING")
	format := fs.String("format", "terminal", "Report format: terminal, json, markdown, junit, sarif")
	failOn := fs.String("fail-on", "breaking", "Exit non-zero on: breaking, warning, or none")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "policy: TAPE file path is required")
		return ExitUsage
	}

	tp, err := tape.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "policy: %v\n", err)
		return ExitFailure
	}

	rep, err := policy.Evaluate(tp, policy.Options{
		MaxP95Ms:     *maxP95,
		MaxErrorRate: *maxErr,
		RequireHSTS:  *requireHSTS,
		RequireCSP:   *requireCSP,
	})
	if err != nil {
		fmt.Fprintf(stderr, "policy: %v\n", err)
		return ExitFailure
	}
	rep.BaselineFile = fs.Arg(0)

	rendered, err := report.RenderDiff(rep, *format, isNoColor())
	if err != nil {
		fmt.Fprintf(stderr, "policy: %v\n", err)
		return ExitUsage
	}
	_, _ = stdout.Write(rendered)
	return diffExitCode(rep, *failOn)
}
