package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/report"
	"github.com/nosleepman1/refract/internal/tape"
)

func runDiff(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("diff", stderr)
	format := fs.String("format", "terminal", "Output format: terminal, json, markdown, junit, sarif")
	failOn := fs.String("fail-on", "breaking", "Exit non-zero on: breaking, warning, or none")
	strictValues := fs.Bool("strict-values", false, "Flag scalar JSON value drift as warnings")
	latencyRatio := fs.Float64("latency-ratio", 1.5, "P95 latency regression multiplier threshold")
	latencyDelta := fs.Float64("latency-delta", 15.0, "Minimum P95 latency increase (ms) before flagging")
	strictLatency := fs.Bool("strict-latency", false, "Treat latency regressions as BREAKING")
	var ignorePaths stringListFlag
	fs.Var(&ignorePaths, "ignore-path", "JSONPath expression to ignore (repeatable)")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 2 {
		fmt.Fprintln(stderr, "diff: BASELINE and CANDIDATE tape files are required")
		return ExitUsage
	}

	basePath, candPath := fs.Arg(0), fs.Arg(1)
	baseTape, err := tape.ReadFile(basePath)
	if err != nil {
		fmt.Fprintf(stderr, "diff: %v\n", err)
		return ExitFailure
	}
	candTape, err := tape.ReadFile(candPath)
	if err != nil {
		fmt.Fprintf(stderr, "diff: %v\n", err)
		return ExitFailure
	}

	rep, err := diff.CompareTapes(baseTape, candTape, diff.Options{
		IgnorePaths:           ignorePaths,
		StrictValues:          *strictValues,
		LatencyRatioThreshold: *latencyRatio,
		LatencyMinDeltaMs:     *latencyDelta,
		StrictLatency:         *strictLatency,
	})
	if err != nil {
		fmt.Fprintf(stderr, "diff: %v\n", err)
		return ExitFailure
	}
	rep.BaselineFile = basePath
	rep.CandidateFile = candPath

	rendered, err := report.RenderDiff(rep, *format, isNoColor())
	if err != nil {
		fmt.Fprintf(stderr, "diff: %v\n", err)
		return ExitUsage
	}
	_, _ = stdout.Write(rendered)

	return diffExitCode(rep, *failOn)
}

func diffExitCode(rep *diff.Report, failOn string) int {
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "none":
		return ExitOK
	case "warning", "warnings":
		if rep.Summary.Breaking > 0 || rep.Summary.Warnings > 0 {
			return ExitFailure
		}
		return ExitOK
	default:
		if rep.Summary.Breaking > 0 {
			return ExitFailure
		}
		return ExitOK
	}
}
