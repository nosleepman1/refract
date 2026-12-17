package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/nosleepman1/refract/internal/har"
	"github.com/nosleepman1/refract/internal/tape"
)

func runFilter(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("filter", stderr)
	outPath := fs.String("out", "filtered.tape", "Output .tape file path")
	pathPrefix := fs.String("path-prefix", "", "Keep only requests whose path starts with prefix")
	statusMin := fs.Int("status-min", 0, "Minimum HTTP status code")
	statusMax := fs.Int("status-max", 0, "Maximum HTTP status code")
	seqMin := fs.Int("seq-min", 0, "Minimum exchange sequence number")
	seqMax := fs.Int("seq-max", 0, "Maximum exchange sequence number")
	var methods stringListFlag
	fs.Var(&methods, "method", "HTTP method filter (repeatable or comma-separated)")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "filter: TAPE file path is required")
		return ExitUsage
	}

	tp, err := tape.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "filter: %v\n", err)
		return ExitFailure
	}
	filtered := tape.Filter(tp, tape.FilterOptions{
		Methods:    methods,
		PathPrefix: *pathPrefix,
		StatusMin:  *statusMin,
		StatusMax:  *statusMax,
		SeqMin:     *seqMin,
		SeqMax:     *seqMax,
	})
	if err := tape.WriteFile(*outPath, filtered); err != nil {
		fmt.Fprintf(stderr, "filter: %v\n", err)
		return ExitFailure
	}
	res, _ := tape.VerifyFile(*outPath)
	fmt.Fprintf(stdout, "[refract filter] out=%s kept=%d/%d tip=%s\n",
		*outPath, len(filtered.Exchanges), len(tp.Exchanges), res.TipHash)
	return ExitOK
}

func runMerge(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("merge", stderr)
	outPath := fs.String("out", "merged.tape", "Output merged .tape file path")
	sortTS := fs.Bool("sort", false, "Sort merged exchanges chronologically by timestamp")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "merge: at least one TAPE file path is required")
		return ExitUsage
	}

	inputs := make([]*tape.Tape, 0, fs.NArg())
	for _, p := range fs.Args() {
		tp, err := tape.ReadFile(p)
		if err != nil {
			fmt.Fprintf(stderr, "merge: %v\n", err)
			return ExitFailure
		}
		inputs = append(inputs, tp)
	}
	merged, err := tape.Merge(inputs, *sortTS)
	if err != nil {
		fmt.Fprintf(stderr, "merge: %v\n", err)
		return ExitFailure
	}
	if err := tape.WriteFile(*outPath, merged); err != nil {
		fmt.Fprintf(stderr, "merge: %v\n", err)
		return ExitFailure
	}
	res, _ := tape.VerifyFile(*outPath)
	fmt.Fprintf(stdout, "[refract merge] out=%s files=%d exchanges=%d tip=%s\n",
		*outPath, len(inputs), len(merged.Exchanges), res.TipHash)
	return ExitOK
}

func runExportHAR(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("export-har", stderr)
	outPath := fs.String("out", "export.har", "Output HAR 1.2 file path")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "export-har: TAPE file path is required")
		return ExitUsage
	}

	tp, err := tape.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "export-har: %v\n", err)
		return ExitFailure
	}
	if err := har.ExportFile(tp, *outPath); err != nil {
		fmt.Fprintf(stderr, "export-har: %v\n", err)
		return ExitFailure
	}
	fmt.Fprintf(stdout, "[refract export-har] out=%s entries=%d\n", *outPath, len(tp.Exchanges))
	return ExitOK
}
