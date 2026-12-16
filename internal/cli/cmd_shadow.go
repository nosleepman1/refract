package cli

import (
	"context"
	"fmt"
	"io"
	"net/url"

	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/shadow"
)

func runShadow(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("shadow", stderr)
	primaryRaw := fs.String("primary", "", "Primary production upstream URL (required)")
	candidateRaw := fs.String("candidate", "", "Candidate shadow upstream URL (required)")
	listenAddr := fs.String("listen", ":8085", "Shadow proxy listen address")
	workers := fs.Int("workers", 8, "Async mirror worker count")
	strictValues := fs.Bool("strict-values", false, "Flag scalar JSON value drift as warnings")
	var ignorePaths stringListFlag
	fs.Var(&ignorePaths, "ignore-path", "JSONPath expression to ignore during live diff (repeatable)")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if *primaryRaw == "" || *candidateRaw == "" {
		fmt.Fprintln(stderr, "shadow: --primary and --candidate are required")
		return ExitUsage
	}

	pu, err := url.Parse(*primaryRaw)
	if err != nil || pu.Scheme == "" || pu.Host == "" {
		fmt.Fprintf(stderr, "shadow: invalid --primary URL %q\n", *primaryRaw)
		return ExitUsage
	}
	cu, err := url.Parse(*candidateRaw)
	if err != nil || cu.Scheme == "" || cu.Host == "" {
		fmt.Fprintf(stderr, "shadow: invalid --candidate URL %q\n", *candidateRaw)
		return ExitUsage
	}

	sp, err := shadow.NewProxy(shadow.Config{
		Primary:   pu,
		Candidate: cu,
		Workers:   *workers,
		DiffOpts: diff.Options{
			IgnorePaths:  ignorePaths,
			StrictValues: *strictValues,
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "shadow: %v\n", err)
		return ExitFailure
	}
	defer func() { _ = sp.Close() }()

	err = serveUntilCanceled(ctx, *listenAddr, sp, func(actual string) {
		fmt.Fprintf(stdout, "[refract shadow] listening=%s primary=%s candidate=%s workers=%d\n",
			actual, pu.String(), cu.String(), *workers)
	})
	if err != nil {
		fmt.Fprintf(stderr, "shadow: %v\n", err)
		return ExitFailure
	}
	m := sp.Metrics()
	fmt.Fprintf(stdout, "[refract shadow] metrics total=%d mirrored=%d matched=%d breaking=%d warnings=%d dropped=%d\n",
		m.Total, m.Mirrored, m.Matched, m.Breaking, m.Warnings, m.Dropped)
	return ExitOK
}
