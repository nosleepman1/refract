package cli

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/report"
	"github.com/nosleepman1/refract/internal/tape"
	"github.com/nosleepman1/refract/internal/verify"
)

func runVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("verify", stderr)
	targetRaw := fs.String("target", "", "Live target base URL (required)")
	concurrency := fs.Int("concurrency", 4, "Concurrent replay workers")
	timeout := fs.Duration("timeout", 10*time.Second, "Per-request HTTP timeout")
	format := fs.String("format", "terminal", "Report format: terminal, json, markdown, junit, sarif")
	failOn := fs.String("fail-on", "breaking", "Exit non-zero on: breaking, warning, or none")
	var headers stringListFlag
	var ignorePaths stringListFlag
	fs.Var(&headers, "header", "Extra header K:V to inject on replayed requests (repeatable)")
	fs.Var(&ignorePaths, "ignore-path", "JSONPath expression to ignore (repeatable)")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 || *targetRaw == "" {
		fmt.Fprintln(stderr, "verify: TAPE file and --target URL are required")
		return ExitUsage
	}
	targetURL, err := url.Parse(*targetRaw)
	if err != nil || targetURL.Scheme == "" || targetURL.Host == "" {
		fmt.Fprintf(stderr, "verify: invalid --target URL %q\n", *targetRaw)
		return ExitUsage
	}

	extraHeaders := make(map[string]string)
	for _, h := range headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) != 2 {
			fmt.Fprintf(stderr, "verify: invalid --header %q (expected Key:Value)\n", h)
			return ExitUsage
		}
		extraHeaders[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}

	tp, err := tape.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return ExitFailure
	}

	runner, err := verify.NewRunner(verify.Options{
		Target:       targetURL,
		Concurrency:  *concurrency,
		Timeout:      *timeout,
		ExtraHeaders: extraHeaders,
		DiffOpts: diff.Options{
			IgnorePaths: ignorePaths,
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return ExitFailure
	}

	rep, err := runner.Run(ctx, tp)
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return ExitFailure
	}
	rep.BaselineFile = fs.Arg(0)

	rendered, err := report.RenderDiff(rep, *format, isNoColor())
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return ExitUsage
	}
	_, _ = stdout.Write(rendered)
	return diffExitCode(rep, *failOn)
}
