package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nosleepman1/refract/internal/bench"
	"github.com/nosleepman1/refract/internal/tape"
)

func runBench(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("bench", stderr)
	targetRaw := fs.String("target", "", "Live target base URL (required)")
	requests := fs.Int("requests", 50, "Total requests to execute (0 with --duration)")
	duration := fs.Duration("duration", 0, "Fixed benchmark duration (overrides --requests when > 0)")
	vus := fs.Int("vus", 4, "Concurrent virtual users")
	rps := fs.Float64("rps", 0, "Optional global RPS cap (0 = unlimited)")
	timeout := fs.Duration("timeout", 10*time.Second, "Per-request HTTP timeout")
	svgOut := fs.String("svg-out", "", "Write dark-mode SVG latency histogram chart to file")
	asJSON := fs.Bool("json", false, "Emit JSON benchmark report")
	var headers stringListFlag
	fs.Var(&headers, "header", "Extra header K:V to inject (repeatable)")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 || *targetRaw == "" {
		fmt.Fprintln(stderr, "bench: TAPE file and --target URL are required")
		return ExitUsage
	}
	targetURL, err := url.Parse(*targetRaw)
	if err != nil || targetURL.Scheme == "" || targetURL.Host == "" {
		fmt.Fprintf(stderr, "bench: invalid --target URL %q\n", *targetRaw)
		return ExitUsage
	}

	extraHeaders := make(map[string]string)
	for _, h := range headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) != 2 {
			fmt.Fprintf(stderr, "bench: invalid --header %q (expected Key:Value)\n", h)
			return ExitUsage
		}
		extraHeaders[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}

	tp, err := tape.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "bench: %v\n", err)
		return ExitFailure
	}

	reqLimit := *requests
	if *duration > 0 && fs.Lookup("requests").Value.String() == "50" {
		reqLimit = 0
	}

	runner, err := bench.NewRunner(bench.Options{
		Target:        targetURL,
		VUs:           *vus,
		TotalRequests: reqLimit,
		Duration:      *duration,
		RPS:           *rps,
		Timeout:       *timeout,
		ExtraHeaders:  extraHeaders,
	})
	if err != nil {
		fmt.Fprintf(stderr, "bench: %v\n", err)
		return ExitFailure
	}

	res, err := runner.Run(ctx, tp)
	if err != nil {
		fmt.Fprintf(stderr, "bench: %v\n", err)
		return ExitFailure
	}

	if *svgOut != "" {
		if err := os.WriteFile(*svgOut, bench.RenderSVG(res), 0o644); err != nil {
			fmt.Fprintf(stderr, "bench: write svg %s: %v\n", *svgOut, err)
			return ExitFailure
		}
	}

	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		_, _ = stdout.Write(append(b, '\n'))
	} else {
		_, _ = stdout.Write(bench.RenderTerminal(res))
	}
	return ExitOK
}
