package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/tape"
)

func runInfer(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("infer", stderr)
	format := fs.String("format", "yaml", "Output format: yaml or json")
	outPath := fs.String("out", "", "Write OpenAPI 3.1 output to file instead of stdout")
	title := fs.String("title", "Refract Synthesized API", "OpenAPI info.title")
	version := fs.String("version", "1.0.0", "OpenAPI info.version")
	includeStats := fs.Bool("stats", true, "Include x-refract-stats latency extensions")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "infer: TAPE file path is required")
		return ExitUsage
	}

	tp, err := tape.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "infer: %v\n", err)
		return ExitFailure
	}
	doc, err := schema.SynthesizeOpenAPI(tp, schema.OpenAPIOptions{
		Title:        *title,
		Version:      *version,
		IncludeStats: *includeStats,
	})
	if err != nil {
		fmt.Fprintf(stderr, "infer: %v\n", err)
		return ExitFailure
	}

	var encoded []byte
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "yaml", "yml":
		encoded, err = schema.MarshalOpenAPIYAML(doc)
	case "json":
		encoded, err = schema.MarshalOpenAPIJSON(doc)
		if err == nil {
			encoded = append(encoded, '\n')
		}
	default:
		fmt.Fprintf(stderr, "infer: unsupported format %q (valid: yaml, json)\n", *format)
		return ExitUsage
	}
	if err != nil {
		fmt.Fprintf(stderr, "infer: %v\n", err)
		return ExitFailure
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, encoded, 0o644); err != nil {
			fmt.Fprintf(stderr, "infer: write %s: %v\n", *outPath, err)
			return ExitFailure
		}
		fmt.Fprintf(stdout, "[refract infer] wrote OpenAPI 3.1 (%s) to %s\n", *format, *outPath)
		return ExitOK
	}
	_, _ = stdout.Write(encoded)
	return ExitOK
}
