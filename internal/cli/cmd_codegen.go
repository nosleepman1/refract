package cli

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/nosleepman1/refract/internal/codegen"
	"github.com/nosleepman1/refract/internal/tape"
)

func runCodegen(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("codegen", stderr)
	lang := fs.String("lang", "go", "Target language: go, ts, or curl")
	outPath := fs.String("out", "", "Write generated tests to file instead of stdout")
	pkgName := fs.String("package", "contract_test", "Go package name (when --lang go)")
	baseURL := fs.String("base-url", "", "Override default base URL in generated tests")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "codegen: TAPE file path is required")
		return ExitUsage
	}

	tp, err := tape.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "codegen: %v\n", err)
		return ExitFailure
	}

	code, err := codegen.Generate(tp, codegen.Options{
		Target:      *lang,
		PackageName: *pkgName,
		BaseURL:     *baseURL,
	})
	if err != nil {
		fmt.Fprintf(stderr, "codegen: %v\n", err)
		return ExitUsage
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, code, 0o644); err != nil {
			fmt.Fprintf(stderr, "codegen: write %s: %v\n", *outPath, err)
			return ExitFailure
		}
		fmt.Fprintf(stdout, "[refract codegen] wrote %s tests to %s\n", *lang, *outPath)
		return ExitOK
	}
	_, _ = stdout.Write(code)
	return ExitOK
}
