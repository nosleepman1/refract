package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/nosleepman1/refract/internal/har"
	"github.com/nosleepman1/refract/internal/redact"
)

func runImport(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("import", stderr)
	outPath := fs.String("out", "imported.tape", "Output .tape file path")
	host := fs.String("host", "", "Filter entries to matching host substring")
	redactMode := fs.String("redact", redact.ModeTokenize, "Redaction mode: tokenize, mask, or off")
	pii := fs.Bool("pii", false, "Also redact email PII")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "import: HAR file path is required")
		return ExitUsage
	}

	redactor, err := redact.New(redact.Config{
		Mode:      *redactMode,
		RedactPII: *pii,
	})
	if err != nil {
		fmt.Fprintf(stderr, "import: %v\n", err)
		return ExitFailure
	}

	res, err := har.ImportFile(fs.Arg(0), *outPath, har.ImportOptions{
		HostFilter: *host,
		Redactor:   redactor,
		Generator:  "refract/" + Version,
	})
	if err != nil {
		fmt.Fprintf(stderr, "import: %v\n", err)
		return ExitFailure
	}

	fmt.Fprintf(stdout, "[refract import] out=%s imported=%d skipped=%d redactions=%d tip=%s\n",
		*outPath, res.Imported, res.Skipped, res.Redactions, res.TipHash)
	return ExitOK
}
