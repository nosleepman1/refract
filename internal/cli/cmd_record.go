package cli

import (
	"context"
	"fmt"
	"io"
	"net/url"

	"github.com/nosleepman1/refract/internal/proxy"
	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/tape"
)

func runRecord(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("record", stderr)
	upstreamRaw := fs.String("upstream", "", "Upstream target URL (required)")
	outPath := fs.String("out", "session.tape", "Output .tape file path")
	listenAddr := fs.String("listen", ":8080", "Proxy listen address")
	redactMode := fs.String("redact", "", "Redaction mode: tokenize, mask, or off")
	pii := fs.Bool("pii", false, "Also redact email PII")
	cfgPath := fs.String("config", "", "Optional refract.json config file")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if *upstreamRaw == "" {
		fmt.Fprintln(stderr, "record: --upstream is required")
		return ExitUsage
	}
	upstreamURL, err := url.Parse(*upstreamRaw)
	if err != nil || upstreamURL.Scheme == "" || upstreamURL.Host == "" {
		fmt.Fprintf(stderr, "record: invalid --upstream URL %q\n", *upstreamRaw)
		return ExitUsage
	}
	cfg, err := loadOptionalConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "record: %v\n", err)
		return ExitFailure
	}
	mode := cfg.Redaction.Mode
	if *redactMode != "" {
		mode = *redactMode
	}
	redactor, err := redact.New(redact.Config{
		Mode:             mode,
		RedactPII:        cfg.Redaction.RedactPII || *pii,
		ExtraHeaders:     cfg.Redaction.ExtraHeaders,
		ExtraKeys:        cfg.Redaction.ExtraKeys,
		EntropyThreshold: cfg.Redaction.EntropyThreshold,
	})
	if err != nil {
		fmt.Fprintf(stderr, "record: %v\n", err)
		return ExitFailure
	}

	wr, err := tape.CreateFile(*outPath, tape.Header{
		Generator:       "refract/" + Version,
		RedactionMode:   redactor.Mode(),
		SaltFingerprint: redactor.SaltFingerprint(),
		Upstream:        upstreamURL.String(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "record: %v\n", err)
		return ExitFailure
	}
	defer func() { _ = wr.Close() }()

	rec, err := proxy.NewRecorder(proxy.Config{
		Upstream:     upstreamURL,
		Writer:       wr,
		Redactor:     redactor,
		MaxBodyBytes: cfg.Proxy.MaxBodyBytes,
	})
	if err != nil {
		fmt.Fprintf(stderr, "record: %v\n", err)
		return ExitFailure
	}

	err = serveUntilCanceled(ctx, *listenAddr, rec, func(actual string) {
		fmt.Fprintf(stdout, "[refract record] listening=%s upstream=%s out=%s redact=%s\n",
			actual, upstreamURL.String(), *outPath, redactor.Mode())
	})
	if err != nil {
		fmt.Fprintf(stderr, "record: %v\n", err)
		return ExitFailure
	}
	stats := rec.Stats()
	fmt.Fprintf(stdout, "[refract record] closed tape=%s exchanges=%d redactions=%d tip=%s\n",
		*outPath, wr.Count(), stats.RedactionsApplied, wr.TipHash())
	return ExitOK
}
