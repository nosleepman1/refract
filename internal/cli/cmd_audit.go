package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/nosleepman1/refract/internal/tape"
)

func runAudit(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("audit", stderr)
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON audit report")
	pubKey := fs.String("pubkey", "", "Verify trailing Ed25519 signature against PEM public key")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "audit: TAPE file path is required")
		return ExitUsage
	}

	var (
		res tape.AuditResult
		err error
	)
	if *pubKey != "" {
		res, err = tape.VerifyFileSignature(fs.Arg(0), *pubKey)
	} else {
		res, err = tape.VerifyFile(fs.Arg(0))
	}
	if err != nil {
		fmt.Fprintf(stderr, "audit: %v\n", err)
		return ExitFailure
	}

	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		_, _ = stdout.Write(append(b, '\n'))
	} else {
		status := "[VALID]"
		if !res.Valid {
			status = "[TAMPERED]"
		}
		fmt.Fprintf(stdout, "%s Tape Merkle Audit (%s)\n", status, res.FormatVersion)
		fmt.Fprintf(stdout, "Exchanges: %d | Endpoints: %d | Tip: %s\n",
			res.TotalExchanges, res.UniqueEndpoints, res.TipHash)
		fmt.Fprintf(stdout, "Latency: p50=%.2fms p95=%.2fms p99=%.2fms\n",
			res.LatencySummary.P50Ms, res.LatencySummary.P95Ms, res.LatencySummary.P99Ms)
		for _, v := range res.Violations {
			fmt.Fprintf(stdout, "  [VIOLATION] seq=%d field=%s -- %s\n", v.Seq, v.Field, v.Message)
		}
	}

	if !res.Valid {
		return ExitFailure
	}
	return ExitOK
}
