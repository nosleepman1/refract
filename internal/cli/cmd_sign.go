package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/nosleepman1/refract/internal/tape"
)

func runKeygen(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("keygen", stderr)
	privPath := fs.String("priv", "refract.key", "Output Ed25519 private key PEM path")
	pubPath := fs.String("pub", "refract.pub", "Output Ed25519 public key PEM path")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}

	keyID, err := tape.WriteKeyPair(*privPath, *pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "keygen: %v\n", err)
		return ExitFailure
	}
	fmt.Fprintf(stdout, "[refract keygen] key_id=%s priv=%s pub=%s\n", keyID, *privPath, *pubPath)
	return ExitOK
}

func runSign(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("sign", stderr)
	keyPath := fs.String("key", "refract.key", "Ed25519 private key PEM path")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "sign: TAPE file path is required")
		return ExitUsage
	}

	sigRec, err := tape.SignFile(fs.Arg(0), *keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "sign: %v\n", err)
		return ExitFailure
	}
	fmt.Fprintf(stdout, "[refract sign] signed=%s key_id=%s exchanges=%d tip=%s\n",
		fs.Arg(0), sigRec.KeyID, sigRec.TotalExchanges, sigRec.TipHash)
	return ExitOK
}
