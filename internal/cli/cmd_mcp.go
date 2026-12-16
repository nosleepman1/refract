package cli

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/nosleepman1/refract/internal/mcp"
)

func runMCP(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runMCPWithIO(ctx, args, os.Stdin, stdout, stderr)
}

func runMCPWithIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlagSet("mcp", stderr)
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	srv := mcp.NewServer(stdin, stdout)
	if err := srv.Serve(ctx); err != nil {
		fmt.Fprintf(stderr, "mcp: %v\n", err)
		return ExitFailure
	}
	return ExitOK
}
