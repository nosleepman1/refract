package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/inspector"
	"github.com/nosleepman1/refract/internal/tape"
)

func runInspect(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("inspect", stderr)
	listenAddr := fs.String("listen", ":8095", "Web Inspector HTTP listen address")
	diffTapePath := fs.String("diff", "", "Optional candidate .tape for side-by-side semantic diff")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "inspect: TAPE file path is required")
		return ExitUsage
	}

	primary, err := tape.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return ExitFailure
	}
	var candidate *tape.Tape
	if *diffTapePath != "" {
		candidate, err = tape.ReadFile(*diffTapePath)
		if err != nil {
			fmt.Fprintf(stderr, "inspect: read --diff tape: %v\n", err)
			return ExitFailure
		}
	}

	srv, err := inspector.NewServer(primary, candidate, diff.Options{})
	if err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return ExitFailure
	}

	err = serveUntilCanceled(ctx, *listenAddr, srv, func(actual string) {
		fmt.Fprintf(stdout, "[refract inspect] Web Inspector UI ready at http://%s\n", actual)
	})
	if err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return ExitFailure
	}
	return ExitOK
}
