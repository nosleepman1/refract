package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/nosleepman1/refract/internal/chaos"
	"github.com/nosleepman1/refract/internal/replay"
	"github.com/nosleepman1/refract/internal/tape"
)

func runReplay(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("replay", stderr)
	listenAddr := fs.String("listen", ":8090", "Replay server listen address")
	mode := fs.String("mode", "sequential", "Match mode: sequential or stateless")
	chaosProfile := fs.String("chaos-profile", "none", "Chaos profile: none, flaky-edge, degraded-db, rate-limited, chaos-monkey")
	chaosSeed := fs.Uint64("chaos-seed", 1, "Deterministic chaos PRNG seed")
	respectLatency := fs.Bool("respect-latency", false, "Sleep for recorded upstream latency")
	cycle := fs.Bool("cycle", true, "Cycle sequential exchanges after exhausting tape")
	var ignorePaths stringListFlag
	fs.Var(&ignorePaths, "ignore-path", "JSONPath expression to ignore during matching (repeatable)")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "replay: TAPE file path is required")
		return ExitUsage
	}

	tp, err := tape.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "replay: %v\n", err)
		return ExitFailure
	}
	policy, err := chaos.ProfileByName(*chaosProfile, *chaosSeed)
	if err != nil {
		fmt.Fprintf(stderr, "replay: %v\n", err)
		return ExitUsage
	}

	srv, err := replay.NewServer(replay.ServerConfig{
		Tape: tp,
		MatchOpts: replay.MatchOptions{
			Mode:        replay.MatchMode(*mode),
			IgnorePaths: ignorePaths,
			Cycle:       *cycle,
		},
		ChaosPolicy:            policy,
		RespectRecordedLatency: *respectLatency,
	})
	if err != nil {
		fmt.Fprintf(stderr, "replay: %v\n", err)
		return ExitFailure
	}

	err = serveUntilCanceled(ctx, *listenAddr, srv, func(actual string) {
		fmt.Fprintf(stdout, "[refract replay] listening=%s tape=%s exchanges=%d mode=%s chaos=%s seed=%d\n",
			actual, fs.Arg(0), len(tp.Exchanges), *mode, *chaosProfile, *chaosSeed)
	})
	if err != nil {
		fmt.Fprintf(stderr, "replay: %v\n", err)
		return ExitFailure
	}
	return ExitOK
}
