// Command refract runs the deterministic HTTP traffic time-travel, differential
// shadowing, OpenAPI 3.1 synthesis, and seeded chaos CLI.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/nosleepman1/refract/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
