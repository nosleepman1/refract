// Package cli implements the refract command-line interface, subcommand router,
// and signal-aware server lifecycle management.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/nosleepman1/refract/internal/config"
)

const (
	ExitOK      = 0
	ExitFailure = 1
	ExitUsage   = 2
)

// BuildInfo carries compile-time version metadata injected by ldflags or defaults.
var (
	Version = "1.2.0"
	Commit  = "dev"
	Date    = "2026-12-17"
)

// Run executes the refract CLI with args (excluding program name) and returns an
// exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stdout)
		return ExitOK
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		printRootUsage(stdout)
		return ExitOK
	case "record":
		return runRecord(ctx, rest, stdout, stderr)
	case "replay":
		return runReplay(ctx, rest, stdout, stderr)
	case "shadow":
		return runShadow(ctx, rest, stdout, stderr)
	case "diff":
		return runDiff(ctx, rest, stdout, stderr)
	case "infer":
		return runInfer(ctx, rest, stdout, stderr)
	case "verify":
		return runVerify(ctx, rest, stdout, stderr)
	case "audit":
		return runAudit(ctx, rest, stdout, stderr)
	case "inspect":
		return runInspect(ctx, rest, stdout, stderr)
	case "demo":
		return runDemo(ctx, rest, stdout, stderr)
	case "keygen":
		return runKeygen(ctx, rest, stdout, stderr)
	case "sign":
		return runSign(ctx, rest, stdout, stderr)
	case "import":
		return runImport(ctx, rest, stdout, stderr)
	case "codegen":
		return runCodegen(ctx, rest, stdout, stderr)
	case "policy":
		return runPolicy(ctx, rest, stdout, stderr)
	case "mcp":
		return runMCP(ctx, rest, stdout, stderr)
	case "filter":
		return runFilter(ctx, rest, stdout, stderr)
	case "merge":
		return runMerge(ctx, rest, stdout, stderr)
	case "export-har":
		return runExportHAR(ctx, rest, stdout, stderr)
	case "bench":
		return runBench(ctx, rest, stdout, stderr)
	case "version", "--version", "-v":
		return runVersion(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "refract: unknown command %q\n\n", sub)
		printRootUsage(stderr)
		return ExitUsage
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, `refract — Deterministic HTTP Traffic Time-Travel, Shadow Diff & OpenAPI 3.1 Toolkit

Usage:
  refract <command> [flags] [arguments]

Commands:
  demo       Run zero-setup v1/v2 showcase (record, redact, audit, infer, diff, chaos)
  record     Proxy live HTTP traffic into a DLP-redacted Merkle-chained .tape file
  replay     Serve a recorded .tape offline with semantic matching & seeded chaos
  shadow     Dark-launch mirror live traffic from primary to candidate with live diff
  diff       Compare baseline vs candidate tapes (terminal, json, markdown, junit, sarif)
  infer      Synthesize an OpenAPI 3.1.0 specification (YAML or JSON) from a tape
  verify     Replay a baseline tape concurrently against a live target service
  audit      Verify cryptographic Merkle hash chain & optional Ed25519 signature
  inspect    Launch the interactive Web Inspector UI for a tape (and optional diff)
  keygen     Generate an Ed25519 key pair for signing and verifying tapes
  sign       Sign a verified .tape file with an Ed25519 private key
  import     Import a HAR 1.2 archive into a DLP-redacted Merkle-chained .tape
  codegen    Generate Go, TypeScript (Vitest), or cURL contract tests from a tape
  policy     Evaluate HTTP security header, cookie, CORS, and SLO policies
  mcp        Start the JSON-RPC 2.0 MCP stdio server for AI coding agents
  filter     Slice a .tape file by method, path prefix, status, or sequence range
  merge      Combine multiple .tape files into a single Merkle-chained tape
  export-har Export a .tape file to a standard HAR 1.2 JSON archive
  bench      Run concurrent load tests from a tape with p99.9 & SVG charts
  version    Print version and build metadata

Run "refract <command> --help" for command-specific flags.`)
}

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			*s = append(*s, trimmed)
		}
	}
	return nil
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseInterspersed reorders flags (and their values) before positional
// arguments so users can pass flags either before or after positional paths.
func parseInterspersed(fs *flag.FlagSet, args []string) error {
	flagArgs := make([]string, 0, len(args))
	posArgs := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			name := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
			if strings.ContainsRune(name, '=') {
				flagArgs = append(flagArgs, a)
				continue
			}
			f := fs.Lookup(name)
			if f != nil {
				if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
					flagArgs = append(flagArgs, a)
					continue
				}
				if i+1 < len(args) {
					flagArgs = append(flagArgs, a, args[i+1])
					i++
					continue
				}
			}
			flagArgs = append(flagArgs, a)
			continue
		}
		posArgs = append(posArgs, a)
	}
	return fs.Parse(append(flagArgs, posArgs...))
}

func loadOptionalConfig(path string) (config.Config, error) {
	if path == "" {
		return config.Default(), nil
	}
	return config.Load(path)
}

func isNoColor() bool {
	return os.Getenv("NO_COLOR") != ""
}

func serveUntilCanceled(ctx context.Context, addr string, handler http.Handler, onReady func(actualAddr string)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if onReady != nil {
		onReady(ln.Addr().String())
	}

	errCh := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}
