# Contributing to `refract`

Thank you for contributing to `refract`. This repository adheres strictly to a **zero-dependency Go standard library core**, high test coverage (`>= 80%`), and Conventional Commits.

## Development Setup

- **Go**: `1.26+` (no external module dependencies required)
- **Git**: Conventional Commits (`feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`)

## Local Verification Loop

Before opening a pull request, run:

```bash
gofmt -l .
go vet ./...
go test -count=1 -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
```

On Linux/macOS, also run the race detector:

```bash
go test -race ./...
```

## Engineering Rules

1. **Zero External Dependencies:** Keep `go.mod` free of third-party dependencies unless explicitly approved via an ADR in `docs/adr/`.
2. **Immutability:** Functions transforming exchanges, schemas, or headers must return new copies without mutating caller inputs.
3. **Bounded I/O:** Any HTTP capture or proxy path must enforce `MaxBodyBytes` limits.
4. **No Raw Secrets in Tests:** Construct synthetic test tokens dynamically in test helpers so secret scanners never flag fixtures.
5. **No Raw UI Emojis:** Keep CLI output ASCII-clean (`[PASS]`, `[FAIL]`, `[BREAKING]`) and use inline SVG icons in the Web Inspector UI.
