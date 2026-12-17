# Changelog

All notable changes to `refract` are documented in this file.

## [1.2.1] - 2026-12-17

### Changed & Added
- **Taaruu DevTools Web Inspector Redesign (`internal/inspector/web/*`)**:
  - Replaced the flat top-stacked inspector layout with a collapsible 2-group left sidebar (`244px` <-> `68px` desktop, tactile `>= 44px` mobile bottom tab bar) and Dark/Light theme toggle persisted in `localStorage`.
  - Applied 60-30-10 layered charcoal surfaces (`#0A0A0C` -> `#121216` -> `#1A1A20`) with a single surgical Indigo focal accent (`#6366F1`), unified inline SVG icons, concentric radii, and strict `tabular-nums` alignment.
  - Added an instant `0ms` `Ctrl+K` / `Cmd+K` Command Palette indexing views, actions, and exchanges plus keyboard navigation shortcuts (`/`, `1`-`6`, `ArrowUp`/`ArrowDown`, `c`, `v`).
  - Applied Emil Kowalski GPU-only micro-interactions, tactile press feedback, locked-width async spinner on `Verify Chain`, dimension-matched skeletons, 5 UI states (including filtered-empty `Reset`), Sonner-style toast notifications, and `@media (prefers-reduced-motion: reduce)`.
  - Upgraded the exchange inspection drawer into structured sub-tabs (`Overview`, `Headers`, `SSE`, `Merkle Proof`), added inline waterfall latency bars, and added a `Require CSP` policy switch.
- **Inspector Regression Tests (`internal/inspector/server_test.go`)**: Added assertions verifying Taaruu UI elements, `prefers-reduced-motion`, `tabular-nums`, zero `transition: all` usage, toast/theme scripts, and `require_csp=true` policy queries.

## [1.2.0] - 2026-12-17

### Added
- **SSE / AI Streaming Time-Travel (`internal/sse`, `proxy`, `replay`)**: Captures `text/event-stream` chunks with inter-frame `delta_ms` delays, scrubs secrets inside JSON SSE frames, and replays chunk-by-chunk with deterministic mid-stream truncation chaos.
- **Load Runner & Dark SVG Charts (`refract bench`)**: Virtual-user load benchmarks with optional RPS pacing, `p50`/`p90`/`p95`/`p99`/`p99.9` percentiles, per-endpoint stats, and `--svg-out` dark-mode SVG histograms.
- **Tape Algebra & HAR 1.2 Export (`refract filter`, `refract merge`, `refract export-har`)**: Slice by method/path/status/sequence, merge chronologically into cleanly re-chained tapes, and round-trip HAR 1.2 archives.
- **Web Inspector v2 (`refract inspect`)**: Added **Security Policy** tab, **Contract Codegen** tab (Go/TS/cURL), single-exchange **Copy cURL**, **Ed25519 Signature** status badge, SSE chunk drawer, and dark scrollbars.
- **Expanded MCP Server (`refract mcp`)**: Added `refract_verify`, `refract_bench`, and `refract_export_har` (9 tools total).

## [1.1.0] - 2026-12-16

### Added
- **Native MCP Server (`refract mcp`)**: Zero-dependency JSON-RPC 2.0 stdio server exposing `refract_audit`, `refract_summary`, `refract_diff`, `refract_infer`, `refract_policy`, and `refract_codegen` to AI coding agents.
- **Contract Test Codegen (`refract codegen`)**: Generates syntactically valid Go (`testing`), TypeScript (`vitest`), and POSIX cURL contract suites directly from `.tape` files.
- **HAR 1.2 Importer (`refract import`)**: Converts browser/Insomnia/Charles HAR archives into DLP-redacted, Merkle-chained `.tape` files with `--host` filtering.
- **Ed25519 Cryptographic Signing (`refract keygen`, `refract sign`, `refract audit --pubkey`)**: Signs and verifies tape Merkle roots using PKCS#8/PKIX PEM Ed25519 keys.
- **Security & SLO Policy Engine (`refract policy`)**: Audits HSTS, CSP, `X-Content-Type-Options`, CORS wildcard+credentials, `Set-Cookie` attributes, server banner leaks, p95 latency budgets, and 5xx error rate SLOs—emitting Terminal, JSON, Markdown, JUnit XML, or SARIF 2.1.0.

### Fixed
- **Interspersed CLI Flag Parsing**: All subcommands now accept flags either before or after positional arguments (e.g., `refract inspect baseline.tape --diff candidate.tape`).

## [1.0.0] - 2026-12-15

### Added
- Initial release with Merkle-chained `refract/v1` NDJSON tapes, multi-layer DLP + deterministic HMAC tokenization, Trie URL clustering, lattice JSON Schema + OpenAPI 3.1 synthesis, semantic/latency diffing, 5 report formatters (Terminal, JSON, Markdown, JUnit, SARIF), bounded proxy recorder, multi-tier replay + seeded PCG chaos engine, non-blocking dark-launch shadow proxy, concurrent live verifier, embedded Web Inspector UI, and `refract demo`.
