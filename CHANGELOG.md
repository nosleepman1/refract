# Changelog

All notable changes to `refract` are documented in this file.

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
