# `refract` CLI Reference

## Exit Codes

| Code | Constant | Meaning |
|---:|---|---|
| `0` | `ExitOK` | Success (or diff/verify passed `--fail-on` gate) |
| `1` | `ExitFailure` | Runtime error, tampered Merkle chain, or contract violation |
| `2` | `ExitUsage` | Invalid flags, missing required arguments, or unknown subcommand |

Global environment variable: set `NO_COLOR=1` to disable ANSI color sequences in terminal output.

---

## Subcommands

### `refract demo`
Runs a zero-setup local v1/v2 showcase, writes artifacts, and prints a summary.
- `--out DIR` (default `.refract-demo`)
- `--json` (emit JSON result)

### `refract record`
Starts a bounded, DLP-redacting reverse proxy writing a Merkle-chained `.tape` file.
- `--upstream URL` **(required)**
- `--out FILE` (default `session.tape`)
- `--listen ADDR` (default `:8080`)
- `--redact MODE` (`tokenize` | `mask` | `off`)
- `--pii` (also redact email PII)
- `--config FILE` (`refract.json`)

### `refract replay TAPE`
Replays recorded traffic offline with multi-tier semantic matching and optional seeded chaos.
- `--listen ADDR` (default `:8090`)
- `--mode MODE` (`sequential` | `stateless`, default `sequential`)
- `--chaos-profile NAME` (`none`, `flaky-edge`, `degraded-db`, `rate-limited`, `chaos-monkey`)
- `--chaos-seed N` (deterministic uint64 PRNG seed, default `1`)
- `--respect-latency` (sleep for recorded upstream duration)
- `--cycle` (cycle sequential entries after exhaustion, default `true`)
- `--ignore-path PATH` (JSONPath to ignore during matching, repeatable)

Exposes live metrics at `GET /_refract/metrics`.

### `refract shadow`
Dark-launch proxy serving `--primary` synchronously while mirroring asynchronously to `--candidate`.
- `--primary URL` **(required)**
- `--candidate URL` **(required)**
- `--listen ADDR` (default `:8085`)
- `--workers N` (default `8`)
- `--strict-values` (flag scalar value drift as warnings)
- `--ignore-path PATH` (repeatable)

Exposes live telemetry at `GET /_refract/metrics` and `GET /_refract/divergences`.

### `refract diff BASELINE CANDIDATE`
Performs structural semantic and latency diff between two `.tape` files.
- `--format FMT` (`terminal`, `json`, `markdown`, `junit`, `sarif`)
- `--fail-on LEVEL` (`breaking`, `warning`, `none`, default `breaking`)
- `--strict-values`
- `--latency-ratio FLOAT` (default `1.5`)
- `--latency-delta FLOAT` (minimum delta ms, default `15.0`)
- `--strict-latency` (promote latency regressions to `BREAKING`)
- `--ignore-path PATH` (repeatable)

### `refract infer TAPE`
Clusters URLs and synthesizes an OpenAPI 3.1.0 specification.
- `--format FMT` (`yaml` | `json`, default `yaml`)
- `--out FILE` (write to file instead of stdout)
- `--title TITLE`
- `--version VER`
- `--stats` (include `x-refract-stats` latency extensions, default `true`)

### `refract verify TAPE`
Replays recorded exchanges concurrently against a live `--target` service.
- `--target URL` **(required)**
- `--concurrency N` (default `4`)
- `--timeout DUR` (default `10s`)
- `--format FMT` (`terminal`, `json`, `markdown`, `junit`, `sarif`)
- `--fail-on LEVEL` (`breaking`, `warning`, `none`, default `breaking`)
- `--header K:V` (inject header override, repeatable)
- `--ignore-path PATH` (repeatable)

### `refract audit TAPE`
Verifies Merkle hash linkage, sequence monotonicity, SHA-256 body digests, and optional Ed25519 signature.
- `--json` (emit JSON audit report)
- `--pubkey FILE` (verify trailing Ed25519 signature against PEM public key)

### `refract inspect TAPE`
Starts the embedded interactive dark-mode Web Inspector UI.
- `--listen ADDR` (default `:8095`)
- `--diff CANDIDATE` (optional candidate tape for side-by-side semantic diff)

### `refract keygen`
Generates an Ed25519 PKCS#8/PKIX PEM key pair for signing tapes.
- `--priv FILE` (default `refract.key`)
- `--pub FILE` (default `refract.pub`)

### `refract sign TAPE`
Verifies Merkle integrity and attaches an Ed25519 signature over `tip_hash` and `total_exchanges`.
- `--key FILE` (default `refract.key`)

### `refract import HAR_FILE`
Imports a HAR 1.2 JSON archive into a DLP-redacted, Merkle-chained `.tape`.
- `--out FILE` (default `imported.tape`)
- `--host SUBSTR` (filter requests by host substring)
- `--redact MODE` (`tokenize` | `mask` | `off`)
- `--pii` (also redact email PII)

### `refract codegen TAPE`
Generates executable contract tests directly from recorded exchanges.
- `--lang LANG` (`go` | `ts` | `curl`, default `go`)
- `--out FILE` (write to file instead of stdout)
- `--package NAME` (Go package name when `--lang go`, default `contract_test`)
- `--base-url URL` (override default base URL)

### `refract policy TAPE`
Evaluates HTTP security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, CORS, `Set-Cookie`, server banners) and latency/error SLOs.
- `--max-p95-ms FLOAT` (endpoint p95 latency budget in ms)
- `--max-error-rate FLOAT` (endpoint 5xx ratio budget in `[0,1]`)
- `--require-hsts` (treat missing HSTS as `BREAKING`)
- `--require-csp` (treat missing CSP as `BREAKING`)
- `--format FMT` (`terminal`, `json`, `markdown`, `junit`, `sarif`)
- `--fail-on LEVEL` (`breaking`, `warning`, `none`, default `breaking`)

### `refract mcp`
Runs the JSON-RPC 2.0 MCP server over `stdin`/`stdout` (9 tools). See [MCP.md](MCP.md).

### `refract filter TAPE`
Slices exchanges into a new cleanly re-chained `.tape` file.
- `--out FILE` (default `filtered.tape`)
- `--method LIST` (repeatable or comma-separated)
- `--path-prefix PREFIX`
- `--status-min N` / `--status-max N`
- `--seq-min N` / `--seq-max N`

### `refract merge TAPE1 [TAPE2 ...]`
Combines multiple `.tape` files into one Merkle-chained tape.
- `--out FILE` (default `merged.tape`)
- `--sort` (chronologically sort by exchange timestamp)

### `refract export-har TAPE`
Exports a `.tape` to a standard HAR 1.2 JSON file.
- `--out FILE` (default `export.har`)

### `refract bench TAPE`
Runs concurrent virtual-user load benchmarks replaying recorded traffic against `--target`.
- `--target URL` **(required)**
- `--requests N` (default `50`)
- `--duration DUR` (fixed duration, e.g. `10s`)
- `--vus N` (default `4`)
- `--rps FLOAT` (optional global RPS cap)
- `--timeout DUR` (default `10s`)
- `--svg-out FILE` (write dark-mode SVG latency histogram)
- `--header K:V` (repeatable)
- `--json`

### `refract version`
Prints version, commit, build date, Go version, and OS/architecture.
- `--json`
