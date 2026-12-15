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
Verifies Merkle hash linkage, sequence monotonicity, and SHA-256 body digests.
- `--json` (emit JSON audit report)

### `refract inspect TAPE`
Starts the embedded interactive dark-mode Web Inspector UI.
- `--listen ADDR` (default `:8095`)
- `--diff CANDIDATE` (optional candidate tape for side-by-side semantic diff)

### `refract version`
Prints version, commit, build date, Go version, and OS/architecture.
- `--json`
