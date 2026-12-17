# `refract` Architecture

## 1. System Topology

`refract` organizes every workflow around a single immutable intermediate representation: the **`refract/v1` Merkle-chained NDJSON `.tape` file**.

```mermaid
flowchart LR
    Client["Client / Test Suite"] -->|HTTP| Record["proxy.Recorder"]
    Record -->|DLP Scrub + HMAC| Redact["redact.Redactor"]
    Redact -->|Append| Writer["tape.Writer (Merkle SHA-256)"]
    Writer --> Tape[("session.tape (NDJSON)")]

    Tape --> Audit["tape.Verify (Merkle Audit)"]
    Tape --> Infer["schema.SynthesizeOpenAPI (3.1)"]
    Tape --> Diff["diff.CompareTapes"]
    Tape --> Replay["replay.Server + chaos.Engine (PCG)"]
    Tape --> Verify["verify.Runner (Live Target)"]
    Tape --> Inspect["inspector.Server (Web UI)"]

    Live["Live Traffic"] --> Shadow["shadow.Proxy"]
    Shadow -->|Sync| Primary["Primary v1"]
    Shadow -->|Async Bounded Pool| Candidate["Candidate v2"]
    Shadow --> DiffLive["diff.CompareExchanges"]
```

## 2. Package Responsibilities

| Package | Responsibility | Key Invariants |
|---|---|---|
| `internal/canonical` | RFC 8785-inspired deterministic JSON marshaling & JSONPath pruning | Sorted keys, `json.Number` preservation, pure output |
| `internal/tape` | Exchange data model, NDJSON streaming I/O, SHA-256 Merkle chain & auditor | `Seq` monotonic from 1, `PrevHash` linkage, `BodySHA256` match |
| `internal/redact` | Header/key denylist, regex signatures, Luhn PAN check, entropy gate | Redacts **before** disk write; returns immutable copies |
| `internal/chaos` | Seeded `math/rand/v2.PCG` fault, latency spike & truncation engine | Identical `(seed, request sequence)` -> identical trajectory |
| `internal/schema` | URL path trie clusterer, type lattice (`integer ⊔ number`), OpenAPI 3.1 builder | Associative/commutative schema joins, deterministic path templates |
| `internal/yamlfmt` | Zero-dependency deterministic YAML 1.2 emitter | Sorted keys, safe quoting for OpenAPI paths & status codes |
| `internal/diff` | Structural JSON diff, breaking-change classifier, p95 latency regression | `BREAKING` vs `WARNING` vs `INFO`, `IgnorePaths` pruning |
| `internal/report` | Terminal (`NO_COLOR`), JSON, Markdown, JUnit XML, SARIF 2.1.0 formatters | Valid XML / SARIF 2.1.0 schemas, zero raw emojis |
| `internal/proxy` | Bounded reverse proxy recorder (`MaxBodyBytes`) | Upstream receives real headers; disk receives redacted tokens |
| `internal/replay` | Multi-tier matcher (`exact` / `structural`) + offline server + chaos | Sequential FIFO or stateless; structured 501 mismatch diagnostics |
| `internal/shadow` | Non-blocking dark-launch proxy (`Primary` sync, `Candidate` async pool) | Bounded `QueueSize`; slow candidate never blocks primary |
| `internal/verify` | Concurrent live contract verifier against target URL | Bounded `Concurrency` semaphore, `CompareExchanges` + `CompareTapes` |
| `internal/inspector` | `//go:embed` Web UI + JSON API (`/api/summary`, `/api/exchanges`, `/api/openapi`, `/api/diff`) | Read-only exploration + live Merkle chain verification |
| `internal/config` | Strict JSON loader (`DisallowUnknownFields`) + bounds validator | Fails fast on unknown keys or invalid thresholds |
| `internal/demo` | Ephemeral v1/v2 showcase runner | Zero setup, validates DLP + Merkle + OpenAPI + Diff + Chaos |
| `internal/har` | HAR 1.2 archive importer & exporter | Host filtering, DLP redaction, full HAR roundtrip |
| `internal/sse` | Server-Sent Events parser, scrubber & timed replayer | Per-frame `DeltaMs` capture & mid-stream chaos disconnect |
| `internal/bench` | Concurrent VU load runner & SVG histogram emitter | `p50`/`p90`/`p95`/`p99`/`p99.9` percentiles & self-contained dark SVG |
| `internal/codegen` | Contract test generator (`go`, `ts`, `curl`) | Syntax-valid Go tests, Vitest suites, POSIX cURL scripts |
| `internal/policy` | HTTP security header & SLO evaluator | Emits standard `diff.Report` (SARIF/JUnit/Markdown ready) |
| `internal/mcp` | Zero-dependency JSON-RPC 2.0 MCP stdio server | Exposes 9 tools (`refract_audit`..`refract_export_har`) over stdio |
| `internal/cli` | Zero-dep subcommand router & interspersed flag parser | Exit codes `0` (OK), `1` (Failure), `2` (Usage) |

## 3. Concurrency & Backpressure Model

1. **Streaming Tape Writer (`internal/tape`):** Serializes appends via `sync.Mutex` and flushes each NDJSON line immediately for crash safety.
2. **Chaos Engine (`internal/chaos`):** Guards the PCG PRNG and monotonic `step` counter with `sync.Mutex`.
3. **Shadow Mirroring (`internal/shadow`):** Synchronous response path forwards `Primary` bytes immediately. Mirror jobs enter a bounded `chan mirrorJob`; when full, jobs are dropped atomically (`Dropped` counter) rather than blocking callers or growing heap unboundedly. `Close()` marks closed, closes the channel, and waits on `sync.WaitGroup`.
4. **Verify Runner (`internal/verify`):** Uses a buffered semaphore channel of size `Concurrency` and writes results into pre-allocated index slots to preserve deterministic tape ordering.
