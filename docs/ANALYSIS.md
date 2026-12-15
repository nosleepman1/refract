# Deep Project Analysis & Selection Rationale (`refract`)

> **Executive Summary:** `refract` is a zero-dependency, single-binary developer infrastructure toolkit written in Go 1.26 that unifies **cryptographically verifiable HTTP traffic time-travel**, **non-blocking dark-launch differential shadowing**, **zero-spec OpenAPI 3.1 contract synthesis**, and **deterministic seeded chaos physics** around a single immutable artifact: a **Merkle-chained, DLP-redacted `.tape` NDJSON file**.

---

## 1. Industry Pain Points (2025–2026 Engineering Reality)

Modern distributed teams—and increasingly, autonomous coding agents verifying their own changes—suffer from six structural fractures in the API & service verification lifecycle:

1. **Silent API & Contract Drift:** Microservices, BFFs, and third-party webhooks evolve faster than handwritten OpenAPI specs. Breaking changes (a renamed JSON field, an `integer` silently widened to `string`, a `non-null` property turning `null`, or a `200` becoming `422`) routinely slip past unit tests that mock expectations from memory.
2. **Non-Reproducible Integration & Chaos Failures:** Existing mock servers return static fixtures without temporal ordering, while existing chaos proxies (`toxiproxy`, random fault middleware) rely on unseeded entropy. When a CI pipeline fails under a 1.8% timeout spike or a `429` burst, engineers cannot replay the exact failure sequence locally.
3. **Secret & PII Leakage in Fixtures:** Recording staging or production traffic for debugging or test fixtures frequently leaks Bearer tokens, AWS keys, Stripe secrets, JWTs, or credit card numbers into Git repositories—or conversely, naive regex scrubbing destroys referential integrity (e.g., turning two occurrences of the same session token into `[REDACTED]`, breaking stateful replay).
4. **Dark-Launch Verification Blind Spots:** Shadowing live traffic from `v1` to `v2` usually requires heavy service-mesh sidecars (Envoy tap/mirror filters) without semantic diffing, or custom scripts that risk blocking primary request latency if the candidate slows down or hangs.
5. **Stale Documentation & High-Friction Onboarding:** Writing OpenAPI 3.1 specifications by hand for brownfield or fast-moving APIs is error-prone; existing generators either require framework-specific code annotations or fail to cluster dynamic path parameters (`/users/42`, `/users/99`) into `/users/{user_id}`.
6. **Heavy Toolchain & Supply-Chain Bloat:** Many developer tools ship as 150 MB+ Node/Electron/Docker bundles with hundreds of transitive dependencies, slow cold starts, and frequent CVEs—making them painful to drop into air-gapped CI runners or minimal containers.

---

## 2. Five-Candidate Comparative Evaluation Matrix

Before committing to `refract`, five ambitious developer-infrastructure concepts were evaluated on a 1–10 scale across seven weighted engineering criteria:

| Candidate | Core Concept | Pain Severity (20%) | Magic / "Wow" Factor (15%) | CS & Algorithmic Depth (20%) | Ecosystem Whitespace (15%) | Cross-Platform Ergonomics (10%) | Testability & Determinism (10%) | OSS Virality (10%) | Weighted Score |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **1. `refract`** | HTTP Traffic Time-Travel, Merkle Tapes, Shadow Diff, OpenAPI 3.1 Synthesis & Seeded Chaos | **9.5** | **9.5** | **9.5** | **9.0** | **9.5** | **9.5** | **9.5** | **9.43** |
| **2. `stratum`** | Content-Addressed DAG Task Runner & Remote Build Cache | 8.0 | 7.5 | 8.5 | 6.0 | 8.5 | 9.0 | 7.0 | 7.80 |
| **3. `veritas`** | Embedded Policy Bytecode VM & Custom Rego-Alternative | 7.5 | 8.0 | 9.5 | 6.5 | 9.0 | 9.0 | 6.5 | 7.98 |
| **4. `specgraph`** | Polyglot AST Architectural MRI & Dependency Cycle Solver | 8.0 | 8.5 | 8.5 | 7.0 | 8.5 | 8.0 | 8.0 | 8.08 |
| **5. `chronodb`** | Embedded Time-Travel LSM-Tree KV Engine with MVCC | 7.0 | 8.5 | 9.5 | 5.5 | 8.5 | 9.0 | 7.5 | 7.93 |

### Why `refract` Won Decisively

- **Unified Multiplicative Value:** Tools like `mitmproxy`, `wiremock`, `pact`, `toxiproxy`, and `openapi-diff` each solve **one slice** of the lifecycle with incompatible formats. `refract` turns a single verifiable artifact (`.tape`) into a **universal intermediate representation** powering offline replay, seeded chaos injection, structural differential testing, live shadow mirroring, OpenAPI 3.1 synthesis, and visual time-travel inspection.
- **Zero-Friction Instant Magic (`refract demo`):** Anyone can run a single command with zero external setup, spin up real local `v1`/`v2` servers, observe live DLP secret tokenization, cryptographic Merkle chain verification, automatic OpenAPI 3.1 synthesis, semantic breaking-change detection, and reproducible chaos in under 2 seconds.
- **High CS Rigor in Pure Systems Code:** Every subsystem implements non-trivial algorithms cleanly from first principles without wrapping third-party libraries.

---

## 3. Technology Stack Deep-Dive

We evaluated four primary implementation stacks for `refract`:

| Dimension | **Go 1.26 (Pure Stdlib)** — *Selected* | Rust (`tokio` + `hyper` + `clap`) | TypeScript / Node 24 | Python 3.14 |
|---|---|---|---|---|
| **HTTP Proxy & Server Primitives** | `net/http`, `httputil.ReverseProxy`, `net/http/httptest` are battle-tested production stdlib packages | Requires `hyper`, `tower`, `http-body-util`, `tokio` (30–80 crates) | `http` / `undici` lacks zero-copy bounded proxy ergonomics | `asyncio`/`aiohttp` too slow for high-concurrency shadowing |
| **Supply-Chain Surface** | **0 external dependencies, 0 transitive CVEs** | Large `Cargo.lock` dependency graph | Huge `node_modules` tree | Requires venv / `uv` packaging |
| **Deterministic PRNG** | Native PCG64 (`math/rand/v2.NewPCG`) in stdlib | Needs `rand` + `rand_pcg` crates | No native seedable 64-bit PCG in JS stdlib | `random.Random(seed)` (Mersenne Twister, slower, GIL-bound) |
| **Embedded Web UI** | Native `//go:embed` compiled into single static binary | Needs `rust-embed` or `include_dir` | Requires asset bundler + runtime | Fragile `package_data` |
| **Compile & CI Feedback** | Sub-second incremental builds (`go test` in ~1s) | Slow cold/incremental link times | Fast, but ships runtime dependency | Fast, but distribution requires interpreter |
| **Cross-Platform Static Binary** | `GOOS=... GOARCH=... go build` produces ~10 MB native executable for Linux/macOS/Windows | Cross-compilation requires linker toolchains (`cross` / MSVC) | Needs `pkg`/SEA workarounds | Needs PyInstaller/Nuitka bloat |

### Verdict

**Go 1.26 with zero external dependencies** hits a rare architectural sweet spot: production-grade concurrent networking (`net/http`, goroutines, bounded channels), native 64-bit PCG PRNG (`math/rand/v2`), cryptographic primitives (`crypto/sha256`, `crypto/hmac`), XML/JSON/embedded assets (`encoding/xml`, `encoding/json`, `embed`), and instant cross-compilation—while maintaining a **100% auditable, zero-CVE supply chain**.

---

## 4. Mathematical & Algorithmic Foundations

### 4.1 Deterministic RFC 8785-Style JSON Canonicalization

To guarantee identical SHA-256 digests and structural comparisons across platforms:
- All JSON objects have keys sorted lexicographically by UTF-16/UTF-8 code unit order recursively.
- Numbers decoded via `json.Decoder.UseNumber()` preserve exact lexical numeric representation (distinguishing `42` from `42.0` during canonicalization, while widening `integer < number` during schema inference).
- Volatile paths specified via JSONPath-subset expressions (`$.timestamp`, `$.items[*].id`, `$..request_id`) are pruned prior to hashing and structural matching.

### 4.2 Cryptographic Merkle Hash Chain (`refract/v1` Tape)

Every recorded `Exchange` $E_i$ (for $i \ge 1$) links cryptographically to $E_{i-1}$:

$$H_0 = \text{0}^{64} \quad (\text{Genesis Hash})$$

$$H_i = \text{SHA256}\Big( H_{i-1} \parallel \texttt{":"} \parallel \text{CanonicalJSON}\big(E_i \setminus \{\text{prev\_hash}, \text{entry\_hash}, \text{id}\}\big) \Big)$$

Where:
- Deleting, reordering, or mutating any byte of request/response headers, status, latency, or body breaks $H_i$ and every subsequent $H_j$ ($j > i$).
- `refract audit` verifies monotonic sequence numbers, `prev_hash` linkage, recomputed $H_i$, and `body_sha256` digests in $O(N)$ time and $O(1)$ auxiliary memory per record.

### 4.3 Multi-Layer DLP Redaction & Format-Preserving HMAC Tokenization

Instead of destructive `[REDACTED]` replacement that breaks multi-step request correlation, `refract` supports deterministic keyed HMAC-SHA256 tokenization:

$$\text{Token}(c, v) = \texttt{"refract\_tok\_"} \parallel c \parallel \texttt{"\_"} \parallel \text{Hex}_{12}\big(\text{HMAC-SHA256}(K_{\text{salt}}, c \parallel \texttt{":"} \parallel v)\big)$$

Layered detection combines:
1. **Header & Key Denylists** (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `password`, `token`, `secret`, etc.).
2. **Compiled Pattern Matchers** (AWS Access Keys `AKIA...`, GitHub PATs `ghp_...`/`github_pat_...`, Stripe keys `sk_live_...`/`rk_test_...`, JWTs `eyJ...`, PEM private keys, Bearer/Basic credentials).
3. **Luhn Checksum Validation** for 13–19 digit PAN candidates to eliminate false positives on arbitrary numeric IDs.
4. **Shannon Entropy Gate** ($H(X) = -\sum p_i \log_2 p_i \ge 4.2$ bits/char with length $\ge 20$ and multi-class character diversity) on sensitive-key values.

### 4.4 Trie URL Path Clustering

Raw HTTP paths observed in traffic are inserted into a prefix trie where each segment is classified into `{Static, UUID, Integer, ULID, HexID, Date, Dynamic}`. A node's dynamic children—or static sibling sets whose branching factor exceeds `CardinalityThreshold` (default `3`)—collapse into a named template parameter derived from the parent resource noun (e.g., `/v1/users/42/orders/550e8400-...` $\rightarrow$ `/v1/users/{user_id}/orders/{order_id}`).

### 4.5 Lattice-Based JSON Schema Type Inference

Each observed JSON payload induces an AST schema node $S$, combined across $N$ samples via an associative, commutative join operator $\sqcup$:
- **Numeric Widening:** $\texttt{integer} \sqcup \texttt{number} = \texttt{number}$
- **Nullability Join:** $T \sqcup \texttt{null} = [T, \texttt{"null"}]$
- **Format Preservation:** $\text{fmt}(a) \sqcup \text{fmt}(b) = \text{fmt}(a)$ iff $\text{fmt}(a) = \text{fmt}(b)$, else $\emptyset$
- **Required Field Inference:** A property $k$ belongs to `required` iff $\text{count}(k) = N_{\text{object\_samples}}$.
- **Polymorphic Fallback:** Incompatible primitives or containers collapse cleanly into `oneOf` unions.

### 4.6 Seeded PCG Chaos Physics

Powered by `math/rand/v2.NewPCG(seed, seed ^ 0x9e3779b97f4a7c15)`, every evaluation step $t$ produces a reproducible tuple $(\Delta t, \text{status}, \text{truncation})$:
- **Jittered Latency + Pareto Tail Spikes:** Base latency plus bounded jitter, multiplied by `SpikeMultiplier` with probability `SpikeProbability`.
- **Fault Injection & Body Truncation:** Deterministic HTTP error injection (`429`, `500`, `502`, `503`, `504`) and payload truncation ratios.
- Given identical `seed` and arrival sequence, two independent `refract replay` servers yield **bit-for-bit identical chaos trajectories**.

### 4.7 Bounded Non-Blocking Shadow Mirroring

In `refract shadow`, the primary response path is strictly isolated from candidate behavior:
- Incoming requests are served synchronously by `Primary` with zero candidate wait.
- Bounded request snapshots are dispatched via non-blocking `select { case jobs <- job: default: dropped.Add(1) }`.
- A fixed worker pool replays requests to `Candidate` under an independent `CandidateTimeout`, computes `diff.CompareExchanges`, and updates atomic telemetry exposed at `/_refract/metrics` and `/_refract/divergences`.

---

## 5. Threat Model & Explicit Non-Goals

### Threat Model Mitigations
- **Memory Exhaustion / Slowloris / Zip-Bomb Payloads:** Both request and response capture paths enforce configurable `MaxBodyBytes` caps (default `4 MiB`) using `io.LimitReader`.
- **Secret Leakage on Disk:** Redaction executes **before** exchange serialization and Merkle hashing, so plaintext secrets never touch `.tape` files when `redact != off`.
- **Tampered CI Artifacts:** Any unauthorized modification of a `.tape` file invalidates its Merkle chain and fails `refract audit` with exact sequence diagnostics.
- **Unbounded Shadow Queue Growth:** Backpressure drops excess candidate mirror jobs rather than exhausting heap or degrading primary latency.

### Non-Goals
- `refract` is **not** a production L7 ingress/API gateway (use Envoy/NGINX/Caddy for TLS termination and WAF duties).
- `refract` is **not** a general packet sniffer (pcap/eBPF); it operates cleanly at the HTTP/1.1 & HTTP/2 reverse-proxy boundary.
- `refract` does **not** synthesize full stateful database servers; its `sequential` matcher provides deterministic FIFO HTTP state progression per endpoint.
