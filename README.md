# `refract` — Deterministic HTTP Traffic Time-Travel, Shadow Diff & OpenAPI 3.1 Toolkit

**`refract`** is a zero-dependency, single-binary Go 1.26 developer infrastructure toolkit that turns live HTTP traffic into **cryptographically verifiable, DLP-redacted `.tape` artifacts**—powering offline semantic replay, deterministic seeded chaos engineering, dark-launch differential shadowing, CI contract gating, and zero-spec OpenAPI 3.1 synthesis.

---

## Core Capabilities

- **Tamper-Evident Merkle Tapes (`refract record`, `refract audit`):** Streams every HTTP exchange to NDJSON (`refract/v1`) chained via SHA-256 Merkle hashes (`entry_hash = SHA256(prev_hash || ":" || CanonicalJSON(exchange))`). Any mutation, deletion, or reordering is pinpointed down to the exact sequence number.
- **Format-Preserving DLP Redaction:** Scrubs AWS keys, GitHub PATs, Stripe keys, JWTs, PEM private keys, Bearer/Basic credentials, Luhn-validated payment cards, and high-entropy secrets **before** writing to disk—replacing them with deterministic keyed HMAC-SHA256 tokens (`refract_tok_<cat>_<hex>`) so multi-step stateful correlation survives without exposing secrets.
- **Zero-Spec OpenAPI 3.1 Synthesis (`refract infer`):** Clusters raw paths (`/v1/users/550e...`, `/v1/orders/42`) via a segment-classifying trie and infers JSON Schemas using a type lattice (`integer ⊔ number = number`, `T ⊔ null = [T, "null"]`), emitting deterministic YAML or JSON.
- **Semantic Contract & Latency Diff (`refract diff`, `refract verify`):** Classifies `ENDPOINT_REMOVED`, `STATUS_REGRESSION`, `FIELD_REMOVED`, `TYPE_CHANGED`, `NULLABILITY_WIDENED`, and p95 latency regressions. Outputs **Terminal**, **JSON**, **Markdown**, **JUnit XML**, and **SARIF 2.1.0**.
- **Offline Semantic Replay & Seeded Chaos (`refract replay`):** Matches requests by exact canonical digest or structural path+Jaccard similarity, and injects reproducible latency spikes, HTTP faults, and payload truncation via a 64-bit seeded PCG generator (`--chaos-seed`).
- **Non-Blocking Dark-Launch Shadowing (`refract shadow`):** Serves `primary` traffic synchronously while mirroring bounded copies asynchronously to `candidate` across a worker pool, surfacing live divergences at `/_refract/metrics` and `/_refract/divergences`.
- **Embedded Web Inspector (`refract inspect`):** Zero-runtime dark-mode UI (`//go:embed`) with traffic waterfall, payload drawer, synthesized OpenAPI 3.1 viewer, semantic diff view, and live Merkle chain verifier.

---

## 30-Second Quickstart

Build or run directly with Go 1.26+:

```bash
git clone https://github.com/nosleepman1/refract.git
cd refract
go run ./cmd/refract demo
```

`refract demo` spins up ephemeral local `v1` and `v2` servers, captures redacted Merkle tapes, audits both chains, synthesizes `openapi.yaml` and `openapi.json`, runs differential analysis, and verifies bit-identical seeded chaos replay—writing artifacts to `.refract-demo/`.

---

## Architecture Overview

```mermaid
flowchart LR
    A["Live HTTP Traffic"] --> B["refract record (DLP + Merkle)"]
    B --> C[("session.tape (refract/v1 NDJSON)")]
    C --> D["refract audit (SHA-256 Chain)"]
    C --> E["refract infer (OpenAPI 3.1 YAML/JSON)"]
    C --> F["refract diff / verify (SARIF / JUnit / MD)"]
    C --> G["refract replay (--chaos-seed PCG)"]
    C --> H["refract inspect (Embedded Web UI)"]
```

---

## Command Matrix

| Command | Purpose | Key Flags |
|---|---|---|
| `demo` | Run zero-setup v1/v2 showcase | `--out`, `--json` |
| `record` | Proxy & record DLP-redacted Merkle tape | `--upstream`, `--out`, `--redact`, `--pii` |
| `replay` | Serve tape offline + deterministic chaos | `--mode`, `--chaos-profile`, `--chaos-seed` |
| `shadow` | Dark-launch mirror with live diffing | `--primary`, `--candidate`, `--workers` |
| `diff` | Compare baseline vs candidate tapes | `--format`, `--fail-on`, `--ignore-path` |
| `infer` | Synthesize OpenAPI 3.1 from traffic | `--format yaml\|json`, `--out` |
| `verify` | Replay tape concurrently vs live target | `--target`, `--concurrency`, `--header` |
| `audit` | Verify Merkle chain & body SHA-256 digests | `--json` |
| `inspect` | Open interactive Web Inspector UI | `--diff`, `--listen` |
| `version` | Print build & runtime metadata | `--json` |

---

## Documentation Index

- [Deep Analysis & Selection Rationale](docs/ANALYSIS.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [CLI Reference](docs/CLI_REFERENCE.md)
- [`refract/v1` Tape Specification](docs/TAPE_SPEC.md)
- [Security & DLP Model](docs/SECURITY.md)
- [Architecture Decision Records](docs/adr/)
- [Examples & CI Recipes](examples/README.md)

## License

MIT — see [LICENSE](LICENSE).
