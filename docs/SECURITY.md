# Security Model & Guarantees

`refract` is designed for recording, sharing, and replaying HTTP traffic safely inside CI pipelines and engineering teams.

## 1. Defense-in-Depth DLP Redaction

Redaction executes **before** any exchange is serialized to disk or hashed into the Merkle chain (`internal/proxy/recorder.go` calls `Redactor.RedactExchange` prior to `Writer.Append`):

1. **Header Denylist:** `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, `X-Secret-Key`, `X-Csrf-Token`, plus user-configured `extra_headers`.
2. **JSON Key & Query Parameter Sensitivity:** Case-insensitive substring matching (`password`, `passwd`, `secret`, `token`, `api_key`, `apikey`, `private_key`, `client_secret`, `access_key`, `refresh_token`, `authorization`, `credential`) plus `extra_keys`.
3. **Pattern Signatures:** Compiled matchers for PEM private keys, AWS keys (`AKIA`/`ASIA`), GitHub PATs (`ghp_`, `github_pat_`), Stripe keys (`sk_live_`, `sk_test_`, `rk_...`), JWTs (`eyJ...`), Bearer/Basic credentials, and optional email PII.
4. **Luhn PAN Checksum Validation:** Candidate 13–19 digit sequences must pass Luhn mod-10 checksum verification before redaction, eliminating false positives on order IDs or timestamps.
5. **Shannon Entropy Gate:** Unrecognized string values of length $\ge 20$ with $\ge 2$ character classes and Shannon entropy $H \ge 4.2$ bits/char (excluding URLs and `/paths`) are automatically redacted.

## 2. Keyed HMAC-SHA256 Tokenization

In default `tokenize` mode:
- A 32-byte cryptographically random salt is generated per recording session via `crypto/rand`.
- Secrets are replaced with `refract_tok_<category>_<12-hex-HMAC-SHA256(salt, category:value)>`.
- Only `salt_fingerprint = SHA256(salt)[0:16 hex]` is persisted in the tape header; the salt itself is never written to disk.
- Referential correlation is preserved within a session without exposing plaintext secrets.

## 3. Bounded Memory & Backpressure

- **Proxy Recorder & Verify Runner:** Both request and response bodies are capped by `MaxBodyBytes` (default `4 MiB`) via `io.LimitReader` and bounded response buffers, preventing OOM from oversized payloads.
- **Shadow Mirroring:** Asynchronous mirroring uses a bounded channel (`QueueSize`, default `256`). If the candidate falls behind, excess mirror jobs are dropped cleanly (`Dropped` counter incremented) so primary traffic latency is never degraded.
- **NDJSON Scanner:** Tape parsing uses an explicit `16 MiB` max line limit (`maxTapeLineBytes`) rather than unbounded reads.

## 4. Ed25519 Cryptographic Tape Attestation

For CI/CD provenance and supply-chain verification, `refract keygen` and `refract sign` sign the verified Merkle tip (`"refract/v1:" + tip_hash + ":" + total_exchanges`) with an Ed25519 private key (`0600` file permissions). `refract audit --pubkey` refuses unsigned or tampered tapes.

## 5. Zero-Dependency Supply Chain

`refract` uses zero third-party Go modules (`go.mod` contains only `module` and `go 1.26`). Every cryptographic, HTTP, JSON, XML, and PRNG primitive comes directly from the Go standard library.
