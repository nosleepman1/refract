# ADR 0003: Deterministic HMAC-SHA256 Format-Preserving Redaction

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

Capturing real HTTP traffic often encounters Bearer tokens, API keys, JWTs, credit card numbers, and private keys. Naive static masking (`"[REDACTED]"`) prevents leakage but destroys referential correlation across multi-step flows (e.g., an auth token created in step 1 and sent in step 2 becomes indistinguishable from a revoked token).

## Decision

Implement a multi-layer DLP engine (`internal/redact`) combining header/key denylists, regex pattern matchers, Luhn checksum validation for PANs, and Shannon entropy gating ($H \ge 4.2$ bits/char). By default (`mode = "tokenize"`), detected values are replaced deterministically via `refract_tok_<category>_<12-hex-of-HMAC-SHA256(salt, category:value)>`. Only the 16-hex `salt_fingerprint` is recorded in the tape header—never the raw salt.

## Consequences

- **Positive:** Zero plaintext secrets written to disk; identical secrets map to identical opaque tokens within a tape (preserving stateful replay correlation); non-reversible without the ephemeral or configured secret salt.
- **Trade-off:** Live targets replayed with tokenized credentials require an `--header Authorization:...` override during `refract verify` if real authentication is enforced upstream.
