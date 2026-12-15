# ADR 0002: Merkle-Chained NDJSON Tape Format (`refract/v1`)

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

Recorded HTTP traffic tapes must support:
1. Streaming, crash-resilient append during live reverse-proxy capture.
2. Human-readable diffs and line-oriented inspection (`git diff`, `grep`, `jq`).
3. Cryptographic proof that no exchange was silently altered, deleted, or reordered between staging capture and CI verification.

## Decision

Adopt newline-delimited JSON (**NDJSON**) with a single `header` record on line 1 and sequential `exchange` records on subsequent lines. Each exchange embeds `prev_hash` and `entry_hash = SHA256(prev_hash + ":" + CanonicalJSON(exchange_without_hashes))` anchored at a 64-zero `genesis_hash`.

## Consequences

- **Positive:** $O(1)$ append cost, $O(N)$ streaming verification, Git-friendly line diffs, and immediate pinpointing of tampered or deleted sequence numbers via `refract audit`.
- **Trade-off:** In-place mutation of an earlier line invalidates all subsequent hashes by design; rewriting/re-signing requires explicit re-serialization.
