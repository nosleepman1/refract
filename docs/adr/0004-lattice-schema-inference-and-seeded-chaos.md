# ADR 0004: Lattice-Based Schema Inference & Seeded PCG Chaos Physics

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

Two core capabilities distinguish `refract` from passive recorders:
1. Synthesizing accurate OpenAPI 3.1 contracts directly from observed traffic without handwritten specs.
2. Injecting realistic network latency spikes, faults, and payload truncation during offline replay in a strictly reproducible manner.

## Decision

- **Schema Inference:** Combine a segment-classifying URL path trie (`internal/schema/pathcluster.go`) with an immutable JSON Schema type lattice (`integer ⊔ number = number`, `T ⊔ null = [T, "null"]`, intersection-based `required` tracking).
- **Chaos Engine:** Use Go's `math/rand/v2.PCG` seeded from `--chaos-seed` (`internal/chaos/engine.go`), protecting PRNG state behind a mutex with a monotonic step counter so identical seeds yield identical fault/latency trajectories.

## Consequences

- **Positive:** Zero-spec OpenAPI 3.1 generation handles optional fields, nullability, formats (`uuid`, `date-time`, `email`, `uri`, `ipv4`), and clustered path params; chaos failures caught in CI can be reproduced byte-for-byte locally with `--chaos-seed`.
- **Trade-off:** Under concurrent unordered replay requests, arrival order determines step assignment; deterministic CI playback uses sequential or single-client deterministic ordering.
