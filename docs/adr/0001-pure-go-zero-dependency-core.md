# ADR 0001: Pure Go Standard Library Zero-Dependency Core

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

Developer infrastructure CLIs frequently accumulate hundreds of transitive packages (CLI parsers, YAML serializers, HTTP routers, diff engines, UI frameworks), inflating build times, introducing supply-chain CVEs, and complicating air-gapped CI usage.

## Decision

`refract` will be built exclusively on **Go 1.26's standard library** (`net/http`, `net/http/httputil`, `crypto/sha256`, `crypto/hmac`, `encoding/json`, `encoding/xml`, `math/rand/v2`, `embed`) with **zero external `require` entries** in `go.mod`.

## Consequences

- **Positive:** Zero transitive CVEs, instant `go test` and `go build`, clean static binary cross-compilation (`linux`, `darwin`, `windows`), and complete ownership of critical algorithms (YAML emission, JSON canonicalization, trie clustering, schema lattice, SARIF/JUnit output).
- **Trade-off:** Custom implementation required for deterministic YAML formatting (`internal/yamlfmt`) and CLI subcommand routing (`internal/cli`), both kept concise, modular, and heavily unit-tested.
