# `refract` MCP Server (`refract mcp`)

`refract` includes a built-in **Model Context Protocol (MCP)** server speaking **JSON-RPC 2.0 over stdio** (`2024-11-05`), enabling AI coding agents (Claude Code, Cursor, Antigravity, Codex) to audit, diff, synthesize OpenAPI specs, enforce security/SLO policies, and generate contract tests directly from `.tape` files without spawning ad-hoc shell pipelines.

## Client Configuration

Add `refract` to your MCP client configuration:

```json
{
  "mcpServers": {
    "refract": {
      "command": "refract",
      "args": ["mcp"]
    }
  }
}
```

## Available Tools

| Tool | Required Args | Optional Args | Purpose |
|---|---|---|---|
| `refract_audit` | `tape_path` | `pubkey_path` | Verify Merkle SHA-256 chain, body digests, and optional Ed25519 signature |
| `refract_summary` | `tape_path` | — | Summarize metadata, audit status, latency stats, and clustered endpoints |
| `refract_diff` | `baseline_path`, `candidate_path` | `strict_values`, `ignore_paths` | Compare two tapes for breaking schema, status, and latency regressions |
| `refract_infer` | `tape_path` | `format` (`yaml`\|`json`), `title` | Synthesize an OpenAPI 3.1.0 specification from captured traffic |
| `refract_policy` | `tape_path` | `max_p95_ms`, `max_error_rate`, `require_hsts`, `require_csp` | Audit HTTP security headers (HSTS, CSP, nosniff, CORS, Set-Cookie) and SLO budgets |
| `refract_codegen` | `tape_path`, `lang` (`go`\|`ts`\|`curl`) | `base_url` | Generate Go, TypeScript (Vitest), or POSIX cURL contract tests |
| `refract_verify` | `tape_path`, `target_url` | `concurrency` | Replay a tape concurrently against a live target and return contract diffs |
| `refract_bench` | `tape_path`, `target_url` | `requests`, `vus` | Run concurrent load tests and return `p50`/`p95`/`p99`/`p99.9` latency histograms |
| `refract_export_har` | `tape_path`, `out_path` | — | Export a `.tape` file to a standard HAR 1.2 JSON archive |
