# `refract/v1` Tape Format Specification

A `.tape` file is a UTF-8 **newline-delimited JSON (NDJSON)** artifact containing one `header` record followed by zero or more cryptographically linked `exchange` records.

## 1. Line Grammar

Every non-empty line is a JSON object wrapped in an `Envelope`:

```json
{
  "kind": "header" | "exchange" | "signature",
  "header": { ... },
  "exchange": { ... },
  "signature": { ... }
}
```

### 1.1 Header Record (Line 1)

| Field | Type | Required | Description |
|---|---|---:|---|
| `version` | string | Yes | Must equal `"refract/v1"` |
| `created_at` | RFC3339 string | Yes | UTC timestamp of creation |
| `generator` | string | Yes | Producer binary/version identifier |
| `redaction_mode` | string | Yes | `"tokenize"`, `"mask"`, or `"off"` |
| `salt_fingerprint` | string | No | First 16 hex chars of `SHA256(salt)` (never raw salt) |
| `upstream` | string | No | Upstream base URL |
| `genesis_hash` | string | Yes | 64 lowercase hex zeros (`"0000...0000"`) |
| `metadata` | object | No | Arbitrary string-to-string tags |

### 1.2 Exchange Record (Lines $2 \dots N+1$)

| Field | Type | Description |
|---|---|---|
| `seq` | integer | Strictly monotonic 1-based sequence number ($1, 2, \dots, N$) |
| `id` | string | `"ex_" + entry_hash[0:12]` |
| `timestamp` | RFC3339 string | UTC capture timestamp |
| `duration_ms` | number | Round-trip upstream latency in milliseconds |
| `request` | object | `method`, `path`, `raw_query`, `headers`, `body`, `body_encoding`, `body_bytes`, `body_sha256` |
| `response` | object | `status`, `headers`, `body`, `body_encoding`, `body_bytes`, `body_sha256`, optional `stream_chunks` (`delta_ms`, `event`, `id`, `data`) |
| `meta` | object | `redactions_applied`, `truncated`, optional `chaos` (`seed`, `step`, `action`) |
| `prev_hash` | string | `entry_hash` of `seq - 1`, or `genesis_hash` for `seq == 1` |
| `entry_hash` | string | 64-char lowercase hex SHA-256 chain link |

### 1.3 Body Encoding & Digests

- Valid UTF-8 payloads are stored verbatim with `body_encoding = "utf8"`.
- Binary / non-UTF-8 payloads are Base64-encoded (`StdEncoding`) with `body_encoding = "base64"`.
- `body_sha256` is the lowercase hex SHA-256 digest of the **decoded** (post-redaction) raw bytes.

## 2. Canonicalization & Merkle Hash Formula

Let $E_i^*$ denote exchange $E_i$ with `prev_hash`, `entry_hash`, and `id` cleared to empty strings (`""`) and omitted via `omitempty`. Then:

$$H_i = \text{SHA256}\Big(\text{prev\_hash}_i \parallel \texttt{":"} \parallel \text{CanonicalJSON}(E_i^*)\Big)$$

Where `CanonicalJSON`:
1. Recursively sorts all JSON object keys lexicographically.
2. Preserves exact numeric tokens via `json.Number`.
3. Emits compact JSON with no insignificant whitespace and no HTML escaping.

## 3. Verification Algorithm (`refract audit`)

1. Confirm `header.version == "refract/v1"`.
2. Initialize `expectedPrev = header.genesis_hash` (default 64 zeros).
3. For each exchange at 0-based index $k$:
   - Assert `ex.Seq == k + 1`.
   - Assert `ex.PrevHash == expectedPrev`.
   - Decode request/response bodies and verify `SHA256(bytes) == body_sha256`.
   - Recompute $H = \text{ComputeEntryHash}(\text{ex.PrevHash}, \text{ex})$ and assert `ex.EntryHash == H`.
   - Set `expectedPrev = ex.EntryHash`.

### 3.1 Optional Ed25519 Signature Record

A signed tape appends a trailing `"kind": "signature"` envelope containing:
- `algorithm`: `"ed25519"`
- `key_id`: first 16 hex chars of `SHA256(PKIXPublicKey)`
- `tip_hash` & `total_exchanges`: Merkle tip and count attested
- `signed_at`: UTC RFC3339 timestamp
- `signature_base64`: Ed25519 signature over `"refract/v1:" + tip_hash + ":" + strconv.Itoa(total_exchanges)`

`refract audit --pubkey <pub.pem>` verifies both the full Merkle chain and the Ed25519 attestation.
