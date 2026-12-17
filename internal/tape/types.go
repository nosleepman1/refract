// Package tape defines the refract/v1 Merkle-chained NDJSON traffic tape
// format, streaming I/O, and cryptographic integrity auditing.
package tape

import (
	"encoding/base64"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nosleepman1/refract/internal/canonical"
)

const (
	// FormatVersion identifies the wire version of refract tape files.
	FormatVersion = "refract/v1"
	// GenesisHash anchors the first exchange in every tape's Merkle chain.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
	// EncodingUTF8 marks plain UTF-8 text bodies.
	EncodingUTF8 = "utf8"
	// EncodingBase64 marks binary or non-UTF-8 bodies stored as base64.
	EncodingBase64 = "base64"
)

// Envelope wraps a Header, Exchange, or Signature line in an NDJSON tape file.
type Envelope struct {
	Kind      string           `json:"kind"`
	Header    *Header          `json:"header,omitempty"`
	Exchange  *Exchange        `json:"exchange,omitempty"`
	Signature *SignatureRecord `json:"signature,omitempty"`
}

// SignatureRecord stores an Ed25519 cryptographic attestation over the tape's
// Merkle tip hash and exchange count.
type SignatureRecord struct {
	Algorithm       string    `json:"algorithm"`
	KeyID           string    `json:"key_id"`
	TipHash         string    `json:"tip_hash"`
	TotalExchanges  int       `json:"total_exchanges"`
	SignedAt        time.Time `json:"signed_at"`
	SignatureBase64 string    `json:"signature_base64"`
}

// Header stores metadata about how and when a tape was recorded.
type Header struct {
	Version         string            `json:"version"`
	CreatedAt       time.Time         `json:"created_at"`
	Generator       string            `json:"generator"`
	RedactionMode   string            `json:"redaction_mode"`
	SaltFingerprint string            `json:"salt_fingerprint,omitempty"`
	Upstream        string            `json:"upstream,omitempty"`
	GenesisHash     string            `json:"genesis_hash"`
	Metadata        map[string]string `json:"metadata,omitempty"`
}

// Exchange represents a single recorded HTTP request/response pair chained into
// the tape's Merkle history.
type Exchange struct {
	Seq        int            `json:"seq"`
	ID         string         `json:"id"`
	Timestamp  time.Time      `json:"timestamp"`
	DurationMs float64        `json:"duration_ms"`
	Request    RequestRecord  `json:"request"`
	Response   ResponseRecord `json:"response"`
	Meta       ExchangeMeta   `json:"meta,omitempty"`
	PrevHash   string         `json:"prev_hash"`
	EntryHash  string         `json:"entry_hash"`
}

// RequestRecord captures the inbound HTTP request.
type RequestRecord struct {
	Method       string              `json:"method"`
	Path         string              `json:"path"`
	RawQuery     string              `json:"raw_query,omitempty"`
	Headers      map[string][]string `json:"headers,omitempty"`
	Body         string              `json:"body,omitempty"`
	BodyEncoding string              `json:"body_encoding,omitempty"`
	BodyBytes    int                 `json:"body_bytes"`
	BodySHA256   string              `json:"body_sha256"`
}

// ResponseRecord captures the upstream HTTP response.
type ResponseRecord struct {
	Status       int                 `json:"status"`
	Headers      map[string][]string `json:"headers,omitempty"`
	Body         string              `json:"body,omitempty"`
	BodyEncoding string              `json:"body_encoding,omitempty"`
	BodyBytes    int                 `json:"body_bytes"`
	BodySHA256   string              `json:"body_sha256"`
	StreamChunks []StreamChunk       `json:"stream_chunks,omitempty"`
}

// StreamChunk represents one Server-Sent Events (SSE) frame captured with its
// relative inter-chunk delay for timed streaming replay.
type StreamChunk struct {
	DeltaMs float64 `json:"delta_ms"`
	Event   string  `json:"event,omitempty"`
	ID      string  `json:"id,omitempty"`
	Data    string  `json:"data"`
}

// ExchangeMeta stores non-wire provenance and redaction telemetry.
type ExchangeMeta struct {
	RedactionsApplied int          `json:"redactions_applied,omitempty"`
	Truncated         bool         `json:"truncated,omitempty"`
	Chaos             *ChaosRecord `json:"chaos,omitempty"`
}

// ChaosRecord captures seeded fault injection applied during a session.
type ChaosRecord struct {
	Seed   uint64 `json:"seed"`
	Step   uint64 `json:"step"`
	Action string `json:"action"`
}

// Tape holds a complete parsed recording in memory.
type Tape struct {
	Header    Header
	Exchanges []Exchange
	Signature *SignatureRecord
}

// EncodeBody encodes raw body bytes as UTF-8 when valid, or base64 otherwise,
// returning the encoded string, encoding tag, and SHA-256 digest of the raw bytes.
func EncodeBody(b []byte) (body string, encoding string, sha256Hex string) {
	sha256Hex = canonical.HashBytes(b)
	if len(b) == 0 {
		return "", EncodingUTF8, sha256Hex
	}
	if utf8.Valid(b) {
		return string(b), EncodingUTF8, sha256Hex
	}
	return base64.StdEncoding.EncodeToString(b), EncodingBase64, sha256Hex
}

// DecodeBody decodes a stored request or response body back into raw bytes.
func DecodeBody(body, encoding string) ([]byte, error) {
	if body == "" {
		return nil, nil
	}
	if encoding == EncodingBase64 {
		return base64.StdEncoding.DecodeString(body)
	}
	return []byte(body), nil
}

// CloneHeaders returns a deep, deterministically ordered copy of http.Header.
func CloneHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string][]string, len(keys))
	for _, k := range keys {
		vals := make([]string, len(h[k]))
		copy(vals, h[k])
		out[k] = vals
	}
	return out
}

// FirstHeader performs a case-insensitive header lookup on a cloned header map.
func FirstHeader(headers map[string][]string, name string) string {
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}
