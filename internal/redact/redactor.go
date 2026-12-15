// Package redact implements multi-layer secret and PII detection with
// deterministic HMAC-SHA256 format-preserving tokenization and masking.
package redact

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"github.com/nosleepman1/refract/internal/canonical"
	"github.com/nosleepman1/refract/internal/tape"
)

const (
	// ModeTokenize replaces secrets with deterministic keyed HMAC tokens.
	ModeTokenize = "tokenize"
	// ModeMask replaces secrets with static "[REDACTED:<cat>]" markers.
	ModeMask = "mask"
	// ModeOff disables redaction.
	ModeOff = "off"
)

// Config controls secret and PII scrubbing behavior.
type Config struct {
	Mode             string   `json:"mode"`
	Salt             []byte   `json:"-"`
	RedactPII        bool     `json:"redact_pii"`
	ExtraHeaders     []string `json:"extra_headers,omitempty"`
	ExtraKeys        []string `json:"extra_keys,omitempty"`
	EntropyThreshold float64  `json:"entropy_threshold,omitempty"`
}

// Redactor scrubs sensitive headers, query parameters, JSON payloads, and
// unstructured text while preserving referential integrity via HMAC tokens.
type Redactor struct {
	cfg          Config
	extraHeaders map[string]struct{}
	extraKeys    map[string]struct{}
}

// New constructs a Redactor. When cfg.Salt is empty in tokenize mode, a
// cryptographically random 32-byte ephemeral salt is generated.
func New(cfg Config) (*Redactor, error) {
	if cfg.Mode == "" {
		cfg.Mode = ModeTokenize
	}
	if cfg.EntropyThreshold <= 0 {
		cfg.EntropyThreshold = 4.2
	}
	salt := append([]byte(nil), cfg.Salt...)
	if len(salt) == 0 && cfg.Mode == ModeTokenize {
		salt = make([]byte, 32)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
	}
	cfg.Salt = salt

	eh := make(map[string]struct{}, len(cfg.ExtraHeaders))
	for _, h := range cfg.ExtraHeaders {
		if t := strings.ToLower(strings.TrimSpace(h)); t != "" {
			eh[t] = struct{}{}
		}
	}
	ek := make(map[string]struct{}, len(cfg.ExtraKeys))
	for _, k := range cfg.ExtraKeys {
		if t := strings.ToLower(strings.TrimSpace(k)); t != "" {
			ek[t] = struct{}{}
		}
	}

	return &Redactor{
		cfg:          cfg,
		extraHeaders: eh,
		extraKeys:    ek,
	}, nil
}

// Mode returns the active redaction mode ("tokenize", "mask", or "off").
func (r *Redactor) Mode() string {
	return r.cfg.Mode
}

// SaltFingerprint returns a non-secret 16-hex digest identifying the redaction
// salt used for a session without exposing the salt itself.
func (r *Redactor) SaltFingerprint() string {
	if len(r.cfg.Salt) == 0 {
		return ""
	}
	sum := sha256.Sum256(r.cfg.Salt)
	return hex.EncodeToString(sum[:8])
}

// Tokenize converts a sensitive value into either a deterministic keyed HMAC
// token or a static mask marker depending on the configured mode.
func (r *Redactor) Tokenize(category, value string) string {
	if r.cfg.Mode == ModeOff {
		return value
	}
	if r.cfg.Mode == ModeMask {
		return "[REDACTED:" + category + "]"
	}
	mac := hmac.New(sha256.New, r.cfg.Salt)
	mac.Write([]byte(category))
	mac.Write([]byte{':'})
	mac.Write([]byte(value))
	sum := mac.Sum(nil)
	return "refract_tok_" + category + "_" + hex.EncodeToString(sum[:6])
}

// RedactHeaders returns a new header map with sensitive header values replaced.
func (r *Redactor) RedactHeaders(h map[string][]string) (map[string][]string, int) {
	if len(h) == 0 || r.cfg.Mode == ModeOff {
		return copyHeaders(h), 0
	}
	out := make(map[string][]string, len(h))
	count := 0
	for k, vals := range h {
		lower := strings.ToLower(k)
		_, isDefault := defaultSensitiveHeaders[lower]
		_, isExtra := r.extraHeaders[lower]
		newVals := make([]string, len(vals))
		for i, v := range vals {
			if isDefault || isExtra {
				newVals[i] = r.Tokenize("hdr", v)
				count++
			} else {
				scrubbed, n := r.scrubString(v)
				newVals[i] = scrubbed
				count += n
			}
		}
		out[k] = newVals
	}
	return out, count
}

// RedactQuery scrubs sensitive query parameter keys and pattern-matched values.
func (r *Redactor) RedactQuery(rawQuery string) (string, int) {
	if rawQuery == "" || r.cfg.Mode == ModeOff {
		return rawQuery, 0
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return r.scrubString(rawQuery)
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	count := 0
	clean := make(url.Values, len(values))
	for _, k := range keys {
		vals := values[k]
		outVals := make([]string, len(vals))
		sensitive := isSensitiveKey(k, r.extraKeys)
		for i, v := range vals {
			if sensitive {
				outVals[i] = r.Tokenize("query", v)
				count++
			} else {
				scrubbed, n := r.scrubString(v)
				outVals[i] = scrubbed
				count += n
			}
		}
		clean[k] = outVals
	}
	return clean.Encode(), count
}

// RedactBody scrubs secrets/PII from JSON or unstructured text payloads and
// returns a newly allocated slice.
func (r *Redactor) RedactBody(body []byte, contentType string) ([]byte, int) {
	if len(body) == 0 || r.cfg.Mode == ModeOff {
		return append([]byte(nil), body...), 0
	}
	if strings.Contains(strings.ToLower(contentType), "json") || looksLikeJSON(body) {
		if parsed, err := canonical.Parse(body); err == nil {
			redactedVal, count := r.redactJSONValue("", parsed)
			if count == 0 {
				return append([]byte(nil), body...), 0
			}
			encoded, err := json.Marshal(redactedVal)
			if err == nil {
				return encoded, count
			}
		}
	}
	scrubbed, count := r.scrubString(string(body))
	return []byte(scrubbed), count
}

// RedactExchange returns a new immutable copy of ex with request/response
// headers, query string, and bodies redacted and body digests updated.
func (r *Redactor) RedactExchange(ex tape.Exchange) (tape.Exchange, int) {
	out := ex
	if r.cfg.Mode == ModeOff {
		out.Request.Headers = copyHeaders(ex.Request.Headers)
		out.Response.Headers = copyHeaders(ex.Response.Headers)
		return out, 0
	}

	total := 0
	var n int

	out.Request.Headers, n = r.RedactHeaders(ex.Request.Headers)
	total += n

	out.Request.RawQuery, n = r.RedactQuery(ex.Request.RawQuery)
	total += n

	if reqBytes, err := tape.DecodeBody(ex.Request.Body, ex.Request.BodyEncoding); err == nil && len(reqBytes) > 0 {
		if ex.Request.BodyEncoding != tape.EncodingBase64 {
			ct := tape.FirstHeader(ex.Request.Headers, "Content-Type")
			cleanReq, rn := r.RedactBody(reqBytes, ct)
			total += rn
			if rn > 0 {
				bodyStr, enc, sum := tape.EncodeBody(cleanReq)
				out.Request.Body = bodyStr
				out.Request.BodyEncoding = enc
				out.Request.BodyBytes = len(cleanReq)
				out.Request.BodySHA256 = sum
			}
		}
	}

	out.Response.Headers, n = r.RedactHeaders(ex.Response.Headers)
	total += n

	if respBytes, err := tape.DecodeBody(ex.Response.Body, ex.Response.BodyEncoding); err == nil && len(respBytes) > 0 {
		if ex.Response.BodyEncoding != tape.EncodingBase64 {
			ct := tape.FirstHeader(ex.Response.Headers, "Content-Type")
			cleanResp, rn := r.RedactBody(respBytes, ct)
			total += rn
			if rn > 0 {
				bodyStr, enc, sum := tape.EncodeBody(cleanResp)
				out.Response.Body = bodyStr
				out.Response.BodyEncoding = enc
				out.Response.BodyBytes = len(cleanResp)
				out.Response.BodySHA256 = sum
			}
		}
	}

	out.Meta.RedactionsApplied += total
	return out, total
}

func (r *Redactor) redactJSONValue(key string, v any) (any, int) {
	switch node := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(node))
		count := 0
		for k, val := range node {
			cleanChild, n := r.redactJSONValue(k, val)
			out[k] = cleanChild
			count += n
		}
		return out, count
	case []any:
		out := make([]any, len(node))
		count := 0
		for i, item := range node {
			cleanItem, n := r.redactJSONValue(key, item)
			out[i] = cleanItem
			count += n
		}
		return out, count
	case string:
		if strings.HasPrefix(node, "refract_tok_") {
			return node, 0
		}
		if isSensitiveKey(key, r.extraKeys) && node != "" {
			return r.Tokenize("key", node), 1
		}
		scrubbed, n := r.scrubString(node)
		if n > 0 {
			return scrubbed, n
		}
		if IsHighEntropySecret(node, r.cfg.EntropyThreshold) && !looksLikeURLOrPath(node) {
			return r.Tokenize("entropy", node), 1
		}
		return node, 0
	default:
		return v, 0
	}
}

func (r *Redactor) scrubString(s string) (string, int) {
	if s == "" {
		return s, 0
	}
	count := 0
	out := s

	rules := secretRules
	if r.cfg.RedactPII {
		rules = append(append([]patternRule(nil), secretRules...), emailRule)
	}

	for _, rule := range rules {
		out = rule.Regex.ReplaceAllStringFunc(out, func(match string) string {
			if strings.HasPrefix(match, "refract_tok_") {
				return match
			}
			if rule.Validate != nil && !rule.Validate(match) {
				return match
			}
			count++
			return r.Tokenize(rule.Category, match)
		})
	}
	return out, count
}

func looksLikeJSON(b []byte) bool {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[':
			return true
		default:
			return false
		}
	}
	return false
}

func looksLikeURLOrPath(s string) bool {
	return strings.HasPrefix(s, "http://") ||
		strings.HasPrefix(s, "https://") ||
		strings.HasPrefix(s, "/")
}

func copyHeaders(h map[string][]string) map[string][]string {
	if h == nil {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}
