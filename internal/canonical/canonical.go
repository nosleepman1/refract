// Package canonical provides deterministic RFC 8785-inspired JSON
// canonicalization, JSONPath-subset volatile field pruning, query normalization,
// and SHA-256 hashing.
package canonical

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Marshal serializes an arbitrary Go value into compact, deterministic JSON
// with lexicographically sorted object keys and no trailing newline.
func Marshal(v any) ([]byte, error) {
	normalized, err := toGeneric(v)
	if err != nil {
		return nil, fmt.Errorf("canonical marshal: %w", err)
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, normalized); err != nil {
		return nil, fmt.Errorf("canonical write: %w", err)
	}
	return buf.Bytes(), nil
}

// Parse decodes raw JSON while preserving exact numeric representations via
// json.Number.
func Parse(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("parse json: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return nil, fmt.Errorf("parse json: unexpected trailing token")
	}
	return v, nil
}

// NormalizeJSON parses raw JSON, prunes any fields matching ignorePaths
// (supporting "$.a.b", "$.items[*].id", and "$..field"), and returns
// deterministic canonical JSON bytes.
func NormalizeJSON(raw []byte, ignorePaths []string) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("normalize json: empty input")
	}
	v, err := Parse(trimmed)
	if err != nil {
		return nil, err
	}
	pruned := PruneValue(v, ignorePaths)
	return Marshal(pruned)
}

// HashBytes returns the lowercase hexadecimal SHA-256 digest of data.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HashJSON normalizes raw JSON with ignorePaths and returns its SHA-256 digest.
func HashJSON(raw []byte, ignorePaths []string) (string, error) {
	norm, err := NormalizeJSON(raw, ignorePaths)
	if err != nil {
		return "", err
	}
	return HashBytes(norm), nil
}

// NormalizeQuery parses a raw URL query string, drops ignored parameter names,
// sorts keys and values deterministically, and returns an encoded query string.
func NormalizeQuery(rawQuery string, ignoreParams []string) string {
	if rawQuery == "" {
		return ""
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return rawQuery
	}
	ignored := make(map[string]struct{}, len(ignoreParams))
	for _, p := range ignoreParams {
		ignored[strings.TrimSpace(p)] = struct{}{}
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		if _, skip := ignored[k]; skip {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var sb strings.Builder
	first := true
	for _, k := range keys {
		vals := append([]string(nil), values[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			if !first {
				sb.WriteByte('&')
			}
			first = false
			sb.WriteString(url.QueryEscape(k))
			sb.WriteByte('=')
			sb.WriteString(url.QueryEscape(v))
		}
	}
	return sb.String()
}

// PruneValue returns a deep copy of v with all fields matching ignorePaths removed.
func PruneValue(v any, ignorePaths []string) any {
	parsed := make([]parsedPath, 0, len(ignorePaths))
	for _, p := range ignorePaths {
		if pp, ok := parsePath(p); ok {
			parsed = append(parsed, pp)
		}
	}
	return pruneNode(v, "$", parsed)
}

type parsedPath struct {
	recursiveKey string
	segments     []string
}

func parsePath(raw string) (parsedPath, bool) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return parsedPath{}, false
	}
	if strings.HasPrefix(p, "$..") {
		key := strings.TrimPrefix(p, "$..")
		if key != "" && !strings.ContainsAny(key, ".[]") {
			return parsedPath{recursiveKey: key}, true
		}
	}
	p = strings.TrimPrefix(p, "$")
	p = strings.TrimPrefix(p, ".")
	if p == "" {
		return parsedPath{}, false
	}
	// Normalize "items[*].id" -> "items.[*].id" for clean dot splitting.
	p = strings.ReplaceAll(p, "[*]", ".[*]")
	rawSegs := strings.Split(p, ".")
	segs := make([]string, 0, len(rawSegs))
	for _, s := range rawSegs {
		if s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		return parsedPath{}, false
	}
	return parsedPath{segments: segs}, true
}

func pruneNode(v any, curPath string, paths []parsedPath) any {
	switch node := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(node))
		for k, val := range node {
			childPath := curPath + "." + k
			if shouldPrune(k, childPath, paths) {
				continue
			}
			out[k] = pruneNode(val, childPath, paths)
		}
		return out
	case []any:
		out := make([]any, len(node))
		for i, item := range node {
			out[i] = pruneNode(item, curPath+"[*]", paths)
		}
		return out
	default:
		return v
	}
}

func shouldPrune(key, fullPath string, paths []parsedPath) bool {
	rel := strings.TrimPrefix(fullPath, "$.")
	relParts := splitPath(rel)
	for _, pp := range paths {
		if pp.recursiveKey != "" && key == pp.recursiveKey {
			return true
		}
		if len(pp.segments) > 0 && segmentsMatch(pp.segments, relParts) {
			return true
		}
	}
	return false
}

func splitPath(rel string) []string {
	norm := strings.ReplaceAll(rel, "[*]", ".[*]")
	raw := strings.Split(norm, ".")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func segmentsMatch(pattern, target []string) bool {
	if len(pattern) != len(target) {
		return false
	}
	for i := range pattern {
		if pattern[i] == "*" || pattern[i] == "[*]" {
			continue
		}
		if pattern[i] != target[i] {
			return false
		}
	}
	return true
}

func toGeneric(v any) (any, error) {
	switch val := v.(type) {
	case nil, string, bool, float64, int, int64, json.Number:
		return val, nil
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			norm, err := toGeneric(item)
			if err != nil {
				return nil, err
			}
			out[k] = norm
		}
		return out, nil
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			norm, err := toGeneric(item)
			if err != nil {
				return nil, err
			}
			out[i] = norm
		}
		return out, nil
	default:
		raw, err := json.Marshal(val)
		if err != nil {
			return nil, err
		}
		return Parse(raw)
	}
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeJSONString(buf, val)
	case json.Number:
		buf.WriteString(val.String())
	case int:
		buf.WriteString(strconv.Itoa(val))
	case int64:
		buf.WriteString(strconv.FormatInt(val, 10))
	case float64:
		buf.WriteString(strconv.FormatFloat(val, 'g', -1, 64))
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	}
	return nil
}

func writeJSONString(buf *bytes.Buffer, s string) {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	// json.Encoder.Encode appends a trailing '\n'.
	b := bytes.TrimSuffix(tmp.Bytes(), []byte{'\n'})
	buf.Write(b)
}
