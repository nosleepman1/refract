// Package yamlfmt provides a zero-dependency, deterministic YAML 1.2 emitter
// with lexicographically sorted object keys and safe scalar quoting.
package yamlfmt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Marshal serializes v into deterministic, indented YAML 1.2.
func Marshal(v any) ([]byte, error) {
	generic, err := normalize(v)
	if err != nil {
		return nil, fmt.Errorf("yaml marshal: %w", err)
	}
	var buf bytes.Buffer
	writeValue(&buf, generic, 0)
	if buf.Len() == 0 || buf.Bytes()[buf.Len()-1] != '\n' {
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

func normalize(v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func writeValue(buf *bytes.Buffer, v any, indent int) {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null\n")
	case bool:
		if val {
			buf.WriteString("true\n")
		} else {
			buf.WriteString("false\n")
		}
	case json.Number:
		buf.WriteString(val.String())
		buf.WriteByte('\n')
	case string:
		writeString(buf, val, indent)
	case []any:
		if len(val) == 0 {
			buf.WriteString("[]\n")
			return
		}
		for i, item := range val {
			if i > 0 || indent > 0 {
				writeIndent(buf, indent)
			}
			switch child := item.(type) {
			case map[string]any:
				if len(child) == 0 {
					buf.WriteString("- {}\n")
					continue
				}
				buf.WriteString("- ")
				writeMapInlineFirst(buf, child, indent+2)
			case []any:
				if len(child) == 0 {
					buf.WriteString("- []\n")
					continue
				}
				buf.WriteString("-\n")
				writeValue(buf, child, indent+2)
			default:
				buf.WriteString("- ")
				writeValue(buf, child, indent+2)
			}
		}
	case map[string]any:
		if len(val) == 0 {
			buf.WriteString("{}\n")
			return
		}
		keys := sortedKeys(val)
		for i, k := range keys {
			if i > 0 || indent > 0 {
				writeIndent(buf, indent)
			}
			writeKey(buf, k)
			child := val[k]
			switch c := child.(type) {
			case map[string]any:
				if len(c) == 0 {
					buf.WriteString(": {}\n")
				} else {
					buf.WriteString(":\n")
					writeMap(buf, c, indent+2)
				}
			case []any:
				if len(c) == 0 {
					buf.WriteString(": []\n")
				} else {
					buf.WriteString(":\n")
					writeValue(buf, c, indent+2)
				}
			default:
				buf.WriteString(": ")
				writeValue(buf, child, indent+2)
			}
		}
	default:
		writeString(buf, fmt.Sprint(val), indent)
	}
}

func writeMap(buf *bytes.Buffer, m map[string]any, indent int) {
	keys := sortedKeys(m)
	for _, k := range keys {
		writeIndent(buf, indent)
		writeKey(buf, k)
		child := m[k]
		switch c := child.(type) {
		case map[string]any:
			if len(c) == 0 {
				buf.WriteString(": {}\n")
			} else {
				buf.WriteString(":\n")
				writeMap(buf, c, indent+2)
			}
		case []any:
			if len(c) == 0 {
				buf.WriteString(": []\n")
			} else {
				buf.WriteString(":\n")
				writeValue(buf, c, indent+2)
			}
		default:
			buf.WriteString(": ")
			writeValue(buf, child, indent+2)
		}
	}
}

func writeMapInlineFirst(buf *bytes.Buffer, m map[string]any, indent int) {
	keys := sortedKeys(m)
	for i, k := range keys {
		if i > 0 {
			writeIndent(buf, indent)
		}
		writeKey(buf, k)
		child := m[k]
		switch c := child.(type) {
		case map[string]any:
			if len(c) == 0 {
				buf.WriteString(": {}\n")
			} else {
				buf.WriteString(":\n")
				writeMap(buf, c, indent+2)
			}
		case []any:
			if len(c) == 0 {
				buf.WriteString(": []\n")
			} else {
				buf.WriteString(":\n")
				writeValue(buf, c, indent+2)
			}
		default:
			buf.WriteString(": ")
			writeValue(buf, child, indent+2)
		}
	}
}

func writeIndent(buf *bytes.Buffer, indent int) {
	for i := 0; i < indent; i++ {
		buf.WriteByte(' ')
	}
}

func writeKey(buf *bytes.Buffer, k string) {
	if needsQuoting(k) {
		b, _ := json.Marshal(k)
		buf.Write(b)
		return
	}
	buf.WriteString(k)
}

func writeString(buf *bytes.Buffer, s string, indent int) {
	if strings.Contains(s, "\n") && !strings.ContainsRune(s, '\r') {
		buf.WriteString("|\n")
		lines := strings.Split(s, "\n")
		for _, line := range lines {
			writeIndent(buf, indent)
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
		return
	}
	if needsQuoting(s) {
		b, _ := json.Marshal(s)
		buf.Write(b)
		buf.WriteByte('\n')
		return
	}
	buf.WriteString(s)
	buf.WriteByte('\n')
}

func needsQuoting(s string) bool {
	if s == "" {
		return true
	}
	switch strings.ToLower(s) {
	case "true", "false", "null", "~", "yes", "no", "on", "off":
		return true
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return true
	}
	if strings.TrimSpace(s) != s {
		return true
	}
	first := s[0]
	if strings.ContainsRune("-?:,[]{}#&*!|>'\"%@`", rune(first)) {
		return true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == ':' || c == '#' || c == '"' || c == '\\' || c == '{' || c == '}' {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
