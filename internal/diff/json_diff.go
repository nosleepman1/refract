package diff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/nosleepman1/refract/internal/canonical"
)

// CompareJSON structurally compares two JSON payloads and returns classified
// findings with JSONPath locations.
func CompareJSON(endpoint string, baseRaw, candRaw []byte, opts Options) ([]Finding, error) {
	baseTrim := bytes.TrimSpace(baseRaw)
	candTrim := bytes.TrimSpace(candRaw)
	if len(baseTrim) == 0 && len(candTrim) == 0 {
		return nil, nil
	}
	if len(baseTrim) == 0 || len(candTrim) == 0 {
		return []Finding{{
			Severity:  SeverityBreaking,
			Kind:      KindTypeChanged,
			Endpoint:  endpoint,
			Path:      "$",
			Baseline:  presenceLabel(len(baseTrim) > 0),
			Candidate: presenceLabel(len(candTrim) > 0),
			Message:   "response body presence changed",
		}}, nil
	}

	baseVal, err := canonical.Parse(baseTrim)
	if err != nil {
		return nil, fmt.Errorf("parse baseline json: %w", err)
	}
	candVal, err := canonical.Parse(candTrim)
	if err != nil {
		return nil, fmt.Errorf("parse candidate json: %w", err)
	}

	baseVal = canonical.PruneValue(baseVal, opts.IgnorePaths)
	candVal = canonical.PruneValue(candVal, opts.IgnorePaths)

	var findings []Finding
	compareValues(endpoint, "$", baseVal, candVal, opts, &findings)
	return findings, nil
}

func compareValues(endpoint, path string, base, cand any, opts Options, out *[]Finding) {
	bt := jsonType(base)
	ct := jsonType(cand)

	if bt != ct {
		if bt == "integer" && ct == "number" {
			*out = append(*out, Finding{
				Severity:  SeverityWarning,
				Kind:      KindTypeChanged,
				Endpoint:  endpoint,
				Path:      path,
				Baseline:  bt,
				Candidate: ct,
				Message:   fmt.Sprintf("numeric type widened from %s to %s at %s", bt, ct, path),
			})
			return
		}
		if bt != "null" && ct == "null" {
			*out = append(*out, Finding{
				Severity:  SeverityBreaking,
				Kind:      KindNullabilityWiden,
				Endpoint:  endpoint,
				Path:      path,
				Baseline:  bt,
				Candidate: "null",
				Message:   fmt.Sprintf("field %s became null (was %s)", path, bt),
			})
			return
		}
		*out = append(*out, Finding{
			Severity:  SeverityBreaking,
			Kind:      KindTypeChanged,
			Endpoint:  endpoint,
			Path:      path,
			Baseline:  bt,
			Candidate: ct,
			Message:   fmt.Sprintf("type changed at %s: %s -> %s", path, bt, ct),
		})
		return
	}

	switch bv := base.(type) {
	case map[string]any:
		cv := cand.(map[string]any)
		compareObjects(endpoint, path, bv, cv, opts, out)
	case []any:
		cv := cand.([]any)
		limit := min(len(bv), len(cv))
		for i := 0; i < limit; i++ {
			compareValues(endpoint, fmt.Sprintf("%s[%d]", path, i), bv[i], cv[i], opts, out)
		}
	default:
		if opts.StrictValues && !valuesEqual(base, cand) {
			*out = append(*out, Finding{
				Severity:  SeverityWarning,
				Kind:      KindValueDrift,
				Endpoint:  endpoint,
				Path:      path,
				Baseline:  fmt.Sprint(base),
				Candidate: fmt.Sprint(cand),
				Message:   fmt.Sprintf("value drifted at %s: %v -> %v", path, base, cand),
			})
		}
	}
}

func compareObjects(endpoint, path string, base, cand map[string]any, opts Options, out *[]Finding) {
	keys := make([]string, 0, len(base)+len(cand))
	seen := make(map[string]struct{}, len(base)+len(cand))
	for k := range base {
		keys = append(keys, k)
		seen[k] = struct{}{}
	}
	for k := range cand {
		if _, ok := seen[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	for _, k := range keys {
		childPath := path + "." + k
		bVal, inBase := base[k]
		cVal, inCand := cand[k]
		switch {
		case inBase && !inCand:
			*out = append(*out, Finding{
				Severity:  SeverityBreaking,
				Kind:      KindFieldRemoved,
				Endpoint:  endpoint,
				Path:      childPath,
				Baseline:  jsonType(bVal),
				Candidate: "<missing>",
				Message:   fmt.Sprintf("breaking: field %s removed", childPath),
			})
		case !inBase && inCand:
			*out = append(*out, Finding{
				Severity:  SeverityInfo,
				Kind:      KindFieldAdded,
				Endpoint:  endpoint,
				Path:      childPath,
				Baseline:  "<missing>",
				Candidate: jsonType(cVal),
				Message:   fmt.Sprintf("additive field %s added (%s)", childPath, jsonType(cVal)),
			})
		default:
			compareValues(endpoint, childPath, bVal, cVal, opts, out)
		}
	}
}

func jsonType(v any) string {
	switch val := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case json.Number:
		if strings.ContainsAny(val.String(), ".eE") {
			return "number"
		}
		return "integer"
	case float64:
		return "number"
	case int, int64:
		return "integer"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}

func valuesEqual(a, b any) bool {
	if an, ok := a.(json.Number); ok {
		if bn, ok := b.(json.Number); ok {
			return an.String() == bn.String()
		}
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

func presenceLabel(present bool) string {
	if present {
		return "present"
	}
	return "empty"
}
