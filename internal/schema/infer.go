package schema

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/nosleepman1/refract/internal/canonical"
)

// Node represents an inferred OpenAPI 3.1 / JSON Schema AST node constructed
// through lattice joins across observed payload samples.
type Node struct {
	Types      []string         `json:"types,omitempty"`
	Format     string           `json:"format,omitempty"`
	Properties map[string]*Node `json:"properties,omitempty"`
	Required   []string         `json:"required,omitempty"`
	Items      *Node            `json:"items,omitempty"`
	OneOf      []*Node          `json:"oneOf,omitempty"`
	Example    any              `json:"example,omitempty"`
	Minimum    *float64         `json:"minimum,omitempty"`
	Maximum    *float64         `json:"maximum,omitempty"`
	Samples    int              `json:"samples,omitempty"`
	KeyCounts  map[string]int   `json:"key_counts,omitempty"`
}

// InferJSON parses a JSON payload and returns its inferred schema Node.
func InferJSON(raw []byte) (*Node, error) {
	v, err := canonical.Parse(raw)
	if err != nil {
		return nil, err
	}
	return InferValue(v), nil
}

// InferValue constructs an initial schema Node from a decoded JSON value.
func InferValue(v any) *Node {
	switch val := v.(type) {
	case nil:
		return &Node{Types: []string{"null"}, Samples: 1}
	case bool:
		return &Node{Types: []string{"boolean"}, Example: val, Samples: 1}
	case string:
		return &Node{
			Types:   []string{"string"},
			Format:  DetectStringFormat(val),
			Example: val,
			Samples: 1,
		}
	case json.Number:
		s := val.String()
		if f, err := val.Float64(); err == nil {
			minV, maxV := f, f
			typ := "number"
			if !strings.ContainsAny(s, ".eE") {
				typ = "integer"
			}
			return &Node{
				Types:   []string{typ},
				Example: val,
				Minimum: &minV,
				Maximum: &maxV,
				Samples: 1,
			}
		}
		return &Node{Types: []string{"string"}, Example: s, Samples: 1}
	case float64:
		minV, maxV := val, val
		return &Node{Types: []string{"number"}, Example: val, Minimum: &minV, Maximum: &maxV, Samples: 1}
	case int:
		f := float64(val)
		minV, maxV := f, f
		return &Node{Types: []string{"integer"}, Example: val, Minimum: &minV, Maximum: &maxV, Samples: 1}
	case int64:
		f := float64(val)
		minV, maxV := f, f
		return &Node{Types: []string{"integer"}, Example: val, Minimum: &minV, Maximum: &maxV, Samples: 1}
	case []any:
		var items *Node
		for _, el := range val {
			items = Merge(items, InferValue(el))
		}
		return &Node{
			Types:   []string{"array"},
			Items:   items,
			Samples: 1,
		}
	case map[string]any:
		props := make(map[string]*Node, len(val))
		counts := make(map[string]int, len(val))
		req := make([]string, 0, len(val))
		for k, item := range val {
			props[k] = InferValue(item)
			counts[k] = 1
			req = append(req, k)
		}
		sort.Strings(req)
		return &Node{
			Types:      []string{"object"},
			Properties: props,
			Required:   req,
			Samples:    1,
			KeyCounts:  counts,
		}
	default:
		return &Node{Types: []string{"string"}, Samples: 1}
	}
}

// Merge computes the pure immutable lattice join (a ⊔ b) of two schema nodes.
func Merge(a, b *Node) *Node {
	if a == nil {
		return cloneNode(b)
	}
	if b == nil {
		return cloneNode(a)
	}

	if len(a.OneOf) > 0 || len(b.OneOf) > 0 {
		return mergeOneOf(a, b)
	}

	aNonNull := nonNullTypes(a.Types)
	bNonNull := nonNullTypes(b.Types)
	hasNull := hasNullType(a.Types) || hasNullType(b.Types)

	// Null joined with any single-kind node simply marks it nullable.
	if len(aNonNull) == 0 && len(bNonNull) > 0 {
		out := cloneNode(b)
		out.Types = withNullType(bNonNull)
		out.Samples = a.Samples + b.Samples
		return out
	}
	if len(bNonNull) == 0 && len(aNonNull) > 0 {
		out := cloneNode(a)
		out.Types = withNullType(aNonNull)
		out.Samples = a.Samples + b.Samples
		return out
	}
	if len(aNonNull) == 0 && len(bNonNull) == 0 {
		return &Node{Types: []string{"null"}, Samples: a.Samples + b.Samples}
	}

	if len(aNonNull) == 1 && len(bNonNull) == 1 {
		ta, tb := aNonNull[0], bNonNull[0]
		if ta == tb || (isNumericType(ta) && isNumericType(tb)) {
			return mergeCompatible(a, b, ta, tb, hasNull)
		}
	}

	return mergeOneOf(a, b)
}

func mergeCompatible(a, b *Node, ta, tb string, hasNull bool) *Node {
	joinedType := ta
	if isNumericType(ta) && isNumericType(tb) {
		if ta == "number" || tb == "number" {
			joinedType = "number"
		} else {
			joinedType = "integer"
		}
	}

	types := []string{joinedType}
	if hasNull {
		types = withNullType(types)
	}

	out := &Node{
		Types:   types,
		Samples: a.Samples + b.Samples,
		Example: a.Example,
	}
	if out.Example == nil {
		out.Example = b.Example
	}
	if a.Format != "" && a.Format == b.Format {
		out.Format = a.Format
	}
	out.Minimum, out.Maximum = mergeBounds(a, b)

	if joinedType == "array" {
		out.Items = Merge(a.Items, b.Items)
	}
	if joinedType == "object" {
		out.Properties = make(map[string]*Node)
		out.KeyCounts = make(map[string]int)
		for k, prop := range a.Properties {
			out.Properties[k] = cloneNode(prop)
			out.KeyCounts[k] = a.KeyCounts[k]
		}
		for k, prop := range b.Properties {
			out.KeyCounts[k] += b.KeyCounts[k]
			if existing, ok := out.Properties[k]; ok {
				out.Properties[k] = Merge(existing, prop)
			} else {
				out.Properties[k] = cloneNode(prop)
			}
		}
		out.Required = computeRequired(out.KeyCounts, out.Samples)
	}
	return out
}

func mergeOneOf(a, b *Node) *Node {
	candidates := make([]*Node, 0, len(a.OneOf)+len(b.OneOf)+2)
	if len(a.OneOf) > 0 {
		for _, n := range a.OneOf {
			candidates = append(candidates, cloneNode(n))
		}
	} else {
		candidates = append(candidates, cloneNode(a))
	}
	if len(b.OneOf) > 0 {
		for _, n := range b.OneOf {
			candidates = append(candidates, cloneNode(n))
		}
	} else {
		candidates = append(candidates, cloneNode(b))
	}

	// Coalesce compatible branches inside oneOf.
	var reduced []*Node
	for _, c := range candidates {
		merged := false
		for i, existing := range reduced {
			if canCoalesce(existing, c) {
				reduced[i] = Merge(existing, c)
				merged = true
				break
			}
		}
		if !merged {
			reduced = append(reduced, c)
		}
	}
	if len(reduced) == 1 {
		return reduced[0]
	}
	return &Node{
		OneOf:   reduced,
		Samples: a.Samples + b.Samples,
	}
}

func canCoalesce(a, b *Node) bool {
	if len(a.OneOf) > 0 || len(b.OneOf) > 0 {
		return false
	}
	an := nonNullTypes(a.Types)
	bn := nonNullTypes(b.Types)
	if len(an) == 0 || len(bn) == 0 {
		return true
	}
	if len(an) == 1 && len(bn) == 1 {
		return an[0] == bn[0] || (isNumericType(an[0]) && isNumericType(bn[0]))
	}
	return false
}

// ToJSONSchema converts an inferred Node into a standard OpenAPI 3.1 JSON Schema map.
func ToJSONSchema(n *Node) map[string]any {
	if n == nil {
		return map[string]any{}
	}
	if len(n.OneOf) > 0 {
		variants := make([]any, 0, len(n.OneOf))
		for _, v := range n.OneOf {
			variants = append(variants, ToJSONSchema(v))
		}
		return map[string]any{"oneOf": variants}
	}

	out := make(map[string]any)
	if len(n.Types) == 1 {
		out["type"] = n.Types[0]
	} else if len(n.Types) > 1 {
		out["type"] = append([]string(nil), n.Types...)
	}
	if n.Format != "" {
		out["format"] = n.Format
	}
	if n.Minimum != nil && n.Maximum != nil {
		out["minimum"] = *n.Minimum
		out["maximum"] = *n.Maximum
	}
	if n.Example != nil && !containsType(n.Types, "object") && !containsType(n.Types, "array") {
		out["example"] = n.Example
	}
	if n.Items != nil {
		out["items"] = ToJSONSchema(n.Items)
	}
	if len(n.Properties) > 0 {
		props := make(map[string]any, len(n.Properties))
		for k, prop := range n.Properties {
			props[k] = ToJSONSchema(prop)
		}
		out["properties"] = props
		if len(n.Required) > 0 {
			out["required"] = append([]string(nil), n.Required...)
		}
	}
	return out
}

func cloneNode(n *Node) *Node {
	if n == nil {
		return nil
	}
	cp := *n
	cp.Types = append([]string(nil), n.Types...)
	cp.Required = append([]string(nil), n.Required...)
	if n.Minimum != nil {
		v := *n.Minimum
		cp.Minimum = &v
	}
	if n.Maximum != nil {
		v := *n.Maximum
		cp.Maximum = &v
	}
	if n.Items != nil {
		cp.Items = cloneNode(n.Items)
	}
	if n.Properties != nil {
		cp.Properties = make(map[string]*Node, len(n.Properties))
		for k, v := range n.Properties {
			cp.Properties[k] = cloneNode(v)
		}
	}
	if n.KeyCounts != nil {
		cp.KeyCounts = make(map[string]int, len(n.KeyCounts))
		for k, v := range n.KeyCounts {
			cp.KeyCounts[k] = v
		}
	}
	if n.OneOf != nil {
		cp.OneOf = make([]*Node, len(n.OneOf))
		for i, v := range n.OneOf {
			cp.OneOf[i] = cloneNode(v)
		}
	}
	return &cp
}

func computeRequired(counts map[string]int, samples int) []string {
	var req []string
	for k, c := range counts {
		if c == samples {
			req = append(req, k)
		}
	}
	sort.Strings(req)
	return req
}

func mergeBounds(a, b *Node) (*float64, *float64) {
	if a.Minimum == nil && b.Minimum == nil {
		return nil, nil
	}
	var lo, hi float64
	switch {
	case a.Minimum != nil && b.Minimum != nil:
		lo = min(*a.Minimum, *b.Minimum)
		hi = max(*a.Maximum, *b.Maximum)
	case a.Minimum != nil:
		lo, hi = *a.Minimum, *a.Maximum
	default:
		lo, hi = *b.Minimum, *b.Maximum
	}
	return &lo, &hi
}

func isNumericType(t string) bool {
	return t == "integer" || t == "number"
}

func hasNullType(types []string) bool {
	return containsType(types, "null")
}

func containsType(types []string, target string) bool {
	for _, t := range types {
		if t == target {
			return true
		}
	}
	return false
}

func nonNullTypes(types []string) []string {
	var out []string
	for _, t := range types {
		if t != "null" {
			out = append(out, t)
		}
	}
	return out
}

func withNullType(nonNull []string) []string {
	out := append([]string(nil), nonNull...)
	out = append(out, "null")
	sort.Strings(out)
	return out
}
