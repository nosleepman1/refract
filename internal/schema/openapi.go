package schema

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/nosleepman1/refract/internal/canonical"
	"github.com/nosleepman1/refract/internal/tape"
	"github.com/nosleepman1/refract/internal/yamlfmt"
)

// OpenAPIOptions customizes synthesized OpenAPI 3.1 specification metadata.
type OpenAPIOptions struct {
	Title        string
	Version      string
	Description  string
	ServerURL    string
	IncludeStats bool
}

type opGroup struct {
	template   string
	method     string
	exchanges  []tape.Exchange
	pathParams map[string]SegmentKind
}

// SynthesizeOpenAPI clusters paths and infers an OpenAPI 3.1.0 document from t.
func SynthesizeOpenAPI(t *tape.Tape, opts OpenAPIOptions) (map[string]any, error) {
	if t == nil {
		return nil, fmt.Errorf("synthesize openapi: nil tape")
	}
	if opts.Title == "" {
		opts.Title = "Refract Synthesized API"
	}
	if opts.Version == "" {
		opts.Version = "1.0.0"
	}
	if opts.Description == "" {
		opts.Description = "Automatically synthesized from cryptographically verified HTTP traffic."
	}

	clusterer := NewPathClusterer(3)
	for _, ex := range t.Exchanges {
		clusterer.Add(ex.Request.Path)
	}

	groups := make(map[string]*opGroup)
	for _, ex := range t.Exchanges {
		tpl, pKinds := clusterer.Template(ex.Request.Path)
		method := strings.ToLower(ex.Request.Method)
		key := method + " " + tpl
		grp, ok := groups[key]
		if !ok {
			grp = &opGroup{
				template:   tpl,
				method:     method,
				pathParams: make(map[string]SegmentKind),
			}
			groups[key] = grp
		}
		grp.exchanges = append(grp.exchanges, ex)
		for pk, kind := range pKinds {
			if _, exists := grp.pathParams[pk]; !exists {
				grp.pathParams[pk] = kind
			}
		}
	}

	paths := make(map[string]any)
	groupKeys := make([]string, 0, len(groups))
	for k := range groups {
		groupKeys = append(groupKeys, k)
	}
	sort.Strings(groupKeys)

	for _, k := range groupKeys {
		grp := groups[k]
		pathObj, ok := paths[grp.template].(map[string]any)
		if !ok {
			pathObj = make(map[string]any)
			paths[grp.template] = pathObj
		}
		pathObj[grp.method] = buildOperation(grp, opts.IncludeStats)
	}

	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       opts.Title,
			"version":     opts.Version,
			"description": opts.Description,
		},
		"paths": paths,
	}
	serverURL := opts.ServerURL
	if serverURL == "" {
		serverURL = t.Header.Upstream
	}
	if serverURL != "" {
		doc["servers"] = []any{map[string]any{"url": serverURL}}
	}
	return doc, nil
}

func buildOperation(grp *opGroup, includeStats bool) map[string]any {
	op := map[string]any{
		"summary": fmt.Sprintf("%s %s", strings.ToUpper(grp.method), grp.template),
	}

	params := buildParameters(grp)
	if len(params) > 0 {
		op["parameters"] = params
	}

	if reqBody := buildRequestBody(grp.exchanges); reqBody != nil {
		op["requestBody"] = reqBody
	}

	op["responses"] = buildResponses(grp.exchanges)

	if includeStats {
		stats := tape.ComputeLatencyStats(grp.exchanges)
		op["x-refract-stats"] = map[string]any{
			"samples": stats.Count,
			"p50_ms":  round2(stats.P50Ms),
			"p95_ms":  round2(stats.P95Ms),
			"p99_ms":  round2(stats.P99Ms),
		}
	}
	return op
}

func buildParameters(grp *opGroup) []any {
	var params []any

	pathNames := make([]string, 0, len(grp.pathParams))
	for name := range grp.pathParams {
		pathNames = append(pathNames, name)
	}
	sort.Strings(pathNames)
	for _, name := range pathNames {
		params = append(params, map[string]any{
			"name":     name,
			"in":       "path",
			"required": true,
			"schema":   schemaForSegmentKind(grp.pathParams[name]),
		})
	}

	queryCounts := make(map[string]int)
	queryNodes := make(map[string]*Node)
	for _, ex := range grp.exchanges {
		if ex.Request.RawQuery == "" {
			continue
		}
		vals, err := url.ParseQuery(ex.Request.RawQuery)
		if err != nil {
			continue
		}
		for k, vs := range vals {
			queryCounts[k]++
			if len(vs) > 0 {
				queryNodes[k] = Merge(queryNodes[k], InferValue(vs[0]))
			}
		}
	}

	qNames := make([]string, 0, len(queryCounts))
	for k := range queryCounts {
		qNames = append(qNames, k)
	}
	sort.Strings(qNames)
	for _, k := range qNames {
		params = append(params, map[string]any{
			"name":     k,
			"in":       "query",
			"required": queryCounts[k] == len(grp.exchanges),
			"schema":   ToJSONSchema(queryNodes[k]),
		})
	}
	return params
}

func buildRequestBody(exchanges []tape.Exchange) map[string]any {
	byCT := make(map[string]*Node)
	for _, ex := range exchanges {
		raw, err := tape.DecodeBody(ex.Request.Body, ex.Request.BodyEncoding)
		if err != nil || len(raw) == 0 {
			continue
		}
		ct := normalizeContentType(tape.FirstHeader(ex.Request.Headers, "Content-Type"))
		if ct == "" {
			ct = "application/json"
		}
		if node, err := InferJSON(raw); err == nil {
			byCT[ct] = Merge(byCT[ct], node)
		}
	}
	if len(byCT) == 0 {
		return nil
	}
	content := make(map[string]any, len(byCT))
	for ct, node := range byCT {
		content[ct] = map[string]any{"schema": ToJSONSchema(node)}
	}
	return map[string]any{
		"required": true,
		"content":  content,
	}
}

func buildResponses(exchanges []tape.Exchange) map[string]any {
	type respBucket struct {
		byCT map[string]*Node
	}
	buckets := make(map[int]*respBucket)
	for _, ex := range exchanges {
		b, ok := buckets[ex.Response.Status]
		if !ok {
			b = &respBucket{byCT: make(map[string]*Node)}
			buckets[ex.Response.Status] = b
		}
		raw, err := tape.DecodeBody(ex.Response.Body, ex.Response.BodyEncoding)
		if err != nil || len(raw) == 0 {
			continue
		}
		ct := normalizeContentType(tape.FirstHeader(ex.Response.Headers, "Content-Type"))
		if ct == "" {
			ct = "application/json"
		}
		if node, err := InferJSON(raw); err == nil {
			b.byCT[ct] = Merge(b.byCT[ct], node)
		}
	}

	codes := make([]int, 0, len(buckets))
	for code := range buckets {
		codes = append(codes, code)
	}
	sort.Ints(codes)

	out := make(map[string]any, len(codes))
	for _, code := range codes {
		b := buckets[code]
		desc := http.StatusText(code)
		if desc == "" {
			desc = "Response"
		}
		respObj := map[string]any{"description": desc}
		if len(b.byCT) > 0 {
			content := make(map[string]any, len(b.byCT))
			for ct, node := range b.byCT {
				content[ct] = map[string]any{"schema": ToJSONSchema(node)}
			}
			respObj["content"] = content
		}
		out[strconv.Itoa(code)] = respObj
	}
	return out
}

func schemaForSegmentKind(k SegmentKind) map[string]any {
	switch k {
	case KindInteger:
		return map[string]any{"type": "integer"}
	case KindUUID:
		return map[string]any{"type": "string", "format": "uuid"}
	case KindDate:
		return map[string]any{"type": "string", "format": "date"}
	default:
		return map[string]any{"type": "string"}
	}
}

func normalizeContentType(ct string) string {
	if idx := strings.Index(ct, ";"); idx >= 0 {
		ct = ct[:idx]
	}
	return strings.TrimSpace(strings.ToLower(ct))
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

// MarshalOpenAPIJSON renders an OpenAPI 3.1 document as deterministic JSON.
func MarshalOpenAPIJSON(doc map[string]any) ([]byte, error) {
	return canonical.Marshal(doc)
}

// MarshalOpenAPIYAML renders an OpenAPI 3.1 document as deterministic YAML.
func MarshalOpenAPIYAML(doc map[string]any) ([]byte, error) {
	return yamlfmt.Marshal(doc)
}
