// Package mcp implements a zero-dependency Model Context Protocol (MCP)
// JSON-RPC 2.0 stdio server exposing refract's audit, diff, schema synthesis,
// security policy, and contract codegen capabilities to AI coding agents.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sync"

	"github.com/nosleepman1/refract/internal/bench"
	"github.com/nosleepman1/refract/internal/codegen"
	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/har"
	"github.com/nosleepman1/refract/internal/policy"
	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/tape"
	"github.com/nosleepman1/refract/internal/verify"
)

const (
	protocolVersion = "2024-11-05"
	serverVersion   = "1.2.1"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ToolDefinition describes one MCP tool entry returned by tools/list.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Server serves JSON-RPC 2.0 MCP requests over line-delimited stdio.
type Server struct {
	in  io.Reader
	out io.Writer
	mu  sync.Mutex
}

// NewServer creates an MCP stdio server reading from in and writing to out.
func NewServer(in io.Reader, out io.Writer) *Server {
	return &Server{in: in, out: out}
}

// Serve runs the JSON-RPC 2.0 message loop until EOF or ctx cancellation.
func (s *Server) Serve(ctx context.Context) error {
	scanner := bufio.NewScanner(s.in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = s.writeResponse(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}

		// Notifications have no id and expect no response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}

		resp := s.handleRequest(req)
		if err := s.writeResponse(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handleRequest(req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{
					"name":    "refract",
					"version": serverVersion,
				},
			},
		}
	case "ping":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolDefinitions()},
		}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
			}
		}
		text, isErr := s.callTool(params.Name, params.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (s *Server) callTool(name string, args map[string]any) (string, bool) {
	switch name {
	case "refract_audit":
		tapePath := strArg(args, "tape_path")
		if tapePath == "" {
			return "tape_path is required", true
		}
		pubPath := strArg(args, "pubkey_path")
		var res tape.AuditResult
		var err error
		if pubPath != "" {
			res, err = tape.VerifyFileSignature(tapePath, pubPath)
		} else {
			res, err = tape.VerifyFile(tapePath)
		}
		if err != nil {
			return err.Error(), true
		}
		return prettyJSON(res), !res.Valid

	case "refract_summary":
		tapePath := strArg(args, "tape_path")
		if tapePath == "" {
			return "tape_path is required", true
		}
		tp, err := tape.ReadFile(tapePath)
		if err != nil {
			return err.Error(), true
		}
		audit := tape.Verify(tp)
		cl := schema.NewPathClusterer(3)
		for _, ex := range tp.Exchanges {
			cl.Add(ex.Request.Path)
		}
		return prettyJSON(map[string]any{
			"header":          tp.Header,
			"signed":          tp.Signature != nil,
			"audit":           audit,
			"clustered_paths": cl.Templates(),
		}), false

	case "refract_diff":
		basePath := strArg(args, "baseline_path")
		candPath := strArg(args, "candidate_path")
		if basePath == "" || candPath == "" {
			return "baseline_path and candidate_path are required", true
		}
		baseTape, err := tape.ReadFile(basePath)
		if err != nil {
			return err.Error(), true
		}
		candTape, err := tape.ReadFile(candPath)
		if err != nil {
			return err.Error(), true
		}
		rep, err := diff.CompareTapes(baseTape, candTape, diff.Options{
			StrictValues: boolArg(args, "strict_values"),
			IgnorePaths:  strSliceArg(args, "ignore_paths"),
		})
		if err != nil {
			return err.Error(), true
		}
		return prettyJSON(rep), false

	case "refract_infer":
		tapePath := strArg(args, "tape_path")
		if tapePath == "" {
			return "tape_path is required", true
		}
		tp, err := tape.ReadFile(tapePath)
		if err != nil {
			return err.Error(), true
		}
		doc, err := schema.SynthesizeOpenAPI(tp, schema.OpenAPIOptions{
			Title:        strArg(args, "title"),
			IncludeStats: true,
		})
		if err != nil {
			return err.Error(), true
		}
		if strArg(args, "format") == "json" {
			b, err := schema.MarshalOpenAPIJSON(doc)
			if err != nil {
				return err.Error(), true
			}
			return string(b), false
		}
		b, err := schema.MarshalOpenAPIYAML(doc)
		if err != nil {
			return err.Error(), true
		}
		return string(b), false

	case "refract_policy":
		tapePath := strArg(args, "tape_path")
		if tapePath == "" {
			return "tape_path is required", true
		}
		tp, err := tape.ReadFile(tapePath)
		if err != nil {
			return err.Error(), true
		}
		rep, err := policy.Evaluate(tp, policy.Options{
			MaxP95Ms:     floatArg(args, "max_p95_ms"),
			MaxErrorRate: floatArg(args, "max_error_rate"),
			RequireHSTS:  boolArg(args, "require_hsts"),
			RequireCSP:   boolArg(args, "require_csp"),
		})
		if err != nil {
			return err.Error(), true
		}
		return prettyJSON(rep), false

	case "refract_codegen":
		tapePath := strArg(args, "tape_path")
		if tapePath == "" {
			return "tape_path is required", true
		}
		tp, err := tape.ReadFile(tapePath)
		if err != nil {
			return err.Error(), true
		}
		code, err := codegen.Generate(tp, codegen.Options{
			Target:  strArg(args, "lang"),
			BaseURL: strArg(args, "base_url"),
		})
		if err != nil {
			return err.Error(), true
		}
		return string(code), false

	case "refract_verify":
		tapePath := strArg(args, "tape_path")
		targetRaw := strArg(args, "target_url")
		if tapePath == "" || targetRaw == "" {
			return "tape_path and target_url are required", true
		}
		targetURL, err := url.Parse(targetRaw)
		if err != nil || targetURL.Scheme == "" || targetURL.Host == "" {
			return fmt.Sprintf("invalid target_url %q", targetRaw), true
		}
		tp, err := tape.ReadFile(tapePath)
		if err != nil {
			return err.Error(), true
		}
		conc := int(floatArg(args, "concurrency"))
		runner, err := verify.NewRunner(verify.Options{Target: targetURL, Concurrency: conc})
		if err != nil {
			return err.Error(), true
		}
		rep, err := runner.Run(context.Background(), tp)
		if err != nil {
			return err.Error(), true
		}
		return prettyJSON(rep), false

	case "refract_bench":
		tapePath := strArg(args, "tape_path")
		targetRaw := strArg(args, "target_url")
		if tapePath == "" || targetRaw == "" {
			return "tape_path and target_url are required", true
		}
		targetURL, err := url.Parse(targetRaw)
		if err != nil || targetURL.Scheme == "" || targetURL.Host == "" {
			return fmt.Sprintf("invalid target_url %q", targetRaw), true
		}
		tp, err := tape.ReadFile(tapePath)
		if err != nil {
			return err.Error(), true
		}
		runner, err := bench.NewRunner(bench.Options{
			Target:        targetURL,
			TotalRequests: int(floatArg(args, "requests")),
			VUs:           int(floatArg(args, "vus")),
		})
		if err != nil {
			return err.Error(), true
		}
		res, err := runner.Run(context.Background(), tp)
		if err != nil {
			return err.Error(), true
		}
		return prettyJSON(res), false

	case "refract_export_har":
		tapePath := strArg(args, "tape_path")
		outPath := strArg(args, "out_path")
		if tapePath == "" || outPath == "" {
			return "tape_path and out_path are required", true
		}
		tp, err := tape.ReadFile(tapePath)
		if err != nil {
			return err.Error(), true
		}
		if err := har.ExportFile(tp, outPath); err != nil {
			return err.Error(), true
		}
		return prettyJSON(map[string]any{"exported": outPath, "entries": len(tp.Exchanges)}), false

	default:
		return fmt.Sprintf("unknown tool %q", name), true
	}
}

func (s *Server) writeResponse(resp rpcResponse) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.out.Write(b); err != nil {
		return err
	}
	_, err = s.out.Write([]byte{'\n'})
	return err
}

func toolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "refract_audit",
			Description: "Verify Merkle SHA-256 chain, body digests, and optional Ed25519 signature of a .tape file",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"tape_path"},
				"properties": map[string]any{
					"tape_path":   map[string]any{"type": "string", "description": "Path to .tape file"},
					"pubkey_path": map[string]any{"type": "string", "description": "Optional Ed25519 public key PEM path"},
				},
			},
		},
		{
			Name:        "refract_summary",
			Description: "Summarize tape metadata, Merkle audit status, and clustered OpenAPI endpoints",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"tape_path"},
				"properties": map[string]any{
					"tape_path": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "refract_diff",
			Description: "Compare baseline and candidate .tape files for breaking schema, status, and latency regressions",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"baseline_path", "candidate_path"},
				"properties": map[string]any{
					"baseline_path":  map[string]any{"type": "string"},
					"candidate_path": map[string]any{"type": "string"},
					"strict_values":  map[string]any{"type": "boolean"},
					"ignore_paths":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        "refract_infer",
			Description: "Synthesize an OpenAPI 3.1.0 specification (YAML or JSON) from a .tape file",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"tape_path"},
				"properties": map[string]any{
					"tape_path": map[string]any{"type": "string"},
					"format":    map[string]any{"type": "string", "enum": []string{"yaml", "json"}},
					"title":     map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "refract_policy",
			Description: "Evaluate HTTP security headers (HSTS, CSP, nosniff, CORS, Set-Cookie) and SLO budgets on a tape",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"tape_path"},
				"properties": map[string]any{
					"tape_path":      map[string]any{"type": "string"},
					"max_p95_ms":     map[string]any{"type": "number"},
					"max_error_rate": map[string]any{"type": "number"},
					"require_hsts":   map[string]any{"type": "boolean"},
					"require_csp":    map[string]any{"type": "boolean"},
				},
			},
		},
		{
			Name:        "refract_codegen",
			Description: "Generate Go, TypeScript (Vitest), or cURL contract tests from a .tape file",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"tape_path", "lang"},
				"properties": map[string]any{
					"tape_path": map[string]any{"type": "string"},
					"lang":      map[string]any{"type": "string", "enum": []string{"go", "ts", "curl"}},
					"base_url":  map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "refract_verify",
			Description: "Replay a baseline .tape concurrently against a live target URL and return contract diff findings",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"tape_path", "target_url"},
				"properties": map[string]any{
					"tape_path":   map[string]any{"type": "string"},
					"target_url":  map[string]any{"type": "string"},
					"concurrency": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "refract_bench",
			Description: "Run a concurrent load benchmark replaying a .tape against target_url and return p50/p95/p99/p99.9 histograms",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"tape_path", "target_url"},
				"properties": map[string]any{
					"tape_path":  map[string]any{"type": "string"},
					"target_url": map[string]any{"type": "string"},
					"requests":   map[string]any{"type": "integer"},
					"vus":        map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "refract_export_har",
			Description: "Export a .tape file to a standard HAR 1.2 JSON archive",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"tape_path", "out_path"},
				"properties": map[string]any{
					"tape_path": map[string]any{"type": "string"},
					"out_path":  map[string]any{"type": "string"},
				},
			},
		},
	}
}

func strArg(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func boolArg(m map[string]any, key string) bool {
	v, _ := m[key].(bool)
	return v
}

func floatArg(m map[string]any, key string) float64 {
	v, _ := m[key].(float64)
	return v
}

func strSliceArg(m map[string]any, key string) []string {
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func prettyJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}
