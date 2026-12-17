package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nosleepman1/refract/internal/tape"
)

func createMCPTestTape(t *testing.T, path, body string) {
	t.Helper()
	b, enc, sum := tape.EncodeBody([]byte(body))
	tp := &tape.Tape{
		Header: tape.Header{Generator: "mcp-test", RedactionMode: "off", Upstream: "http://localhost:8080"},
		Exchanges: []tape.Exchange{{
			Seq:        1,
			DurationMs: 10.0,
			Request:    tape.RequestRecord{Method: http.MethodGet, Path: "/v1/orders/42"},
			Response:   tape.ResponseRecord{Status: http.StatusOK, Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: b, BodyEncoding: enc, BodySHA256: sum},
		}},
	}
	if err := tape.WriteFile(path, tp); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

func extractToolText(t *testing.T, rawLine string) (string, bool) {
	t.Helper()
	var env struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(rawLine), &env); err != nil {
		t.Fatalf("unmarshal tool response: %v\nline=%s", err, rawLine)
	}
	if len(env.Result.Content) == 0 {
		t.Fatalf("empty content in tool response: %s", rawLine)
	}
	return env.Result.Content[0].Text, env.Result.IsError
}

func TestMCPServerStdioProtocolAndTools(t *testing.T) {
	dir := t.TempDir()
	baseTape := filepath.Join(dir, "base.tape")
	candTape := filepath.Join(dir, "cand.tape")
	createMCPTestTape(t, baseTape, `{"id":42,"currency":"USD"}`)
	createMCPTestTape(t, candTape, `{"id":42}`)

	privPath := filepath.Join(dir, "refract.key")
	pubPath := filepath.Join(dir, "refract.pub")
	if _, err := tape.WriteKeyPair(privPath, pubPath); err != nil {
		t.Fatalf("WriteKeyPair: %v", err)
	}
	if _, err := tape.SignFile(baseTape, privPath); err != nil {
		t.Fatalf("SignFile: %v", err)
	}

	reqLines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		mustMarshalCall(4, "refract_audit", map[string]any{"tape_path": baseTape, "pubkey_path": pubPath}),
		mustMarshalCall(5, "refract_summary", map[string]any{"tape_path": baseTape}),
		mustMarshalCall(6, "refract_diff", map[string]any{"baseline_path": baseTape, "candidate_path": candTape}),
		mustMarshalCall(7, "refract_infer", map[string]any{"tape_path": baseTape, "format": "yaml"}),
		mustMarshalCall(8, "refract_policy", map[string]any{"tape_path": baseTape, "require_hsts": true}),
		mustMarshalCall(9, "refract_codegen", map[string]any{"tape_path": baseTape, "lang": "go"}),
		mustMarshalCall(10, "unknown_tool", map[string]any{}),
		`{"jsonrpc":"2.0","id":11,"method":"unknown/method"}`,
		`{bad-json`,
		mustMarshalCall(12, "refract_infer", map[string]any{"tape_path": baseTape, "format": "json"}),
		mustMarshalCall(13, "refract_audit", map[string]any{}),
	}

	in := strings.NewReader(strings.Join(reqLines, "\n") + "\n")
	var out bytes.Buffer
	srv := NewServer(in, &out)
	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 14 {
		t.Fatalf("expected 14 responses, got %d:\n%s", len(lines), out.String())
	}

	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) {
		t.Errorf("unexpected initialize response: %s", lines[0])
	}
	if !strings.Contains(lines[2], `"refract_codegen"`) {
		t.Errorf("tools/list missing refract_codegen: %s", lines[2])
	}

	auditText, auditErr := extractToolText(t, lines[3])
	if auditErr || !strings.Contains(auditText, `"valid": true`) {
		t.Errorf("refract_audit signed verification failed: err=%v text=%s", auditErr, auditText)
	}
	sumText, sumErr := extractToolText(t, lines[4])
	if sumErr || !strings.Contains(sumText, `"signed": true`) {
		t.Errorf("refract_summary failed: err=%v text=%s", sumErr, sumText)
	}
	diffText, diffErr := extractToolText(t, lines[5])
	if diffErr || !strings.Contains(diffText, `"breaking": 1`) {
		t.Errorf("refract_diff expected breaking=1: err=%v text=%s", diffErr, diffText)
	}
	inferYAML, inferErr := extractToolText(t, lines[6])
	if inferErr || !strings.Contains(inferYAML, `openapi: 3.1.0`) {
		t.Errorf("refract_infer yaml failed: err=%v text=%s", inferErr, inferYAML)
	}
	polText, polErr := extractToolText(t, lines[7])
	if polErr || !strings.Contains(polText, `SEC_HSTS_MISSING`) {
		t.Errorf("refract_policy expected SEC_HSTS_MISSING: err=%v text=%s", polErr, polText)
	}
	codeText, codeErr := extractToolText(t, lines[8])
	if codeErr || !strings.Contains(codeText, `TestRefractContract`) {
		t.Errorf("refract_codegen expected Go test: err=%v text=%s", codeErr, codeText)
	}
	if _, unknownErr := extractToolText(t, lines[9]); !unknownErr {
		t.Errorf("unknown tool expected isError=true")
	}
	if !strings.Contains(lines[10], `"code":-32601`) || !strings.Contains(lines[11], `"code":-32700`) {
		t.Errorf("expected JSON-RPC error codes -32601 and -32700: %s | %s", lines[10], lines[11])
	}
	inferJSON, inferJSONErr := extractToolText(t, lines[12])
	if inferJSONErr || !strings.Contains(inferJSON, `"openapi":"3.1.0"`) {
		t.Errorf("refract_infer json failed: err=%v text=%s", inferJSONErr, inferJSON)
	}
	if _, missingArgErr := extractToolText(t, lines[13]); !missingArgErr {
		t.Errorf("expected isError=true for missing tape_path")
	}

	// Test v1.2 tools: refract_verify, refract_bench, refract_export_har.
	liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":42,"currency":"USD"}`))
	}))
	defer liveSrv.Close()

	harOut := filepath.Join(dir, "mcp_export.har")
	v12Reqs := []string{
		mustMarshalCall(14, "refract_verify", map[string]any{"tape_path": baseTape, "target_url": liveSrv.URL, "concurrency": 2}),
		mustMarshalCall(15, "refract_bench", map[string]any{"tape_path": baseTape, "target_url": liveSrv.URL, "requests": 10, "vus": 2}),
		mustMarshalCall(16, "refract_export_har", map[string]any{"tape_path": baseTape, "out_path": harOut}),
	}
	var out2 bytes.Buffer
	if err := NewServer(strings.NewReader(strings.Join(v12Reqs, "\n")+"\n"), &out2).Serve(context.Background()); err != nil {
		t.Fatalf("v1.2 MCP Serve failed: %v", err)
	}
	lines2 := strings.Split(strings.TrimSpace(out2.String()), "\n")
	if len(lines2) != 3 {
		t.Fatalf("expected 3 responses, got %d", len(lines2))
	}
	verText, verErr := extractToolText(t, lines2[0])
	if verErr || !strings.Contains(verText, `"passed": true`) {
		t.Errorf("refract_verify failed: err=%v text=%s", verErr, verText)
	}
	benchText, benchErr := extractToolText(t, lines2[1])
	if benchErr || !strings.Contains(benchText, `"total_requests": 10`) {
		t.Errorf("refract_bench failed: err=%v text=%s", benchErr, benchText)
	}
	harText, harErr := extractToolText(t, lines2[2])
	if harErr || !strings.Contains(harText, `"entries": 1`) {
		t.Errorf("refract_export_har failed: err=%v text=%s", harErr, harText)
	}
	if _, err := os.Stat(harOut); err != nil {
		t.Errorf("expected HAR export file at %s: %v", harOut, err)
	}
}

func mustMarshalCall(id int, name string, args map[string]any) string {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	return string(b)
}
