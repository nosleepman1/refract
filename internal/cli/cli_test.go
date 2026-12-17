package cli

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
	"time"
)

func TestCLIRootHelpAndValidation(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(context.Background(), nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("expected ExitOK for empty args, got %d", code)
	}
	if !strings.Contains(out.String(), "refract") || !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("unexpected root usage: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"unknown-cmd"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for unknown command, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"record"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for record without --upstream, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"shadow", "--primary", "http://localhost:1"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for shadow without --candidate, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"version", "--json"}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), `"version"`) {
		t.Fatalf("version --json failed: code=%d out=%s", code, out.String())
	}
}

func TestCLIRecordReplayShadowInspectLifecycle(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	dir := t.TempDir()
	tapePath := filepath.Join(dir, "cli.tape")

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	var out, errBuf bytes.Buffer
	code := Run(ctx, []string{"record", "--upstream", up.URL, "--out", tapePath, "--listen", "127.0.0.1:0"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("record failed: code=%d stderr=%s", code, errBuf.String())
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel2()
	if code := Run(ctx2, []string{"replay", "--listen", "127.0.0.1:0", tapePath}, &out, &errBuf); code != ExitOK {
		t.Fatalf("replay failed: code=%d stderr=%s", code, errBuf.String())
	}

	ctx3, cancel3 := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel3()
	if code := Run(ctx3, []string{"shadow", "--primary", up.URL, "--candidate", up.URL, "--listen", "127.0.0.1:0"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("shadow failed: code=%d stderr=%s", code, errBuf.String())
	}

	ctx4, cancel4 := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel4()
	if code := Run(ctx4, []string{"inspect", "--listen", "127.0.0.1:0", tapePath}, &out, &errBuf); code != ExitOK {
		t.Fatalf("inspect failed: code=%d stderr=%s", code, errBuf.String())
	}
}

func TestCLIDemoAuditInferDiffVerifyPipeline(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer

	if code := Run(context.Background(), []string{"demo", "--out", dir, "--json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("demo failed: code=%d stderr=%s", code, errBuf.String())
	}
	var demoRes map[string]any
	if err := json.Unmarshal(out.Bytes(), &demoRes); err != nil {
		t.Fatalf("invalid demo json: %v", err)
	}

	baseTape := filepath.Join(dir, "baseline.tape")
	candTape := filepath.Join(dir, "candidate.tape")

	// Audit valid tape.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"audit", baseTape}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "[VALID]") {
		t.Fatalf("audit valid tape failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Tamper copy and confirm audit fails with ExitFailure.
	tampered := filepath.Join(dir, "tampered.tape")
	raw, _ := os.ReadFile(baseTape)
	_ = os.WriteFile(tampered, []byte(strings.Replace(string(raw), "paid", "tampered", 1)), 0o644)
	out.Reset()
	if code := Run(context.Background(), []string{"audit", tampered}, &out, &errBuf); code != ExitFailure {
		t.Fatalf("expected ExitFailure for tampered tape, got %d", code)
	}

	// Infer OpenAPI YAML and JSON.
	out.Reset()
	if code := Run(context.Background(), []string{"infer", "--format", "yaml", baseTape}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "openapi: 3.1.0") {
		t.Fatalf("infer yaml failed: code=%d out=%s", code, out.String())
	}
	oaOutFile := filepath.Join(dir, "spec.json")
	out.Reset()
	if code := Run(context.Background(), []string{"infer", "--format", "json", "--out", oaOutFile, baseTape}, &out, &errBuf); code != ExitOK {
		t.Fatalf("infer json to file failed: code=%d err=%s", code, errBuf.String())
	}

	// Diff with breaking changes -> ExitFailure by default, ExitOK with --fail-on none.
	out.Reset()
	if code := Run(context.Background(), []string{"diff", "--format", "sarif", baseTape, candTape}, &out, &errBuf); code != ExitFailure || !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("diff sarif expected ExitFailure, got %d out=%s", code, out.String())
	}
	out.Reset()
	if code := Run(context.Background(), []string{"diff", "--format", "junit", "--fail-on", "none", baseTape, candTape}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "<testsuites") {
		t.Fatalf("diff junit expected ExitOK with --fail-on none, got %d", code)
	}

	// Verify against matching target -> ExitOK.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/users/"):
			_, _ = w.Write([]byte(`{"id":"u","email":"x@y.com","plan":"pro"}`))
		case r.URL.Path == "/v1/orders/42":
			_, _ = w.Write([]byte(`{"order_id":42,"status":"paid","api_key":"tok"}`))
		case r.URL.Path == "/v1/checkout":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"checkout_id":"chk_100","total":149,"currency":"USD"}`))
		}
	}))
	defer target.Close()

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"verify", "--target", target.URL, "--header", "X-Test:1", baseTape}, &out, &errBuf); code != ExitOK {
		t.Fatalf("verify matching target failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Cover text outputs & usage/error paths across subcommands.
	out.Reset()
	if code := Run(context.Background(), []string{"demo", "--out", filepath.Join(dir, "demo-text")}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "End-to-End Traffic Time-Travel Showcase") {
		t.Fatalf("demo text failed: code=%d out=%s", code, out.String())
	}
	out.Reset()
	if code := Run(context.Background(), []string{"version"}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "refract") {
		t.Fatalf("version text failed: code=%d out=%s", code, out.String())
	}
	out.Reset()
	if code := Run(context.Background(), []string{"audit", "--json", baseTape}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("audit --json failed: code=%d out=%s", code, out.String())
	}
	if code := Run(context.Background(), []string{"audit", filepath.Join(dir, "missing.tape")}, &out, &errBuf); code != ExitFailure {
		t.Fatalf("expected ExitFailure for missing audit tape, got %d", code)
	}
	if code := Run(context.Background(), []string{"diff", "--fail-on", "warning", baseTape, candTape}, &out, &errBuf); code != ExitFailure {
		t.Fatalf("expected ExitFailure for --fail-on warning, got %d", code)
	}
	for _, badArgs := range [][]string{
		{"help"},
		{"diff", baseTape},
		{"infer"},
		{"infer", "--format", "xml", baseTape},
		{"verify", baseTape},
		{"verify", "--target", "://bad", baseTape},
		{"verify", "--target", target.URL, "--header", "badheader", baseTape},
		{"inspect"},
		{"replay"},
		{"replay", "--chaos-profile", "bogus", baseTape},
		{"audit"},
	} {
		out.Reset()
		errBuf.Reset()
		c := Run(context.Background(), badArgs, &out, &errBuf)
		if badArgs[0] == "help" && c != ExitOK {
			t.Fatalf("help failed: %d", c)
		}
		if badArgs[0] != "help" && c != ExitUsage {
			t.Fatalf("args %v expected ExitUsage, got %d (stderr=%s)", badArgs, c, errBuf.String())
		}
	}

	// Interspersed flags (flags placed after positional arguments).
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"audit", baseTape, "--json"}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("interspersed audit flags failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"diff", baseTape, candTape, "--format", "json", "--fail-on", "none"}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), `"summary"`) {
		t.Fatalf("interspersed diff flags failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	ctxInsp, cancelInsp := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancelInsp()
	out.Reset()
	errBuf.Reset()
	if code := Run(ctxInsp, []string{"inspect", baseTape, "--diff", candTape, "--listen", "127.0.0.1:0"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("interspersed inspect flags failed: code=%d err=%s", code, errBuf.String())
	}
}

func TestCLIV11Commands(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "k.key")
	pub := filepath.Join(dir, "k.pub")
	var out, errBuf bytes.Buffer

	// keygen
	if code := Run(context.Background(), []string{"keygen", "--priv", priv, "--pub", pub}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "key_id=") {
		t.Fatalf("keygen failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// import HAR -> signed tape
	harPath := filepath.Join(dir, "in.har")
	tapePath := filepath.Join(dir, "imp.tape")
	_ = os.WriteFile(harPath, []byte(`{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-16T03:00:00Z","time":12,"request":{"method":"GET","url":"https://api.example.com/v1/health"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"mimeType":"application/json","text":"{\"ok\":true}"}}}]}}`), 0o644)

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"import", harPath, "--out", tapePath, "--host", "api.example.com"}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "imported=1") {
		t.Fatalf("import failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// sign + audit --pubkey
	out.Reset()
	if code := Run(context.Background(), []string{"sign", tapePath, "--key", priv}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "signed=") {
		t.Fatalf("sign failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	if code := Run(context.Background(), []string{"audit", tapePath, "--pubkey", pub}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "[VALID]") {
		t.Fatalf("audit --pubkey failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// codegen (go, ts, curl)
	codeOut := filepath.Join(dir, "contract_test.go")
	out.Reset()
	if code := Run(context.Background(), []string{"codegen", tapePath, "--lang", "go", "--out", codeOut}, &out, &errBuf); code != ExitOK {
		t.Fatalf("codegen --out failed: code=%d err=%s", code, errBuf.String())
	}
	for _, lang := range []string{"ts", "curl"} {
		out.Reset()
		if code := Run(context.Background(), []string{"codegen", tapePath, "--lang", lang}, &out, &errBuf); code != ExitOK || out.Len() == 0 {
			t.Fatalf("codegen %s failed: code=%d err=%s", lang, code, errBuf.String())
		}
	}

	// policy (--require-hsts -> ExitFailure, --fail-on none -> ExitOK)
	out.Reset()
	if code := Run(context.Background(), []string{"policy", tapePath, "--require-hsts"}, &out, &errBuf); code != ExitFailure {
		t.Fatalf("policy expected ExitFailure with --require-hsts, got %d", code)
	}
	out.Reset()
	if code := Run(context.Background(), []string{"policy", tapePath, "--format", "json", "--fail-on", "none"}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "SEC_HSTS_MISSING") {
		t.Fatalf("policy json expected ExitOK, got %d out=%s", code, out.String())
	}

	// mcp stdio helper
	out.Reset()
	errBuf.Reset()
	in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
	if code := runMCPWithIO(context.Background(), nil, in, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), `"id":1`) {
		t.Fatalf("runMCPWithIO failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}

func TestCLIV12TapeOpsAndBench(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer

	if code := Run(context.Background(), []string{"demo", "--out", dir, "--json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("demo failed: %d", code)
	}
	baseTape := filepath.Join(dir, "baseline.tape")
	filteredTape := filepath.Join(dir, "filtered.tape")
	mergedTape := filepath.Join(dir, "merged.tape")
	harOut := filepath.Join(dir, "out.har")
	svgOut := filepath.Join(dir, "hist.svg")

	out.Reset()
	if code := Run(context.Background(), []string{"filter", baseTape, "--method", "GET", "--path-prefix", "/v1/users", "--out", filteredTape}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "kept=2/4") {
		t.Fatalf("filter failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	if code := Run(context.Background(), []string{"merge", "--out", mergedTape, "--sort", filteredTape, baseTape}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "exchanges=6") {
		t.Fatalf("merge failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	if code := Run(context.Background(), []string{"export-har", filteredTape, "--out", harOut}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "entries=2") {
		t.Fatalf("export-har failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer target.Close()

	out.Reset()
	if code := Run(context.Background(), []string{"bench", filteredTape, "--target", target.URL, "--requests", "12", "--vus", "2", "--svg-out", svgOut, "--json"}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), `"total_requests": 12`) {
		t.Fatalf("bench failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	svgBytes, err := os.ReadFile(svgOut)
	if err != nil || !strings.Contains(string(svgBytes), "<svg") {
		t.Fatalf("expected SVG chart output at %s: err=%v", svgOut, err)
	}
}
