package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nosleepman1/refract/internal/bench"
	"github.com/nosleepman1/refract/internal/chaos"
	"github.com/nosleepman1/refract/internal/codegen"
	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/har"
	"github.com/nosleepman1/refract/internal/inspector"
	"github.com/nosleepman1/refract/internal/mcp"
	"github.com/nosleepman1/refract/internal/policy"
	"github.com/nosleepman1/refract/internal/proxy"
	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/replay"
	"github.com/nosleepman1/refract/internal/report"
	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/shadow"
	"github.com/nosleepman1/refract/internal/tape"
	"github.com/nosleepman1/refract/internal/verify"
)

func TestFullRefractLifecycleEndToEnd(t *testing.T) {
	synthAWS := "AKIA" + "E2ETESTKEY123456"
	synthStripe := "sk" + "_live_" + strings.Repeat("e2e9", 6)
	synthAuth := "Bearer " + "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiJlMmUifQ." + strings.Repeat("sig1", 4)

	v1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/users/"):
			_, _ = io.WriteString(w, `{"id":"u1","email":"e2e@example.com","aws_key":"`+synthAWS+`","tier":"pro"}`)
		case r.URL.Path == "/v1/checkout":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"order_id":"ord_9","total":250,"currency":"USD","stripe_key":"`+synthStripe+`"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer v1.Close()

	v2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/users/"):
			_, _ = io.WriteString(w, `{"id":"u1","email":"e2e@example.com","aws_key":"`+synthAWS+`","tier":"pro","badge":"vip"}`)
		case r.URL.Path == "/v1/checkout":
			w.WriteHeader(http.StatusCreated)
			// Breaking: currency removed + total changed from integer to string.
			_, _ = io.WriteString(w, `{"order_id":"ord_9","total":"250.00","stripe_key":"`+synthStripe+`"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer v2.Close()

	dir := t.TempDir()
	baseTapePath := filepath.Join(dir, "v1.tape")
	candTapePath := filepath.Join(dir, "v2.tape")

	redactor, err := redact.New(redact.Config{
		Mode:      redact.ModeTokenize,
		Salt:      []byte("e2e-deterministic-salt-32-bytes!"),
		RedactPII: true,
	})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}

	recordTraffic := func(upstreamURL, outPath string) {
		u, _ := url.Parse(upstreamURL)
		wr, err := tape.CreateFile(outPath, tape.Header{
			Generator:       "refract-e2e",
			RedactionMode:   redactor.Mode(),
			SaltFingerprint: redactor.SaltFingerprint(),
			Upstream:        u.String(),
		})
		if err != nil {
			t.Fatalf("CreateFile %s: %v", outPath, err)
		}
		rec, err := proxy.NewRecorder(proxy.Config{Upstream: u, Writer: wr, Redactor: redactor})
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		pSrv := httptest.NewServer(rec)
		defer pSrv.Close()

		for _, call := range []struct{ method, path, body string }{
			{http.MethodGet, "/v1/users/550e8400-e29b-41d4-a716-446655440000", ""},
			{http.MethodGet, "/v1/users/660e8400-e29b-41d4-a716-446655440001", ""},
			{http.MethodPost, "/v1/checkout", `{"amount":250}`},
		} {
			var bodyReader io.Reader
			if call.body != "" {
				bodyReader = strings.NewReader(call.body)
			}
			req, _ := http.NewRequest(call.method, pSrv.URL+call.path, bodyReader)
			req.Header.Set("Authorization", synthAuth)
			if call.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("request %s: %v", call.path, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		if err := wr.Close(); err != nil {
			t.Fatalf("wr.Close: %v", err)
		}
	}

	// 1. Record live v1 and v2 traffic.
	recordTraffic(v1.URL, baseTapePath)
	recordTraffic(v2.URL, candTapePath)

	// 2. Assert zero raw secrets on disk & preserved deterministic correlation.
	rawV1, _ := os.ReadFile(baseTapePath)
	for _, secret := range []string{synthAWS, synthStripe, synthAuth, "e2e@example.com"} {
		if strings.Contains(string(rawV1), secret) {
			t.Fatalf("raw secret %q leaked into v1.tape", secret)
		}
	}

	// 3. Cryptographic Merkle audit + tamper detection.
	auditRes, err := tape.VerifyFile(baseTapePath)
	if err != nil || !auditRes.Valid {
		t.Fatalf("Merkle audit failed: %+v err=%v", auditRes, err)
	}
	tamperedPath := filepath.Join(dir, "tampered.tape")
	_ = os.WriteFile(tamperedPath, []byte(strings.Replace(string(rawV1), "ord_9", "ord_X", 1)), 0o644)
	tamperedRes, err := tape.VerifyFile(tamperedPath)
	if err != nil || tamperedRes.Valid || len(tamperedRes.Violations) == 0 || tamperedRes.Violations[0].Seq != 3 {
		t.Fatalf("expected tamper caught at seq 3, got %+v err=%v", tamperedRes, err)
	}

	// 4. OpenAPI 3.1 synthesis.
	baseTape, _ := tape.ReadFile(baseTapePath)
	candTape, _ := tape.ReadFile(candTapePath)
	doc, err := schema.SynthesizeOpenAPI(baseTape, schema.OpenAPIOptions{Title: "E2E API", IncludeStats: true})
	if err != nil {
		t.Fatalf("SynthesizeOpenAPI: %v", err)
	}
	oaYAML, _ := schema.MarshalOpenAPIYAML(doc)
	if !strings.Contains(string(oaYAML), "/v1/users/{user_id}") {
		t.Fatalf("expected clustered user path in OpenAPI YAML:\n%s", oaYAML)
	}

	// 5. Differential contract check + SARIF/JUnit/Markdown rendering.
	rep, err := diff.CompareTapes(baseTape, candTape, diff.Options{})
	if err != nil || rep.Summary.Passed || rep.Summary.Breaking < 2 {
		t.Fatalf("expected breaking diff findings, got %+v err=%v", rep, err)
	}
	for _, fmtName := range []string{report.FormatTerminal, report.FormatJSON, report.FormatMarkdown, report.FormatJUnit, report.FormatSARIF} {
		out, err := report.RenderDiff(rep, fmtName, true)
		if err != nil || len(out) == 0 {
			t.Fatalf("RenderDiff(%s) failed: err=%v", fmtName, err)
		}
	}

	// 6. Seeded deterministic chaos replay reproducibility.
	chaosPol, _ := chaos.ProfileByName("chaos-monkey", 1337)
	replaySeq := func() []int {
		rSrv, _ := replay.NewServer(replay.ServerConfig{
			Tape:        baseTape,
			MatchOpts:   replay.MatchOptions{Mode: replay.ModeStateless},
			ChaosPolicy: chaosPol,
			SkipSleep:   true,
		})
		ts := httptest.NewServer(rSrv)
		defer ts.Close()
		var statuses []int
		for i := 0; i < 15; i++ {
			resp, _ := http.Get(ts.URL + "/v1/users/550e8400-e29b-41d4-a716-446655440000")
			statuses = append(statuses, resp.StatusCode)
			_ = resp.Body.Close()
		}
		return statuses
	}
	sA, sB := replaySeq(), replaySeq()
	for i := range sA {
		if sA[i] != sB[i] {
			t.Fatalf("chaos sequence diverged at %d: %v vs %v", i, sA, sB)
		}
	}

	// 7. Non-blocking dark-launch shadow proxy catching live divergence.
	u1, _ := url.Parse(v1.URL)
	u2, _ := url.Parse(v2.URL)
	sp, err := shadow.NewProxy(shadow.Config{Primary: u1, Candidate: u2, Workers: 2, CandidateTimeout: time.Second})
	if err != nil {
		t.Fatalf("shadow.NewProxy: %v", err)
	}
	shadowSrv := httptest.NewServer(sp)
	resp, err := http.Post(shadowSrv.URL+"/v1/checkout", "application/json", strings.NewReader(`{"amount":250}`))
	if err != nil {
		t.Fatalf("shadow POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), `"currency":"USD"`) {
		t.Fatalf("primary shadow response altered: %s", body)
	}
	_ = sp.Close()
	shadowSrv.Close()
	if sp.Metrics().Breaking < 1 || len(sp.Divergences()) < 1 {
		t.Fatalf("shadow failed to detect live v2 divergence: metrics=%+v", sp.Metrics())
	}

	// 8. Concurrent contract verification against live v1 (PASS) and v2 (FAIL).
	r1, _ := verify.NewRunner(verify.Options{Target: u1, Concurrency: 2})
	passRep, err := r1.Run(context.Background(), baseTape)
	if err != nil || !passRep.Summary.Passed {
		t.Fatalf("verify v1 against v1 tape should pass: %+v err=%v", passRep, err)
	}
	r2, _ := verify.NewRunner(verify.Options{Target: u2, Concurrency: 2})
	failRep, err := r2.Run(context.Background(), baseTape)
	if err != nil || failRep.Summary.Passed || failRep.Summary.Breaking < 2 {
		t.Fatalf("verify v2 against v1 tape should fail with breaking findings: %+v err=%v", failRep, err)
	}
	_ = json.Valid
}

func TestV11WorkflowEndToEnd(t *testing.T) {
	dir := t.TempDir()
	synthStripe := "sk" + "_test_" + strings.Repeat("v11e", 6)

	harContent := `{
		"log": {
			"version": "1.2",
			"entries": [
				{
					"startedDateTime": "2026-12-16T03:00:00Z",
					"time": 85.0,
					"request": {
						"method": "POST",
						"url": "https://api.v11.example.com/v1/sessions",
						"headers": [{"name": "Authorization", "value": "Bearer e2e-session-secret"}],
						"postData": {"mimeType": "application/json", "text": "{\"user\":\"u1\"}"}
					},
					"response": {
						"status": 201,
						"headers": [
							{"name": "Content-Type", "value": "application/json"},
							{"name": "Access-Control-Allow-Origin", "value": "*"},
							{"name": "Access-Control-Allow-Credentials", "value": "true"},
							{"name": "Set-Cookie", "value": "sid=xyz; Path=/"},
							{"name": "X-Powered-By", "value": "Express"}
						],
						"content": {"mimeType": "application/json", "text": "{\"token\":\"` + synthStripe + `\",\"ok\":true}"}
					}
				}
			]
		}
	}`

	harPath := filepath.Join(dir, "capture.har")
	tapePath := filepath.Join(dir, "v11.tape")
	_ = os.WriteFile(harPath, []byte(harContent), 0o644)

	// 1. HAR 1.2 import + DLP redaction.
	red, _ := redact.New(redact.Config{Mode: redact.ModeTokenize, Salt: []byte("v11-e2e-salt-32-bytes-long-00000")})
	impRes, err := har.ImportFile(harPath, tapePath, har.ImportOptions{HostFilter: "api.v11.example.com", Redactor: red})
	if err != nil || impRes.Imported != 1 || impRes.Redactions < 2 {
		t.Fatalf("HAR import failed: res=%+v err=%v", impRes, err)
	}
	rawTape, _ := os.ReadFile(tapePath)
	if strings.Contains(string(rawTape), synthStripe) || strings.Contains(string(rawTape), "e2e-session-secret") {
		t.Fatal("secret leaked into HAR-imported tape")
	}

	// 2. Ed25519 keygen, signing, verification & tamper detection.
	privPath := filepath.Join(dir, "v11.key")
	pubPath := filepath.Join(dir, "v11.pub")
	if _, err := tape.WriteKeyPair(privPath, pubPath); err != nil {
		t.Fatalf("WriteKeyPair: %v", err)
	}
	if _, err := tape.SignFile(tapePath, privPath); err != nil {
		t.Fatalf("SignFile: %v", err)
	}
	if res, err := tape.VerifyFileSignature(tapePath, pubPath); err != nil || !res.Valid {
		t.Fatalf("VerifyFileSignature failed: res=%+v err=%v", res, err)
	}
	tampered := filepath.Join(dir, "tampered.tape")
	_ = os.WriteFile(tampered, []byte(strings.Replace(string(rawTape), `"ok":true`, `"ok":false`, 1)), 0o644)
	if res, _ := tape.VerifyFileSignature(tampered, pubPath); res.Valid {
		t.Fatal("tampered signed tape should fail signature verification")
	}

	// 3. Security & SLO policy evaluation.
	tp, err := tape.ReadFile(tapePath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	polRep, err := policy.Evaluate(tp, policy.Options{MaxP95Ms: 50, RequireHSTS: true})
	if err != nil || polRep.Summary.Passed {
		t.Fatalf("expected policy violations, got %+v err=%v", polRep, err)
	}
	polKinds := make(map[diff.ChangeKind]bool)
	for _, f := range polRep.Findings {
		polKinds[f.Kind] = true
	}
	for _, want := range []diff.ChangeKind{policy.KindUnsafeCORS, policy.KindInsecureCookie, policy.KindServerBannerLeak, policy.KindSLOP95Exceeded} {
		if !polKinds[want] {
			t.Errorf("missing expected policy finding %s: %+v", want, polRep.Findings)
		}
	}

	// 4. Contract test codegen (Go syntax-parsed, TS, cURL).
	goSrc, err := codegen.Generate(tp, codegen.Options{Target: codegen.TargetGo})
	if err != nil {
		t.Fatalf("codegen go: %v", err)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "e2e_contract_test.go", goSrc, parser.AllErrors); err != nil {
		t.Fatalf("generated Go failed parser: %v", err)
	}
	tsSrc, err := codegen.Generate(tp, codegen.Options{Target: codegen.TargetTS})
	if err != nil || !strings.Contains(string(tsSrc), "vitest") {
		t.Fatalf("codegen ts failed: err=%v", err)
	}
	curlSrc, err := codegen.Generate(tp, codegen.Options{Target: codegen.TargetCurl})
	if err != nil || !strings.Contains(string(curlSrc), "curl") {
		t.Fatalf("codegen curl failed: err=%v", err)
	}

	// 5. MCP JSON-RPC 2.0 server invoking audit, policy, and codegen.
	mcpIn := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refract_audit","arguments":{"tape_path":` + mustJSON(tapePath) + `,"pubkey_path":` + mustJSON(pubPath) + `}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"refract_policy","arguments":{"tape_path":` + mustJSON(tapePath) + `,"max_p95_ms":50}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"refract_codegen","arguments":{"tape_path":` + mustJSON(tapePath) + `,"lang":"go"}}}`,
	}, "\n") + "\n"
	var mcpOut bytes.Buffer
	if err := mcp.NewServer(strings.NewReader(mcpIn), &mcpOut).Serve(context.Background()); err != nil {
		t.Fatalf("MCP Serve failed: %v", err)
	}
	outLines := strings.Split(strings.TrimSpace(mcpOut.String()), "\n")
	if len(outLines) != 3 || !strings.Contains(outLines[0], `"isError":false`) || !strings.Contains(outLines[2], `TestRefractContract`) {
		t.Fatalf("unexpected MCP E2E responses:\n%s", mcpOut.String())
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestV12WorkflowEndToEnd(t *testing.T) {
	dir := t.TempDir()
	synthSSEKey := "sk" + "_live_" + strings.Repeat("v12s", 6)

	// 1. Live SSE upstream + redacting proxy capture + offline SSE chunk chaos replay.
	sseUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		for _, frame := range []string{
			"data: {\"delta\":\"Hello\",\"api_key\":\"" + synthSSEKey + "\"}\n\n",
			"data: {\"delta\":\" World\"}\n\n",
			"data: [DONE]\n\n",
		} {
			_, _ = io.WriteString(w, frame)
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer sseUpstream.Close()

	uSSE, _ := url.Parse(sseUpstream.URL)
	sseTapePath := filepath.Join(dir, "sse.tape")
	red, _ := redact.New(redact.Config{Mode: redact.ModeTokenize, Salt: []byte("v12-e2e-salt-32-bytes-long-00000")})
	wr, err := tape.CreateFile(sseTapePath, tape.Header{Generator: "v12-e2e", RedactionMode: red.Mode(), Upstream: uSSE.String()})
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	rec, err := proxy.NewRecorder(proxy.Config{Upstream: uSSE, Writer: wr, Redactor: red})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	pSrv := httptest.NewServer(rec)
	resp, err := http.Post(pSrv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatalf("POST SSE proxy: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	pSrv.Close()
	_ = wr.Close()

	rawSSE, _ := os.ReadFile(sseTapePath)
	if strings.Contains(string(rawSSE), synthSSEKey) {
		t.Fatal("secret leaked into SSE tape")
	}
	sseTape, err := tape.ReadFile(sseTapePath)
	if err != nil || len(sseTape.Exchanges) != 1 || len(sseTape.Exchanges[0].Response.StreamChunks) != 3 {
		t.Fatalf("expected 3 captured SSE chunks, got %+v err=%v", sseTape, err)
	}

	rSrv, err := replay.NewServer(replay.ServerConfig{
		Tape:        sseTape,
		MatchOpts:   replay.MatchOptions{Mode: replay.ModeStateless},
		ChaosPolicy: chaos.Policy{Enabled: true, Seed: 5, TruncateRate: 1.0, TruncateRatio: 0.67},
		SkipSleep:   true,
	})
	if err != nil {
		t.Fatalf("replay.NewServer: %v", err)
	}
	repTS := httptest.NewServer(rSrv)
	repResp, _ := http.Post(repTS.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"stream":true}`))
	repBody, _ := io.ReadAll(repResp.Body)
	_ = repResp.Body.Close()
	repTS.Close()
	if repResp.Header.Get("X-Refract-Stream") != "sse" || strings.Contains(string(repBody), "[DONE]") {
		t.Fatalf("expected truncated SSE chaos stream, got hdr=%q body=%s", repResp.Header.Get("X-Refract-Stream"), repBody)
	}

	// 2. Tape algebra (filter + merge) + HAR export/re-import roundtrip.
	merged, err := tape.Merge([]*tape.Tape{sseTape, sseTape}, true)
	if err != nil || len(merged.Exchanges) != 2 {
		t.Fatalf("Merge failed: err=%v", err)
	}
	filtered := tape.Filter(merged, tape.FilterOptions{Methods: []string{"POST"}, PathPrefix: "/v1/chat"})
	mergedPath := filepath.Join(dir, "merged.tape")
	if err := tape.WriteFile(mergedPath, filtered); err != nil {
		t.Fatalf("WriteFile merged: %v", err)
	}
	if audit, err := tape.VerifyFile(mergedPath); err != nil || !audit.Valid {
		t.Fatalf("merged tape audit failed: %+v err=%v", audit, err)
	}
	harPath := filepath.Join(dir, "roundtrip.har")
	if err := har.ExportFile(filtered, harPath); err != nil {
		t.Fatalf("har.ExportFile: %v", err)
	}
	reimpPath := filepath.Join(dir, "reimp.tape")
	if impRes, err := har.ImportFile(harPath, reimpPath, har.ImportOptions{Redactor: red}); err != nil || impRes.Imported != 2 {
		t.Fatalf("HAR roundtrip ImportFile failed: res=%+v err=%v", impRes, err)
	}

	// 3. Load runner + SVG histogram.
	loadTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer loadTarget.Close()
	ltURL, _ := url.Parse(loadTarget.URL)
	bRunner, _ := bench.NewRunner(bench.Options{Target: ltURL, VUs: 2, TotalRequests: 16})
	bRes, err := bRunner.Run(context.Background(), sseTape)
	if err != nil || bRes.TotalRequests != 16 || bRes.P50Ms > bRes.P95Ms || bRes.P95Ms > bRes.P99Ms || bRes.P99Ms > bRes.P999Ms {
		t.Fatalf("bench failed: res=%+v err=%v", bRes, err)
	}
	if !strings.Contains(string(bench.RenderSVG(bRes)), "<svg") {
		t.Fatal("expected valid SVG histogram")
	}

	// 4. Web Inspector v2 endpoints.
	insp, err := inspector.NewServer(sseTape, nil, diff.Options{})
	if err != nil {
		t.Fatalf("inspector.NewServer: %v", err)
	}
	iTS := httptest.NewServer(insp)
	defer iTS.Close()
	for _, ep := range []string{"/api/policy", "/api/codegen?lang=ts", "/api/exchanges/1/curl"} {
		r, err := http.Get(iTS.URL + ep)
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("inspector %s failed: err=%v status=%v", ep, err, r.StatusCode)
		}
		_ = r.Body.Close()
	}
}
