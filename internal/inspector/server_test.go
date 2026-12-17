package inspector

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/tape"
)

func readBodyText(t *testing.T, r io.Reader) string {
	t.Helper()
	data, err := io.ReadAll(io.LimitReader(r, 512*1024))
	if err != nil {
		t.Fatalf("readBodyText: %v", err)
	}
	return string(data)
}

func buildInspectorTape(t *testing.T, respBody string) *tape.Tape {
	t.Helper()
	wr := &tape.Tape{
		Header: tape.Header{
			Version:       tape.FormatVersion,
			RedactionMode: "tokenize",
		},
	}
	b, enc, sum := tape.EncodeBody([]byte(respBody))
	ex := tape.Exchange{
		Seq:        1,
		DurationMs: 11.2,
		Request:    tape.RequestRecord{Method: http.MethodGet, Path: "/v1/orders/42"},
		Response:   tape.ResponseRecord{Status: http.StatusOK, Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: b, BodyEncoding: enc, BodySHA256: sum},
		Meta:       tape.ExchangeMeta{RedactionsApplied: 2},
	}
	ex.PrevHash = tape.GenesisHash
	h, err := tape.ComputeEntryHash(tape.GenesisHash, ex)
	if err != nil {
		t.Fatalf("ComputeEntryHash: %v", err)
	}
	ex.EntryHash = h
	ex.ID = tape.ComputeExchangeID(h)
	wr.Exchanges = []tape.Exchange{ex}
	return wr
}

func TestInspectorRoutesAndDiff(t *testing.T) {
	base := buildInspectorTape(t, `{"id":42,"currency":"USD"}`)
	cand := buildInspectorTape(t, `{"id":42}`)

	srv, err := NewServer(base, cand, diff.Options{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Root HTML & static assets (Taaruu DevTools UI).
	htmlResp, err := http.Get(ts.URL + "/")
	if err != nil || htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /: status=%v err=%v", htmlResp.StatusCode, err)
	}
	htmlBody := readBodyText(t, htmlResp.Body)
	_ = htmlResp.Body.Close()
	for _, needle := range []string{"cmdk-dialog", "toast-region", "policy-require-csp", "btn-verify-chain"} {
		if !strings.Contains(htmlBody, needle) {
			t.Fatalf("GET / missing expected Taaruu UI element %q", needle)
		}
	}

	cssResp, err := http.Get(ts.URL + "/assets/style.css")
	if err != nil || cssResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /assets/style.css failed: %v", err)
	}
	cssBody := readBodyText(t, cssResp.Body)
	_ = cssResp.Body.Close()
	if !strings.Contains(cssBody, "prefers-reduced-motion") || !strings.Contains(cssBody, "tabular-nums") {
		t.Fatalf("style.css missing reduced-motion or tabular-nums discipline")
	}
	if strings.Contains(cssBody, "transition: all") || strings.Contains(cssBody, "transition:all") {
		t.Fatalf("style.css must not use transition: all")
	}

	jsResp, err := http.Get(ts.URL + "/assets/app.js")
	if err != nil || jsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /assets/app.js failed: %v", err)
	}
	jsBody := readBodyText(t, jsResp.Body)
	_ = jsResp.Body.Close()
	if !strings.Contains(jsBody, "refract-ui-theme") || !strings.Contains(jsBody, "showToast") {
		t.Fatalf("app.js missing theme persistence or showToast")
	}

	// Summary & Merkle verify.
	sumResp, _ := http.Get(ts.URL + "/api/summary")
	var sumMap map[string]any
	_ = json.NewDecoder(sumResp.Body).Decode(&sumMap)
	_ = sumResp.Body.Close()
	if sumMap["total_redactions"].(float64) != 2 {
		t.Fatalf("expected 2 total_redactions, got %v", sumMap)
	}

	verResp, _ := http.Post(ts.URL+"/api/verify-chain", "application/json", nil)
	var verRes tape.AuditResult
	_ = json.NewDecoder(verResp.Body).Decode(&verRes)
	_ = verResp.Body.Close()
	if !verRes.Valid {
		t.Fatalf("expected valid Merkle audit from inspector, got %+v", verRes)
	}

	// Filtered exchanges & detail.
	exResp, _ := http.Get(ts.URL + "/api/exchanges?method=GET&status=2xx&q=orders")
	var list []tape.Exchange
	_ = json.NewDecoder(exResp.Body).Decode(&list)
	_ = exResp.Body.Close()
	if len(list) != 1 {
		t.Fatalf("expected 1 filtered exchange, got %d", len(list))
	}

	detResp, _ := http.Get(ts.URL + "/api/exchanges/1")
	if detResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for seq 1, got %d", detResp.StatusCode)
	}
	_ = detResp.Body.Close()

	notFoundResp, _ := http.Get(ts.URL + "/api/exchanges/999")
	if notFoundResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for seq 999, got %d", notFoundResp.StatusCode)
	}
	_ = notFoundResp.Body.Close()

	// OpenAPI & Diff.
	oaResp, _ := http.Get(ts.URL + "/api/openapi")
	var oa map[string]any
	_ = json.NewDecoder(oaResp.Body).Decode(&oa)
	_ = oaResp.Body.Close()
	if oa["openapi"] != "3.1.0" {
		t.Fatalf("unexpected openapi version: %v", oa["openapi"])
	}

	diffResp, _ := http.Get(ts.URL + "/api/diff")
	var diffPayload map[string]any
	_ = json.NewDecoder(diffResp.Body).Decode(&diffPayload)
	_ = diffResp.Body.Close()
	if diffPayload["available"] != true {
		t.Fatalf("expected available diff payload, got %v", diffPayload)
	}

	// Single-tape mode diff should report available=false.
	singleSrv, _ := NewServer(base, nil, diff.Options{})
	rec := httptest.NewRecorder()
	singleSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/diff", nil))
	if !strings.Contains(rec.Body.String(), `"available":false`) {
		t.Fatalf("expected available:false when candidate is nil, got %s", rec.Body.String())
	}

	// Policy, Codegen, and cURL endpoints (v1.2).
	polResp, err := http.Get(ts.URL + "/api/policy?require_hsts=true&require_csp=true")
	if err != nil || polResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/policy failed: %v", err)
	}
	_ = polResp.Body.Close()

	for _, lang := range []string{"go", "ts", "curl"} {
		cgResp, err := http.Get(ts.URL + "/api/codegen?lang=" + lang)
		if err != nil || cgResp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/codegen?lang=%s failed: %v", lang, err)
		}
		_ = cgResp.Body.Close()
	}
	badCg, _ := http.Get(ts.URL + "/api/codegen?lang=rust")
	if badCg.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid codegen lang, got %d", badCg.StatusCode)
	}
	_ = badCg.Body.Close()

	curlResp, err := http.Get(ts.URL + "/api/exchanges/1/curl")
	if err != nil || curlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/exchanges/1/curl failed: %v", err)
	}
	var curlData map[string]any
	_ = json.NewDecoder(curlResp.Body).Decode(&curlData)
	_ = curlResp.Body.Close()
	if !strings.Contains(curlData["curl"].(string), "curl -i -X GET") {
		t.Fatalf("unexpected cURL output: %+v", curlData)
	}
}
