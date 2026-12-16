package codegen

import (
	"go/parser"
	"go/token"
	"net/http"
	"strings"
	"testing"

	"github.com/nosleepman1/refract/internal/tape"
)

func sampleTape() *tape.Tape {
	reqB, reqEnc, reqSum := tape.EncodeBody([]byte(`{"amount":100,"currency":"USD"}`))
	respB, respEnc, respSum := tape.EncodeBody([]byte(`{"checkout_id":"chk_1","status":"created"}`))
	return &tape.Tape{
		Header: tape.Header{
			Version:  tape.FormatVersion,
			Upstream: "https://api.example.com",
		},
		Exchanges: []tape.Exchange{
			{
				Seq: 1,
				Request: tape.RequestRecord{
					Method:       http.MethodPost,
					Path:         "/v1/checkout",
					RawQuery:     "dry=false",
					Headers:      map[string][]string{"Content-Type": {"application/json"}},
					Body:         reqB,
					BodyEncoding: reqEnc,
					BodySHA256:   reqSum,
				},
				Response: tape.ResponseRecord{
					Status:       http.StatusCreated,
					Body:         respB,
					BodyEncoding: respEnc,
					BodySHA256:   respSum,
				},
			},
			{
				Seq: 2,
				Request: tape.RequestRecord{
					Method: http.MethodGet,
					Path:   "/health",
				},
				Response: tape.ResponseRecord{
					Status: http.StatusOK,
				},
			},
		},
	}
}

func TestGenerateGoTypeScriptAndCurl(t *testing.T) {
	tp := sampleTape()

	// 1. Go target must parse cleanly with go/parser!
	goCode, err := Generate(tp, Options{Target: TargetGo, PackageName: "api_test"})
	if err != nil {
		t.Fatalf("Generate(go): %v", err)
	}
	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "contract_test.go", goCode, parser.AllErrors); err != nil {
		t.Fatalf("generated Go code failed syntax parse: %v\n%s", err, goCode)
	}
	if !strings.Contains(string(goCode), `"checkout_id", "status"`) {
		t.Errorf("expected top-level JSON key assertions in Go output:\n%s", goCode)
	}

	// 2. TypeScript target.
	tsCode, err := Generate(tp, Options{Target: TargetTS})
	if err != nil {
		t.Fatalf("Generate(ts): %v", err)
	}
	if !strings.Contains(string(tsCode), "expect(res.status).toBe(201)") || !strings.Contains(string(tsCode), `toHaveProperty("checkout_id")`) {
		t.Errorf("unexpected TS output:\n%s", tsCode)
	}

	// 3. cURL target.
	curlCode, err := Generate(tp, Options{Target: TargetCurl})
	if err != nil {
		t.Fatalf("Generate(curl): %v", err)
	}
	if !strings.Contains(string(curlCode), "#!/usr/bin/env bash") || !strings.Contains(string(curlCode), `test "$status" -eq 201`) {
		t.Errorf("unexpected cURL output:\n%s", curlCode)
	}

	// Error cases.
	if _, err := Generate(nil, Options{Target: TargetGo}); err == nil {
		t.Error("expected error for nil tape")
	}
	if _, err := Generate(tp, Options{Target: "rust"}); err == nil {
		t.Error("expected error for unsupported target")
	}
}
