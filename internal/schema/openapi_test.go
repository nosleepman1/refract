package schema

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/nosleepman1/refract/internal/tape"
)

func TestSynthesizeOpenAPI(t *testing.T) {
	ex1Body, ex1Enc, ex1Sum := tape.EncodeBody([]byte(`{"id":"550e8400-e29b-41d4-a716-446655440000","balance":100,"email":"a@example.com"}`))
	ex2Body, ex2Enc, ex2Sum := tape.EncodeBody([]byte(`{"id":"660e8400-e29b-41d4-a716-446655440001","balance":125.5,"email":"b@example.com","tier":"pro"}`))
	reqBody, reqEnc, reqSum := tape.EncodeBody([]byte(`{"amount":50,"currency":"USD"}`))
	respBody, respEnc, respSum := tape.EncodeBody([]byte(`{"status":"confirmed","order_id":"ord_1"}`))

	tp := &tape.Tape{
		Header: tape.Header{
			Version:  tape.FormatVersion,
			Upstream: "https://api.example.com",
		},
		Exchanges: []tape.Exchange{
			{
				Seq:        1,
				DurationMs: 12.4,
				Request: tape.RequestRecord{
					Method:   http.MethodGet,
					Path:     "/v1/users/550e8400-e29b-41d4-a716-446655440000",
					RawQuery: "include=profile",
				},
				Response: tape.ResponseRecord{
					Status:       http.StatusOK,
					Headers:      map[string][]string{"Content-Type": {"application/json; charset=utf-8"}},
					Body:         ex1Body,
					BodyEncoding: ex1Enc,
					BodySHA256:   ex1Sum,
				},
			},
			{
				Seq:        2,
				DurationMs: 18.6,
				Request: tape.RequestRecord{
					Method:   http.MethodGet,
					Path:     "/v1/users/660e8400-e29b-41d4-a716-446655440001",
					RawQuery: "include=profile&verbose=true",
				},
				Response: tape.ResponseRecord{
					Status:       http.StatusOK,
					Headers:      map[string][]string{"Content-Type": {"application/json"}},
					Body:         ex2Body,
					BodyEncoding: ex2Enc,
					BodySHA256:   ex2Sum,
				},
			},
			{
				Seq:        3,
				DurationMs: 25.0,
				Request: tape.RequestRecord{
					Method:       http.MethodPost,
					Path:         "/v1/checkout",
					Headers:      map[string][]string{"Content-Type": {"application/json"}},
					Body:         reqBody,
					BodyEncoding: reqEnc,
					BodySHA256:   reqSum,
				},
				Response: tape.ResponseRecord{
					Status:       http.StatusCreated,
					Headers:      map[string][]string{"Content-Type": {"application/json"}},
					Body:         respBody,
					BodyEncoding: respEnc,
					BodySHA256:   respSum,
				},
			},
		},
	}

	doc, err := SynthesizeOpenAPI(tp, OpenAPIOptions{Title: "Payments API", Version: "2.0.0", IncludeStats: true})
	if err != nil {
		t.Fatalf("SynthesizeOpenAPI failed: %v", err)
	}
	if doc["openapi"] != "3.1.0" {
		t.Fatalf("expected openapi 3.1.0, got %v", doc["openapi"])
	}

	paths := doc["paths"].(map[string]any)
	userPath, ok := paths["/v1/users/{user_id}"].(map[string]any)
	if !ok {
		t.Fatalf("expected clustered /v1/users/{user_id}, got paths=%v", paths)
	}
	getOp := userPath["get"].(map[string]any)
	if _, ok := getOp["x-refract-stats"]; !ok {
		t.Errorf("expected x-refract-stats on operation")
	}

	jsonBytes, err := MarshalOpenAPIJSON(doc)
	if err != nil {
		t.Fatalf("MarshalOpenAPIJSON failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("invalid OpenAPI JSON: %v", err)
	}

	yamlBytes, err := MarshalOpenAPIYAML(doc)
	if err != nil {
		t.Fatalf("MarshalOpenAPIYAML failed: %v", err)
	}
	if !strings.Contains(string(yamlBytes), "openapi: 3.1.0") || !strings.Contains(string(yamlBytes), `"/v1/users/{user_id}":`) {
		t.Errorf("unexpected OpenAPI YAML output:\n%s", yamlBytes)
	}
}
