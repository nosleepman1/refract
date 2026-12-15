// Package demo executes a zero-setup end-to-end showcase spinning up local
// ephemeral v1 and v2 APIs, recording redacted Merkle tapes, synthesizing
// OpenAPI 3.1 contracts, running differential analysis, and verifying seeded chaos.
package demo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nosleepman1/refract/internal/chaos"
	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/proxy"
	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/replay"
	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/tape"
)

// Result summarizes all artifacts and verification results produced by Run.
type Result struct {
	OutDir             string           `json:"out_dir"`
	BaselineTape       string           `json:"baseline_tape"`
	CandidateTape      string           `json:"candidate_tape"`
	OpenAPIYAML        string           `json:"openapi_yaml"`
	OpenAPIJSON        string           `json:"openapi_json"`
	BaselineAudit      tape.AuditResult `json:"baseline_audit"`
	CandidateAudit     tape.AuditResult `json:"candidate_audit"`
	RedactionsApplied  int              `json:"redactions_applied"`
	OpenAPIEndpoints   int              `json:"openapi_endpoints"`
	DiffReport         *diff.Report     `json:"diff_report"`
	ChaosDeterministic bool             `json:"chaos_deterministic"`
}

// Run executes the self-contained v1/v2 demo scenario and writes artifacts to outDir.
func Run(ctx context.Context, outDir string) (*Result, error) {
	if outDir == "" {
		outDir = ".refract-demo"
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create demo dir %s: %w", outDir, err)
	}

	v1Srv := newDemoV1Server()
	defer v1Srv.Close()

	v2Srv := newDemoV2Server()
	defer v2Srv.Close()

	redactor, err := redact.New(redact.Config{
		Mode:      redact.ModeTokenize,
		Salt:      []byte("refract-demo-deterministic-salt!"),
		RedactPII: true,
	})
	if err != nil {
		return nil, fmt.Errorf("init demo redactor: %w", err)
	}

	basePath := filepath.Join(outDir, "baseline.tape")
	candPath := filepath.Join(outDir, "candidate.tape")

	baseRedactions, err := recordScenario(ctx, v1Srv.URL, basePath, redactor)
	if err != nil {
		return nil, fmt.Errorf("record baseline scenario: %w", err)
	}
	candRedactions, err := recordScenario(ctx, v2Srv.URL, candPath, redactor)
	if err != nil {
		return nil, fmt.Errorf("record candidate scenario: %w", err)
	}

	baseTape, err := tape.ReadFile(basePath)
	if err != nil {
		return nil, err
	}
	candTape, err := tape.ReadFile(candPath)
	if err != nil {
		return nil, err
	}

	baseAudit := tape.Verify(baseTape)
	candAudit := tape.Verify(candTape)

	oaDoc, err := schema.SynthesizeOpenAPI(baseTape, schema.OpenAPIOptions{
		Title:        "Refract Demo Commerce API",
		Version:      "1.0.0",
		IncludeStats: true,
	})
	if err != nil {
		return nil, err
	}
	oaYAML, err := schema.MarshalOpenAPIYAML(oaDoc)
	if err != nil {
		return nil, err
	}
	oaJSON, err := schema.MarshalOpenAPIJSON(oaDoc)
	if err != nil {
		return nil, err
	}
	yamlPath := filepath.Join(outDir, "openapi.yaml")
	jsonPath := filepath.Join(outDir, "openapi.json")
	if err := os.WriteFile(yamlPath, oaYAML, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(jsonPath, append(oaJSON, '\n'), 0o644); err != nil {
		return nil, err
	}

	diffRep, err := diff.CompareTapes(baseTape, candTape, diff.Options{
		LatencyRatioThreshold: 1.5,
		LatencyMinDeltaMs:     15,
	})
	if err != nil {
		return nil, err
	}
	diffRep.BaselineFile = basePath
	diffRep.CandidateFile = candPath

	chaosOK, err := verifySeededChaos(baseTape)
	if err != nil {
		return nil, err
	}

	pathsMap, _ := oaDoc["paths"].(map[string]any)
	return &Result{
		OutDir:             outDir,
		BaselineTape:       basePath,
		CandidateTape:      candPath,
		OpenAPIYAML:        yamlPath,
		OpenAPIJSON:        jsonPath,
		BaselineAudit:      baseAudit,
		CandidateAudit:     candAudit,
		RedactionsApplied:  baseRedactions + candRedactions,
		OpenAPIEndpoints:   len(pathsMap),
		DiffReport:         diffRep,
		ChaosDeterministic: chaosOK,
	}, nil
}

func recordScenario(ctx context.Context, upstreamRaw, tapePath string, redactor *redact.Redactor) (int, error) {
	u, err := url.Parse(upstreamRaw)
	if err != nil {
		return 0, err
	}
	wr, err := tape.CreateFile(tapePath, tape.Header{
		Generator:       "refract-demo",
		RedactionMode:   redactor.Mode(),
		SaltFingerprint: redactor.SaltFingerprint(),
		Upstream:        u.String(),
	})
	if err != nil {
		return 0, err
	}

	rec, err := proxy.NewRecorder(proxy.Config{
		Upstream: u,
		Writer:   wr,
		Redactor: redactor,
	})
	if err != nil {
		_ = wr.Close()
		return 0, err
	}

	proxySrv := httptest.NewServer(rec)
	defer proxySrv.Close()

	synthToken := "Bearer " + "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiJkZW1vIn0." + strings.Repeat("sig9", 4)
	reqs := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/users/550e8400-e29b-41d4-a716-446655440000", ""},
		{http.MethodGet, "/v1/users/660e8400-e29b-41d4-a716-446655440001", ""},
		{http.MethodGet, "/v1/orders/42", ""},
		{http.MethodPost, "/v1/checkout", `{"amount":149,"currency":"USD"}`},
	}

	client := &http.Client{Timeout: 5 * time.Second}
	for _, item := range reqs {
		var bodyReader io.Reader
		if item.body != "" {
			bodyReader = strings.NewReader(item.body)
		}
		req, err := http.NewRequestWithContext(ctx, item.method, proxySrv.URL+item.path, bodyReader)
		if err != nil {
			_ = wr.Close()
			return 0, err
		}
		req.Header.Set("Authorization", synthToken)
		if item.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			_ = wr.Close()
			return 0, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	if err := wr.Close(); err != nil {
		return 0, err
	}
	return int(rec.Stats().RedactionsApplied), nil
}

func verifySeededChaos(t *tape.Tape) (bool, error) {
	policy, err := chaos.ProfileByName("chaos-monkey", 777)
	if err != nil {
		return false, err
	}
	runStatuses := func() ([]int, error) {
		srv, err := replay.NewServer(replay.ServerConfig{
			Tape:        t,
			MatchOpts:   replay.MatchOptions{Mode: replay.ModeStateless},
			ChaosPolicy: policy,
			SkipSleep:   true,
		})
		if err != nil {
			return nil, err
		}
		ts := httptest.NewServer(srv)
		defer ts.Close()
		out := make([]int, 0, 12)
		for i := 0; i < 12; i++ {
			resp, err := http.Get(ts.URL + "/v1/orders/42")
			if err != nil {
				return nil, err
			}
			_ = resp.Body.Close()
			out = append(out, resp.StatusCode)
		}
		return out, nil
	}

	a, err := runStatuses()
	if err != nil {
		return false, err
	}
	b, err := runStatuses()
	if err != nil {
		return false, err
	}
	if len(a) != len(b) {
		return false, nil
	}
	for i := range a {
		if a[i] != b[i] {
			return false, nil
		}
	}
	return true, nil
}

func newDemoV1Server() *httptest.Server {
	synthStripe := "sk" + "_test_" + strings.Repeat("d3m0", 6)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/users/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/users/")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    id,
				"email": "demo.user@example.com",
				"plan":  "pro",
			})
		case r.URL.Path == "/v1/orders/42":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"order_id": 42,
				"status":   "paid",
				"api_key":  synthStripe,
			})
		case r.URL.Path == "/v1/checkout":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"checkout_id": "chk_100",
				"total":       149,
				"currency":    "USD",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func newDemoV2Server() *httptest.Server {
	synthStripe := "sk" + "_test_" + strings.Repeat("d3m0", 6)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/users/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/users/")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           id,
				"email":        "demo.user@example.com",
				"plan":         "pro",
				"loyalty_tier": "gold",
			})
		case r.URL.Path == "/v1/orders/42":
			time.Sleep(25 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"order_id": 42,
				"status":   "paid",
				"api_key":  synthStripe,
			})
		case r.URL.Path == "/v1/checkout":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"checkout_id": "chk_100",
				"total":       "149.00",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}
