package shadow

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestShadowProxyIdenticalAndBreakingAndNonBlocking(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/ok":
			_, _ = io.WriteString(w, `{"status":"ok","count":1}`)
		case "/v1/checkout":
			_, _ = io.WriteString(w, `{"order_id":"ord_1","total":100,"currency":"USD"}`)
		default:
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}))
	defer primary.Close()

	var mu sync.Mutex
	candDelay := time.Duration(0)
	candidate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		d := candDelay
		mu.Unlock()
		if d > 0 {
			time.Sleep(d)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/ok":
			_, _ = io.WriteString(w, `{"status":"ok","count":1}`)
		case "/v1/checkout":
			_, _ = io.WriteString(w, `{"order_id":"ord_1","total":"100"}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer candidate.Close()

	pu, _ := url.Parse(primary.URL)
	cu, _ := url.Parse(candidate.URL)

	sp, err := NewProxy(Config{
		Primary:          pu,
		Candidate:        cu,
		Workers:          4,
		QueueSize:        32,
		CandidateTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}

	shadowSrv := httptest.NewServer(sp)
	defer shadowSrv.Close()

	// 1. Identical endpoint.
	r1, err := http.Get(shadowSrv.URL + "/v1/ok")
	if err != nil {
		t.Fatalf("GET /v1/ok: %v", err)
	}
	_ = r1.Body.Close()

	// 2. Breaking endpoint.
	r2, err := http.Post(shadowSrv.URL+"/v1/checkout", "application/json", strings.NewReader(`{"sku":"a"}`))
	if err != nil {
		t.Fatalf("POST /v1/checkout: %v", err)
	}
	body2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if !strings.Contains(string(body2), `"currency":"USD"`) {
		t.Fatalf("expected primary response unmodified, got %s", body2)
	}

	// 3. Slow candidate must NOT delay primary response.
	mu.Lock()
	candDelay = 300 * time.Millisecond
	mu.Unlock()
	start := time.Now()
	r3, err := http.Get(shadowSrv.URL + "/v1/slow")
	if err != nil {
		t.Fatalf("GET /v1/slow: %v", err)
	}
	_ = r3.Body.Close()
	if time.Since(start) > 150*time.Millisecond {
		t.Fatalf("slow candidate blocked primary response: %v", time.Since(start))
	}

	if err := sp.Close(); err != nil {
		t.Fatalf("sp.Close: %v", err)
	}

	mResp, err := http.Get(shadowSrv.URL + "/_refract/metrics")
	if err != nil {
		t.Fatalf("GET metrics: %v", err)
	}
	var metrics Metrics
	_ = json.NewDecoder(mResp.Body).Decode(&metrics)
	_ = mResp.Body.Close()

	if metrics.Total != 3 || metrics.Mirrored != 3 || metrics.Matched != 1 || metrics.Breaking < 2 {
		t.Fatalf("unexpected shadow metrics: %+v", metrics)
	}

	dResp, err := http.Get(shadowSrv.URL + "/_refract/divergences")
	if err != nil {
		t.Fatalf("GET divergences: %v", err)
	}
	var divs []DivergenceEvent
	_ = json.NewDecoder(dResp.Body).Decode(&divs)
	_ = dResp.Body.Close()
	if len(divs) < 2 {
		t.Fatalf("expected >= 2 divergence events, got %d", len(divs))
	}
}
